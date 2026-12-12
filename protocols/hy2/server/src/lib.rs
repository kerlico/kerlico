use std::borrow::Cow;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use kerlico_hy2::masquerade::{HysteriaMasquerade, MasqueradeSocket, MasqueradeTarget};
use kerlico_hy2::{auth::ReceiveRate, datagram, quic, split_address, tcp};
use kerlico_shared::runtime::{NetworkConnection, NetworkDial, NetworkRoute};
use kerlico_shared::dispatch;
use kerlico_shared::{
    Accept, DatagramSession, DatagramUplink, Destination, DirectDatagram, Handoff, InboundStream,
    ListenAddr, NodeTag, OpenError, PlaneFault, Settings, Transport, UserEmail,
};
use kerlico_tls::advanced::{advanced_quic_server_config, AdvancedTlsOptions, TlsCertificate};
use subtle::ConstantTimeEq;
use tokio::sync::mpsc;

const POLL: Duration = Duration::from_millis(200);
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_UDP_FLOWS: usize = 1024;

type Users = Arc<RwLock<HashMap<UserEmail, Account>>>;

struct Account {
    password: Vec<u8>,
    // Only the current entry owns this token. Removing and re-adding the
    // same email and password must not revive an old QUIC connection.
    generation: Arc<()>,
}

#[derive(Clone)]
struct Identity {
    email: UserEmail,
    generation: Weak<()>,
}

impl Identity {
    fn authenticate(users: &Users, password: &[u8]) -> Option<Self> {
        users
            .read()
            .expect("Hy2 users")
            .iter()
            .find(|(_, account)| bool::from(password.ct_eq(&account.password)))
            .map(|(email, account)| Self {
                email: email.clone(),
                generation: Arc::downgrade(&account.generation),
            })
    }

    fn is_current(&self) -> bool {
        self.generation.strong_count() != 0
    }
}

struct Pending {
    generation: Weak<()>,
    target: Option<Weak<UdpActivity>>,
    handoff: Handoff,
}

struct Node {
    endpoint: quinn::Endpoint,
    users: Users,
    incoming: mpsc::Receiver<Pending>,
}

type Incoming = dispatch::Notifying<mpsc::Sender<Pending>>;

impl Drop for Node {
    fn drop(&mut self) {
        self.endpoint.close(quinn::VarInt::from_u32(0x100), b"");
    }
}

impl Accept for Node {
    fn add_user(&mut self, email: &UserEmail, account: &Settings) -> Result<(), OpenError> {
        let value = account.text("password")?;
        if value.is_empty()
            || http::HeaderValue::from_str(value).is_err()
            || account.keys().any(|key| key != "password")
        {
            return Err(OpenError::Settings);
        }
        let mut users = self.users.write().expect("Hy2 users");
        if users.values().any(|other| other.password == value.as_bytes())
            || users.contains_key(email)
        {
            return Err(OpenError::Settings);
        }
        users.insert(
            email.clone(),
            Account {
                password: value.as_bytes().to_vec(),
                generation: Arc::new(()),
            },
        );
        Ok(())
    }

    fn remove_user(&mut self, email: &UserEmail) -> Result<(), OpenError> {
        self.users
            .write()
            .expect("Hy2 users")
            .remove(email)
            .map(|_| ())
            .ok_or(OpenError::Settings)
    }

    fn accept(&mut self) -> Result<Handoff, OpenError> {
        loop {
            let pending = self.incoming.try_recv().map_err(|error| match error {
                mpsc::error::TryRecvError::Empty => OpenError::Again,
                mpsc::error::TryRecvError::Disconnected => OpenError::Transport,
            })?;
            // A removal can race with the producer or with time in this queue.
            if pending.generation.strong_count() != 0
                && pending.target.as_ref().is_none_or(|target| {
                    target.upgrade().is_some_and(|activity| activity.is_recent(Instant::now()))
                })
            {
                return Ok(pending.handoff);
            }
        }
    }
}

pub fn listen(
    tag: &NodeTag,
    bind: &ListenAddr,
    settings: &Settings,
) -> Result<Box<dyn Accept>, OpenError> {
    if settings.keys().any(|key| {
        !matches!(
            key,
            "certificate"
                | "privateKey"
                | "certificateFile"
                | "privateKeyFile"
                | "udp"
                | "udpIdleTimeout"
                | "receiveRate"
                | "sendRate"
                | "tls"
                | "obfs"
                | "quicParams"
                | "masquerade"
        )
    }) {
        return Err(OpenError::Settings);
    }
    let tls: serde_json::Value =
        serde_json::from_str(settings.optional_text("tls")?.unwrap_or("{}"))
            .map_err(|_| OpenError::Settings)?;
    let mut tls =
        AdvancedTlsOptions::from_json(&tls, vec!["h3".into()]).map_err(|_| OpenError::Settings)?;
    let pem = |key| {
        settings
            .optional_text(key)
            .map(|v| v.unwrap_or_default().to_owned())
    };
    let identity = TlsCertificate {
        certificate: pem("certificate")?,
        key: pem("privateKey")?,
        certificate_file: pem("certificateFile")?,
        key_file: pem("privateKeyFile")?,
        ..Default::default()
    };
    if !identity.certificate.is_empty() || !identity.certificate_file.is_empty() {
        tls.certificates.push(identity);
    }
    let crypto = advanced_quic_server_config(&tls).map_err(|_| OpenError::Settings)?;
    let udp = match settings.optional_text("udp")? {
        None | Some("true") => true,
        Some("false") => false,
        _ => return Err(OpenError::Settings),
    };
    let udp_idle = settings
        .optional_text("udpIdleTimeout")?
        .unwrap_or("60")
        .parse::<u64>()
        .map_err(|_| OpenError::Settings)?;
    if !(1..=600).contains(&udp_idle) {
        return Err(OpenError::Settings);
    }
    let udp_idle = Duration::from_secs(udp_idle);
    let options = settings
        .optional_text("quicParams")?
        .map(serde_json::from_str)
        .transpose()
        .map_err(|_| OpenError::Settings)?;
    let options = quic::QuicOptions::parse(options.as_ref()).map_err(|_| OpenError::Settings)?;
    let rate = match settings.optional_text("receiveRate")? {
        Some("auto") => ReceiveRate::Auto,
        Some(value) => ReceiveRate::BytesPerSecond(value.parse().map_err(|_| OpenError::Settings)?),
        None => ReceiveRate::BytesPerSecond(options.receive_rate()),
    };
    let send_rate = settings
        .optional_text("sendRate")?
        .unwrap_or("0")
        .parse()
        .map_err(|_| OpenError::Settings)?;
    let mut config = quinn::ServerConfig::with_crypto(crypto);
    config.transport_config(
        options
            .hy2_transport(false)
            .map_err(|_| OpenError::Settings)?,
    );
    let socket = quic::listen_socket(bind.socket_addr()).map_err(|_| OpenError::Transport)?;
    let obfs = settings
        .optional_text("obfs")?
        .map(kerlico_hy2::obfs::Salamander::parse)
        .transpose()
        .map_err(|_| OpenError::Settings)?;
    let mut masquerade = HysteriaMasquerade::parse(settings.optional_text("masquerade")?)
        .map_err(|_| OpenError::Settings)?;
    if let Some(runtime) = settings.runtime() {
        let network = runtime.network.clone();
        masquerade = masquerade.with_dialer(Arc::new(move |target| match target {
            MasqueradeTarget::Tcp { host, port } => {
                let carrier = network.connect(&NetworkDial {
                    host: host.clone(),
                    port: *port,
                    addresses: Vec::new(),
                    transport: Transport::Tcp,
                    route: NetworkRoute::Direct,
                    timeout: quic::HANDSHAKE_TIMEOUT,
                    socket_factory: None,
                    race: None,
                })?;
                match carrier {
                    NetworkConnection::Tcp(socket) => Ok(MasqueradeSocket::Tcp(socket)),
                    _ => Err(io::ErrorKind::Unsupported.into()),
                }
            }
            #[cfg(unix)]
            MasqueradeTarget::Unix(path) => network
                .connect_unix_socket(path)
                .map(MasqueradeSocket::Unix),
            #[cfg(not(unix))]
            MasqueradeTarget::Unix(_) => Err(io::ErrorKind::Unsupported.into()),
        }));
    }
    let endpoint = quic::endpoint(socket, options.endpoint(false), Some(config), obfs.as_ref())
        .map_err(|_| OpenError::Transport)?;
    let users = Users::default();
    let credentials = users.clone();
    let (ready, incoming) = mpsc::channel(128);
    let ready = Incoming::new(ready, settings.dispatch_wake());
    let udp_ready = ready.clone();
    let udp_tag = tag.clone();
    let config = Arc::new(quic::Server {
        authenticate: Arc::new(move |password| Identity::authenticate(&credentials, password)),
        on_authenticated: Arc::new(move |conn, user: &Identity, peer_rate| {
            let peer_rate = if rate == ReceiveRate::Auto {
                ReceiveRate::Auto
            } else {
                ReceiveRate::BytesPerSecond(peer_rate)
            };
            options.hy2_authenticate(conn, peer_rate, send_rate, false);
            if udp {
                tokio::spawn(serve_udp(
                    conn.clone(),
                    user.clone(),
                    udp_tag.clone(),
                    udp_ready.clone(),
                    udp_idle,
                ));
            }
        }),
        fallback: Arc::new(move |request, peer, stream| {
            let masquerade = masquerade.clone();
            Box::pin(async move {
                let _ = masquerade.serve(request, peer, stream).await;
            })
        }),
        receive_rate: rate,
        udp,
    });
    let listener = endpoint.clone();
    let node = tag.clone();
    quic::runtime()
        .map_err(|_| OpenError::Transport)?
        .spawn(async move {
            let (tx, mut streams) = mpsc::channel(128);
            tokio::spawn(async move {
                while let Some(stream) = streams.recv().await {
                    tokio::spawn(serve_tcp(stream, node.clone(), ready.clone()));
                }
            });
            while let Some(attempt) = listener.accept().await {
                let config = config.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = attempt.await {
                        config.serve_checked(conn, tx, Identity::is_current).await;
                    }
                });
            }
        });
    Ok(Box::new(Node {
        endpoint,
        users,
        incoming,
    }))
}

async fn serve_tcp(mut stream: quic::Tcp<Identity>, node: NodeTag, ready: Incoming) {
    if !stream.user.is_current() {
        return;
    }
    let address =
        match tokio::time::timeout(quic::HANDSHAKE_TIMEOUT, tcp::read_request(&mut stream.recv))
            .await
        {
            Ok(Ok(address)) => address,
            _ => {
                if let Ok(frame) = tcp::response(false, "invalid destination") {
                    let _ = stream.send.write_all(&frame).await;
                }
                let _ = stream.send.finish();
                return;
            }
        };
    let (host, port) = split_address(&address).expect("parsed Hy2 destination");
    let Ok(dest) = Destination::new(host, port, Transport::Tcp) else {
        return;
    };
    if !stream.user.is_current() {
        return;
    }
    let mut handoff = Handoff::new(
        node,
        stream.user.email,
        dest,
        Box::new(TcpFlow {
            pipe: Some(quic::Duplex::new(stream.recv, stream.send)),
            replied: AtomicBool::new(false),
        }),
    );
    handoff.set_peer(stream.peer);
    let pending = Pending {
        generation: stream.user.generation,
        target: None,
        handoff,
    };
    let _ = ready.queued(ready.sender().send(pending).await);
}

struct TcpFlow {
    pipe: Option<quic::Duplex>,
    replied: AtomicBool,
}

impl InboundStream for TcpFlow {
    fn take_async_tcp(&mut self) -> Result<Option<kerlico_shared::AsyncTcp>, PlaneFault> {
        let executor = quic::runtime().map_err(map_io)?.handle().clone();
        Ok(self.pipe.take().map(|flow| flow.into_async(executor)))
    }
    fn report_connect(&self, result: Result<(), OpenError>) -> Result<(), PlaneFault> {
        if self.replied.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let frame = tcp::response(
            result.is_ok(),
            if result.is_ok() { "" } else { "connect failed" },
        )
        .map_err(map_io)?;
        self.pipe.as_ref().ok_or(PlaneFault::Closed)?.write(&frame, SEND_TIMEOUT).map_err(map_io)?;
        if result.is_err() {
            self.pipe.as_ref().ok_or(PlaneFault::Closed)?.finish().map_err(map_io)?;
        }
        Ok(())
    }
    fn finish_to_user(&self) -> Result<bool, PlaneFault> {
        self.pipe.as_ref().ok_or(PlaneFault::Closed)?.finish().map(|_| true).map_err(map_io)
    }
    fn read_from_user(&self, data: &mut [u8]) -> Result<usize, PlaneFault> {
        self.pipe.as_ref().ok_or(PlaneFault::Closed)?.read(data, POLL).map_err(map_io)
    }
    fn write_to_user(&self, data: &[u8]) -> Result<usize, PlaneFault> {
        self.pipe.as_ref().ok_or(PlaneFault::Closed)?
            .write_some(data, SEND_TIMEOUT)
            .map_err(map_io)
    }
}

struct UdpFlow {
    inbound: Arc<Mutex<mpsc::Receiver<Vec<u8>>>>,
    direct: Arc<Mutex<Option<Box<dyn DatagramUplink>>>>,
    reply: Arc<UdpReply>,
    address: String,
}

struct UdpReply {
    connection: quinn::Connection,
    session: u32,
    packet: Arc<AtomicU16>,
    activity: Weak<UdpActivity>,
}

struct UdpActivity {
    last: Mutex<Instant>,
    idle: Duration,
}

impl UdpActivity {
    fn is_recent(&self, now: Instant) -> bool {
        let last = *self.last.lock().expect("Hy2 UDP activity");
        now.saturating_duration_since(last) < self.idle
    }

    fn record(&self, now: Instant) {
        let mut last = self.last.lock().expect("Hy2 UDP activity");
        // A reply and its request can finish publishing in either order.
        *last = (*last).max(now);
    }
}

impl InboundStream for UdpFlow {
    fn check_datagram(&self) -> Result<(), PlaneFault> {
        self.reply.active().map(|_| ())
    }

    fn direct_datagram(&self) -> Option<DirectDatagram> {
        let queue = self.inbound.clone();
        let direct = self.direct.clone();
        let reply = self.reply.clone();
        let target = self.reply.clone();
        Some(DirectDatagram {
            install: Box::new(move |uplink| {
                let mut direct = direct.lock().expect("Hy2 UDP route");
                let mut queue = queue.lock().expect("Hy2 UDP receive");
                target.active()?;
                if queue.is_closed() {
                    return Err(PlaneFault::Closed);
                }
                while let Ok(packet) = queue.try_recv() {
                    match uplink.send(&packet) {
                        Ok(()) | Err(PlaneFault::Again) => {}
                        Err(error) => return Err(error),
                    }
                }
                *direct = Some(uplink);
                Ok(())
            }),
            reply: Box::new(move |source, payload| {
                reply.send(&source.to_string(), payload).map(|_| ())
            }),
        })
    }

    fn read_from_user(&self, data: &mut [u8]) -> Result<usize, PlaneFault> {
        let mut inbound = self.inbound.lock().expect("Hy2 UDP receive");
        let packet = quic::block(POLL, async {
            inbound
                .recv()
                .await
                .ok_or(io::Error::from(io::ErrorKind::BrokenPipe))
        })
        .map_err(map_io)?;
        self.check_datagram()?;
        let out = data.get_mut(..packet.len()).ok_or(PlaneFault::Transport)?;
        out.copy_from_slice(&packet);
        Ok(out.len())
    }
    fn write_to_user(&self, data: &[u8]) -> Result<usize, PlaneFault> {
        self.reply.send(&self.address, data)
    }
    fn write_datagram_to_user(&self, data: &[u8], source: SocketAddr) -> Result<usize, PlaneFault> {
        self.reply.send(&source.to_string(), data)
    }
}

impl UdpReply {
    fn active(&self) -> Result<Arc<UdpActivity>, PlaneFault> {
        self.activity
            .upgrade()
            .filter(|activity| activity.is_recent(Instant::now()))
            .ok_or(PlaneFault::Closed)
    }

    fn send(&self, source: &str, data: &[u8]) -> Result<usize, PlaneFault> {
        let activity = self.active()?;
        if !quic::try_send_datagram(&self.connection, self.session, &self.packet, source, data)
            .map_err(map_io)?
        {
            return Err(PlaneFault::Again);
        }
        activity.record(Instant::now());
        Ok(data.len())
    }
}

struct UdpPipe {
    sender: mpsc::Sender<Vec<u8>>,
    direct: Arc<Mutex<Option<Box<dyn DatagramUplink>>>>,
    activity: Arc<UdpActivity>,
}

impl UdpPipe {
    fn is_live(&self) -> bool {
        match self.direct.lock().expect("Hy2 UDP route").as_deref() {
            Some(uplink) => uplink.is_live(),
            None => !self.sender.is_closed(),
        }
    }

    fn send<'a>(&self, payload: Cow<'a, [u8]>, now: Instant) -> Result<(), Cow<'a, [u8]>> {
        // The timer can run several seconds after the actual idle deadline.
        // A packet arriving in that gap needs a fresh target and account check.
        if !self.activity.is_recent(now) {
            return Err(payload);
        }
        let direct = self.direct.lock().expect("Hy2 UDP route");
        match direct.as_deref() {
            Some(uplink) => match uplink.send(&payload) {
                Ok(()) => {}
                Err(PlaneFault::Again) => return Ok(()),
                Err(_) => return Err(payload),
            },
            None => {
                // Skip copying a packet when the setup or fallback queue is full.
                match self.sender.try_reserve() {
                    Ok(permit) => permit.send(payload.into_owned()),
                    Err(mpsc::error::TrySendError::Full(_)) => return Ok(()),
                    Err(mpsc::error::TrySendError::Closed(_)) => return Err(payload),
                }
            }
        }
        self.activity.record(now);
        Ok(())
    }
}

struct UdpSession {
    group: Arc<DatagramSession>,
    packet: Arc<AtomicU16>,
    targets: HashMap<String, UdpPipe>,
}

impl UdpSession {
    fn new() -> Self {
        Self {
            group: Arc::new(
                DatagramSession::new(true).with_executor(tokio::runtime::Handle::current()),
            ),
            packet: Arc::new(AtomicU16::new(1)),
            targets: HashMap::new(),
        }
    }
}

async fn serve_udp(
    connection: quinn::Connection,
    user: Identity,
    tag: NodeTag,
    ready: Incoming,
    idle: Duration,
) {
    let mut fragments = datagram::Reassembler::default();
    let mut tick = tokio::time::interval(idle.min(Duration::from_secs(5)));
    let mut sessions = HashMap::<u32, UdpSession>::new();
    let mut flow_count = 0;
    loop {
        tokio::select! {
            _ = tick.tick() => sessions.retain(|_, session| {
                let before = session.targets.len();
                session.targets.retain(|_, flow| flow.is_live() && flow.activity.is_recent(Instant::now()));
                flow_count -= before - session.targets.len();
                !session.targets.is_empty()
            }),
            wire = connection.read_datagram() => {
                let Ok(wire) = wire else { return; };
                let Ok(piece) = datagram::Packet::read(&wire) else { continue; };
                let now = Instant::now();
                let (session, address, mut payload) = if piece.count == 1 {
                    (piece.session, Cow::Borrowed(piece.address), Cow::Borrowed(piece.payload))
                } else {
                    let Some(packet) = fragments.push(piece, now) else { continue; };
                    (packet.session, Cow::Owned(packet.address), Cow::Owned(packet.payload))
                };
                let existing = sessions.get(&session).and_then(|group| group.targets.get(address.as_ref()));
                if let Some(flow) = existing {
                    payload = match flow.send(payload, now) {
                        Ok(()) => continue,
                        Err(payload) => payload,
                    };
                }
                // An already handed-off target keeps its flow. Opening a new
                // target or replacing a closed one requires a current account.
                if !user.is_current() || (flow_count >= MAX_UDP_FLOWS && existing.is_none()) { continue; }
                let (host, port) = split_address(&address).expect("parsed Hy2 destination");
                let Ok(destination) = Destination::new(host, port, Transport::Udp) else { continue; };
                let (sender, inbound) = mpsc::channel(64);
                let _ = sender.try_send(payload.into_owned());
                let activity = Arc::new(UdpActivity { last: Mutex::new(now), idle });
                let direct = Arc::new(Mutex::new(None));
                let address = address.into_owned();
                let group = sessions.entry(session).or_insert_with(UdpSession::new);
                let mut handoff = Handoff::new(tag.clone(), user.email.clone(), destination, Box::new(UdpFlow {
                    inbound: Arc::new(Mutex::new(inbound)),
                    direct: direct.clone(),
                    address: address.clone(),
                    reply: Arc::new(UdpReply {
                        connection: connection.clone(), session,
                        packet: group.packet.clone(), activity: Arc::downgrade(&activity),
                    }),
                }));
                handoff.set_peer(connection.remote_address());
                handoff.set_datagram_session(group.group.clone());
                let pending = Pending {
                    generation: user.generation.clone(),
                    target: Some(Arc::downgrade(&activity)),
                    handoff,
                };
                if ready.queued(ready.sender().try_send(pending)).is_ok() {
                    if group.targets.insert(address, UdpPipe { sender, direct, activity }).is_none() {
                        flow_count += 1;
                    }
                } else if group.targets.is_empty() {
                    sessions.remove(&session);
                }
            }
        }
    }
}

fn map_io(error: io::Error) -> PlaneFault {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => PlaneFault::Again,
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionReset => PlaneFault::Closed,
        _ => PlaneFault::Transport,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Stream;

    impl InboundStream for Stream {
        fn read_from_user(&self, _: &mut [u8]) -> Result<usize, PlaneFault> {
            Err(PlaneFault::Again)
        }

        fn write_to_user(&self, buf: &[u8]) -> Result<usize, PlaneFault> {
            Ok(buf.len())
        }
    }

    #[test]
    fn full_udp_queue_drops_only_one_packet_without_extending_the_deadline() {
        let start = Instant::now();
        let idle = Duration::from_secs(10);
        let (sender, mut inbound) = mpsc::channel(1);
        let flow = UdpPipe {
            sender,
            direct: Arc::new(Mutex::new(None)),
            activity: Arc::new(UdpActivity { last: Mutex::new(start), idle }),
        };
        flow.send(Cow::Borrowed(b"first"), start).unwrap();
        flow.send(Cow::Borrowed(b"full"), start + Duration::from_secs(9)).unwrap();
        assert_eq!(inbound.try_recv().unwrap(), b"first");
        // Even if the cleanup tick has not run, the caller must authenticate
        // again before opening a new target. No late packet reaches this queue.
        let late = flow.send(Cow::Borrowed(b"late"), start + idle).unwrap_err();
        assert_eq!(late.as_ref(), b"late");
        assert!(inbound.try_recv().is_err());
    }

    #[test]
    fn refused_direct_udp_does_not_renew_or_remove_the_route() {
        struct Direct(AtomicBool);

        impl DatagramUplink for Direct {
            fn send(&self, _: &[u8]) -> Result<(), PlaneFault> {
                if self.0.swap(false, Ordering::Relaxed) {
                    Err(PlaneFault::Again)
                } else {
                    Ok(())
                }
            }
            fn is_live(&self) -> bool { true }
        }

        let start = Instant::now();
        let idle = Duration::from_secs(10);
        let flow = UdpPipe {
            sender: mpsc::channel(1).0,
            direct: Arc::new(Mutex::new(Some(Box::new(Direct(AtomicBool::new(true)))))),
            activity: Arc::new(UdpActivity { last: Mutex::new(start), idle }),
        };
        flow.send(Cow::Borrowed(b"blocked"), start + Duration::from_secs(1)).unwrap();
        assert!(!flow.activity.is_recent(start + idle));
        assert!(flow.is_live());
        flow.send(Cow::Borrowed(b""), start + Duration::from_secs(2)).unwrap();
        assert!(flow.activity.is_recent(start + idle));
        flow.activity.record(start + Duration::from_secs(1));
        assert!(flow.activity.is_recent(start + idle + Duration::from_secs(1)));
        assert!(flow.send(Cow::Borrowed(b"late"), start + idle + Duration::from_secs(2)).is_err());
    }

    #[test]
    fn removing_and_readding_an_account_does_not_revive_queued_tcp_or_udp() {
        let (send, incoming) = mpsc::channel(8);
        let socket = quic::listen_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut node = Node {
            endpoint: quic::endpoint(socket, quinn::EndpointConfig::default(), None, None).unwrap(),
            users: Users::default(),
            incoming,
        };
        let email = UserEmail::parse("alice").unwrap();
        let mut settings = Settings::default();
        settings.insert_text("password", "example");
        let enqueue = |user: &Identity, transport, port, target| {
            let handoff = Handoff::new(
                NodeTag::parse("hy2").unwrap(),
                user.email.clone(),
                Destination::new("target.test", port, transport).unwrap(),
                Box::new(Stream),
            );
            assert!(send.try_send(Pending {
                generation: user.generation.clone(),
                target,
                handoff,
            }).is_ok());
        };

        node.add_user(&email, &settings).unwrap();
        let old = Identity::authenticate(&node.users, b"example").unwrap();
        enqueue(&old, Transport::Tcp, 80, None);
        let accepted = node.accept().unwrap();
        enqueue(&old, Transport::Tcp, 81, None);
        enqueue(&old, Transport::Udp, 53, None);
        node.remove_user(&email).unwrap();
        assert!(!old.is_current());
        assert!(Identity::authenticate(&node.users, b"example").is_none());
        node.add_user(&email, &settings).unwrap();
        let new = Identity::authenticate(&node.users, b"example").unwrap();
        assert!(new.is_current());
        assert!(!old.is_current());
        let expired = Arc::new(UdpActivity { last: Mutex::new(Instant::now()), idle: Duration::ZERO });
        let active = Arc::new(UdpActivity {
            last: Mutex::new(Instant::now()),
            idle: Duration::from_secs(60),
        });
        enqueue(&new, Transport::Udp, 54, Some(Weak::new()));
        enqueue(&new, Transport::Udp, 55, Some(Arc::downgrade(&expired)));
        enqueue(&new, Transport::Udp, 5353, Some(Arc::downgrade(&active)));
        assert_eq!(node.accept().unwrap().destination().port(), 5353);
        assert!(matches!(node.accept(), Err(OpenError::Again)));
        assert_eq!(accepted.stream().write_to_user(b"still open"), Ok(10));
    }
}
