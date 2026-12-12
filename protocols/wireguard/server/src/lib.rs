use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::time::Duration;

use kerlico_shared::dispatch;
use kerlico_shared::{
    Accept, Destination, Handoff, InboundStream, ListenAddr, NodeTag, OpenError, PlaneFault,
    Settings, Transport, UserEmail,
};
use kerlico_wg::{Hub, HubEvent, Incoming, IpNet, PeerId, Pipe, Protocol, Stack};

const POLL: Duration = Duration::from_millis(5);

struct Node {
    tag: NodeTag,
    command: SyncSender<Command>,
    ready: Receiver<(UserEmail, Incoming)>,
    ipv4: bool,
}

struct Config {
    email: UserEmail,
    key: [u8; 32],
    preshared: Option<[u8; 32]>,
    keepalive: u16,
    allowed: Vec<IpNet>,
    endpoint: Option<SocketAddr>,
}

const QUEUE_WAIT: Duration = Duration::from_secs(3);

enum Change {
    Add(Config),
    Remove(UserEmail),
}

struct Command {
    change: Change,
    reply: dispatch::Reply<Result<(), OpenError>>,
}

impl Node {
    fn change(&self, change: Change, wait: Duration) -> Result<(), OpenError> {
        dispatch::request(wait, |reply| {
            let _ = self.command.try_send(Command { change, reply });
        })
        .map_err(|_| OpenError::Transport)?
    }
}

impl Accept for Node {
    fn add_user(&mut self, email: &UserEmail, account: &Settings) -> Result<(), OpenError> {
        if account.keys().any(|item| {
            !matches!(
                item,
                "publicKey" | "presharedKey" | "allowedIPs" | "persistentKeepalive" | "endpoint"
            )
        }) {
            return Err(OpenError::Settings);
        }
        let key =
            kerlico_wireguard::key(account.text("publicKey")?).map_err(|_| OpenError::Settings)?;
        let preshared = account
            .optional_text("presharedKey")?
            .map(kerlico_wireguard::key)
            .transpose()
            .map_err(|_| OpenError::Settings)?;
        let allowed: Vec<String> =
            serde_json::from_str(account.text("allowedIPs")?).map_err(|_| OpenError::Settings)?;
        let allowed = kerlico_wireguard::prefixes(&allowed).map_err(|_| OpenError::Settings)?;
        let keepalive = account
            .optional_text("persistentKeepalive")?
            .unwrap_or("0")
            .parse()
            .map_err(|_| OpenError::Settings)?;
        let endpoint: Option<SocketAddr> = account
            .optional_text("endpoint")?
            .map(kerlico_wg::parse_endpoint)
            .transpose()
            .map_err(|_| OpenError::Settings)?;
        if endpoint.is_some_and(|endpoint| endpoint.port() == 0 || endpoint.is_ipv4() != self.ipv4)
        {
            return Err(OpenError::Settings);
        }
        self.change(
            Change::Add(Config {
                email: email.clone(),
                key,
                preshared,
                keepalive,
                allowed,
                endpoint,
            }),
            QUEUE_WAIT,
        )
    }

    fn remove_user(&mut self, email: &UserEmail) -> Result<(), OpenError> {
        self.change(Change::Remove(email.clone()), QUEUE_WAIT)
    }

    fn accept(&mut self) -> Result<Handoff, OpenError> {
        loop {
            let (email, incoming) = self.ready.try_recv().map_err(|error| match error {
                TryRecvError::Empty => OpenError::Again,
                TryRecvError::Disconnected => OpenError::Transport,
            })?;
            // remove_peer closes the original pipe before acknowledging removal,
            // even when the same email and key are immediately registered again.
            if incoming.pipe.is_closed() {
                continue;
            }
            let transport = match incoming.protocol {
                Protocol::Tcp => Transport::Tcp,
                Protocol::Udp => Transport::Udp,
            };
            let Ok(destination) = Destination::new(
                incoming.target.ip().to_string(),
                incoming.target.port(),
                transport,
            ) else {
                continue;
            };
            let mut handoff = Handoff::new(
                self.tag.clone(),
                email,
                destination,
                Box::new(Flow(incoming.pipe)),
            );
            handoff.set_peer(incoming.endpoint);
            return Ok(handoff);
        }
    }
}

pub fn listen(
    tag: &NodeTag,
    bind: &ListenAddr,
    settings: &Settings,
) -> Result<Box<dyn Accept>, OpenError> {
    if settings
        .keys()
        .any(|item| !matches!(item, "privateKey" | "mtu"))
    {
        return Err(OpenError::Settings);
    }
    let key =
        kerlico_wireguard::key(settings.text("privateKey")?).map_err(|_| OpenError::Settings)?;
    let mtu = settings
        .optional_text("mtu")?
        .unwrap_or("1420")
        .parse()
        .map_err(|_| OpenError::Settings)?;
    let hub = Hub::with_mtu(key, mtu).map_err(|_| OpenError::Settings)?;
    let stack = Stack::new(mtu).map_err(|_| OpenError::Settings)?;
    let address = bind.socket_addr();
    let socket = open_socket(address).map_err(|_| OpenError::Transport)?;
    let (tx, command) = mpsc::sync_channel(64);
    let (ready, rx) = dispatch::sync_channel(256, settings.dispatch_wake());
    std::thread::Builder::new()
        .name("kerlico-wireguard-node".into())
        .spawn(move || run(socket, hub, stack, command, ready))
        .map_err(|_| OpenError::Transport)?;
    Ok(Box::new(Node {
        tag: tag.clone(),
        command: tx,
        ready: rx,
        ipv4: address.is_ipv4(),
    }))
}

fn open_socket(address: SocketAddr) -> io::Result<UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(address),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.bind(&address.into())?;
    let socket: UdpSocket = socket.into();
    socket.set_read_timeout(Some(POLL))?;
    socket.set_write_timeout(Some(POLL))?;
    Ok(socket)
}

fn run(
    socket: UdpSocket,
    mut hub: Hub,
    mut stack: Stack,
    command: Receiver<Command>,
    ready: dispatch::SyncSender<(UserEmail, Incoming)>,
) {
    let mut accounts: HashMap<UserEmail, PeerId> = HashMap::new();
    let mut peers: HashMap<PeerId, UserEmail> = HashMap::new();
    let mut wire = vec![0; 65_535];
    loop {
        for _ in 0..64 {
            let Command { change, reply } = match command.try_recv() {
                Ok(cmd) => cmd,
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return,
            };
            reply.apply(|| match change {
                Change::Add(config) => {
                    if accounts.contains_key(&config.email) {
                        return Err(OpenError::Settings);
                    }
                    let id = hub
                        .add(
                            config.key,
                            config.preshared,
                            config.keepalive,
                            config.allowed,
                            config.endpoint,
                        )
                        .map_err(|_| OpenError::Settings)?;
                    accounts.insert(config.email.clone(), id);
                    peers.insert(id, config.email);
                    Ok(())
                }
                Change::Remove(email) => {
                    let id = accounts.remove(&email).ok_or(OpenError::Settings)?;
                    peers.remove(&id);
                    hub.remove(id);
                    stack.remove_peer(id);
                    Ok(())
                }
            });
        }
        let offer = |incoming: Incoming| {
            let Some(email) = peers.get(&incoming.peer) else {
                return;
            };
            let _ = ready.try_send((email.clone(), incoming));
        };
        match socket.recv_from(&mut wire) {
            Ok((len, from)) => hub.receive(from, &wire[..len], |event| match event {
                HubEvent::Datagram(peer, data) => {
                    let _ = socket.send_to(&data, peer);
                }
                HubEvent::Packet(peer, source, data) => {
                    if let Some(incoming) = stack.receive(peer, source, &data) {
                        offer(incoming);
                    }
                }
            }),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionRefused
                ) => {}
            Err(_) => return,
        }
        stack.poll(offer, |peer, packet| {
            if let Some(HubEvent::Datagram(remote, wire)) = hub.send_to(peer, &packet) {
                let _ = socket.send_to(&wire, remote);
            }
        });
        hub.tick(|event| {
            if let HubEvent::Datagram(remote, wire) = event {
                let _ = socket.send_to(&wire, remote);
            }
        });
    }
}

struct Flow(Pipe);

impl InboundStream for Flow {
    fn check_datagram(&self) -> Result<(), PlaneFault> {
        if self.0.is_closed() { Err(PlaneFault::Closed) } else { Ok(()) }
    }

    fn read_from_user(&self, buf: &mut [u8]) -> Result<usize, PlaneFault> {
        match self.0.read(buf).map_err(fault) {
            Err(PlaneFault::Again) => {
                std::thread::sleep(POLL);
                self.0.read(buf).map_err(fault)
            }
            result => result,
        }
    }
    fn write_to_user(&self, buf: &[u8]) -> Result<usize, PlaneFault> {
        self.0.write(buf).map_err(|error| match error.kind() {
            io::ErrorKind::InvalidInput => PlaneFault::Again, // Oversized UDP packet.
            _ => fault(error),
        })
    }
    fn finish_to_user(&self) -> Result<bool, PlaneFault> {
        Ok(self.0.finish())
    }
    fn report_connect(&self, connected: Result<(), OpenError>) -> Result<(), PlaneFault> {
        if connected.is_err() {
            self.0.abort();
        }
        Ok(())
    }
}

fn fault(error: io::Error) -> PlaneFault {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => PlaneFault::Again,
        io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::UnexpectedEof => PlaneFault::Closed,
        _ => PlaneFault::Transport,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timed_out_add_is_not_applied_when_the_worker_resumes() -> io::Result<()> {
        let (command, pending) = mpsc::sync_channel(2);
        let (tx, ready) = dispatch::sync_channel(2, None);
        let mut node = Node {
            tag: NodeTag::parse("wg").unwrap(),
            command,
            ready,
            ipv4: true,
        };
        let email = UserEmail::parse("alice").unwrap();
        let mut account = Settings::default();
        account.insert_text("publicKey", "23".repeat(32));
        account.insert_text("allowedIPs", r#"["10.0.0.2/32"]"#);
        let change = Change::Add(Config {
            email: email.clone(),
            key: [0x23; 32],
            preshared: None,
            keepalive: 0,
            allowed: vec!["10.0.0.2/32".parse().unwrap()],
            endpoint: None,
        });
        assert_eq!(node.change(change, Duration::ZERO), Err(OpenError::Transport));

        // The worker only starts after the first request has timed out.
        let socket = open_socket("127.0.0.1:0".parse().unwrap())?;
        let hub = Hub::new([17; 32])?;
        let stack = Stack::new(1420)?;
        let worker = std::thread::spawn(move || run(socket, hub, stack, pending, tx));
        assert_eq!(node.remove_user(&email), Err(OpenError::Settings));
        assert_eq!(node.add_user(&email, &account), Ok(()));
        assert_eq!(
            node.change(Change::Remove(email.clone()), Duration::ZERO),
            Err(OpenError::Transport)
        );
        assert_eq!(node.remove_user(&email), Ok(()));
        drop(node);
        worker.join().unwrap();
        Ok(())
    }

    #[test]
    fn accept_skips_queued_flows_from_a_removed_peer() -> io::Result<()> {
        let (tx, ready) = mpsc::sync_channel(2);
        let mut node = Node {
            tag: NodeTag::parse("wg").unwrap(),
            command: mpsc::sync_channel(1).0,
            ready,
            ipv4: true,
        };
        let email = UserEmail::parse("alice").unwrap();
        let mut stack = Stack::new(1280)?;
        // Empty UDP datagram from 10.0.0.2:1234 to 192.0.2.1:53.
        let udp = [
            0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0xae, 0xce, 10, 0, 0, 2, 192, 0, 2, 1,
            4, 210, 0, 53, 0, 8, 0, 0,
        ];
        let first = "127.0.0.1:5001".parse().unwrap();
        let second = "127.0.0.1:5002".parse().unwrap();
        let old = stack.receive(PeerId::SINGLE, first, &udp).unwrap();
        assert!(tx.try_send((email.clone(), old)).is_ok());
        stack.remove_peer(PeerId::SINGLE);
        let fresh = stack.receive(PeerId::SINGLE, second, &udp).unwrap();
        assert!(tx.try_send((email.clone(), fresh)).is_ok());
        let handoff = node.accept().unwrap();
        assert_eq!(handoff.user(), &email);
        assert_eq!(handoff.peer(), Some(second));
        assert_eq!(handoff.stream().read_from_user(&mut [0; 1]).unwrap(), 0);
        assert!(matches!(node.accept(), Err(OpenError::Again)));
        stack.remove_peer(PeerId::SINGLE);
        let next = stack.receive(PeerId::SINGLE, second, &udp).unwrap();
        assert!(tx.try_send((email, next)).is_ok());
        let mut sniffed = node.accept().unwrap();
        assert_eq!(sniffed.read_into_prefix(&mut [0]), Ok(0));
        stack.remove_peer(PeerId::SINGLE);
        assert_eq!(sniffed.stream().read_from_user(&mut [0]), Err(PlaneFault::Closed));
        Ok(())
    }
}
