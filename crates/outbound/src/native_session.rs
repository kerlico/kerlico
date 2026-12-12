//! Native UDP carriers shared by all destinations in an inbound session.

use std::collections::HashMap;
use std::future::pending;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use kerlico_shared::{
    DatagramReply, DatagramSession, DatagramUplink, InboundStream, OpenError, PlaneFault,
    TrafficCounters,
};

use crate::copy::{self, PipeWrite};
use crate::DialTarget;

use crate::datagram_mux::{DirectSink, Mux, Route, IO_WAIT};

const SESSION_CHECK: Duration = Duration::from_secs(1);

#[derive(Default)]
pub(crate) struct Sessions {
    entries: Mutex<HashMap<usize, Weak<Carrier>>>,
    pending: Arc<AtomicUsize>,
}

struct Carrier {
    session: Weak<DatagramSession>,
    socket: UdpSocket,
    family_v6: bool,
    mux: Arc<Mux<SocketAddr>>,
    receiving: AtomicBool,
}

// The reactor can cancel the receiver without polling its future again.
// Own the cleanup before spawning so even an unpolled task retires its routes.
struct Receiving(Arc<Carrier>);

impl Drop for Receiving {
    fn drop(&mut self) {
        self.0.receiving.store(false, Ordering::Release);
        self.0.mux.close();
    }
}

impl Sessions {
    pub(crate) fn dial(
        &self,
        session: Arc<DatagramSession>,
        target: &DialTarget,
        stream: &dyn InboundStream,
        flow: copy::Flow<'_>,
        detached: bool,
    ) -> Result<(), OpenError> {
        let (address, carrier) = copy::report_connect(
            stream,
            (|| {
                let address = target
                    .addresses
                    .iter()
                    .copied()
                    .find(|addr| addr.is_ipv4() == flow.exit.is_v4())
                    .ok_or(OpenError::Transport)?;
                let carrier = self.carrier(&session).map_err(|_| OpenError::Transport)?;
                if !carrier.family_v6 && address.is_ipv6() {
                    return Err(OpenError::Transport);
                }
                Ok((address, carrier))
            })(),
        )?;
        if detached {
            if let (Some(executor), Some(direct)) = (session.executor(), stream.direct_datagram()) {
                let state = Arc::new(DirectState {
                    pace: copy::Pace::new(),
                    counters: flow.traffic.bind(flow.user, flow.node, flow.exit.tag()),
                    closed: AtomicBool::new(false),
                });
                let install = move || {
                    if !carrier.receiving.load(Ordering::Acquire) {
                        return Err(OpenError::Transport);
                    }
                    let route = carrier.mux.register_direct(
                        address,
                        Box::new(DirectRead {
                            address,
                            reply: direct.reply,
                            state: state.clone(),
                        }),
                    )?;
                    let write = Write::new(address, carrier, route.id);
                    (direct.install)(Box::new(DirectWrite {
                        write,
                        _route: route,
                        state,
                    }))
                    .map_err(|_| OpenError::Transport)
                };
                if tokio::runtime::Handle::try_current().is_ok_and(|current| current.id() == executor.id()) {
                    return install();
                }
                let (done, result) = mpsc::sync_channel(1);
                executor.spawn(async move {
                    let _ = done.send(install());
                });
                return result.recv().unwrap_or(Err(OpenError::Transport));
            }
        }
        let (id, read) = carrier.mux.register(address)?;
        let write = Write::new(address, carrier, id);
        drop(session);
        copy::bridge(stream, write, read, flow)
    }

    fn carrier(&self, session: &Arc<DatagramSession>) -> io::Result<Arc<Carrier>> {
        let owner = Arc::downgrade(session);
        let key = Arc::as_ptr(session) as usize;
        let mut entries = self.entries.lock().expect("UDP sessions");
        entries.retain(|_, carrier| carrier.strong_count() != 0);
        if let Some(carrier) = entries
            .get(&key)
            .and_then(Weak::upgrade)
            .filter(|item| item.session.ptr_eq(&owner) && item.receiving.load(Ordering::Acquire))
        {
            return Ok(carrier);
        }
        let (socket, family_v6) = match dual_socket() {
            Ok(socket) => (socket, true),
            Err(_) => (UdpSocket::bind("0.0.0.0:0")?, false),
        };
        if session.executor().is_some() {
            #[cfg(target_os = "linux")]
            kerlico_shared::grow_udp_carrier_receive_buffer(&socket);
            #[cfg(not(target_os = "linux"))]
            let _ = socket2::SockRef::from(&socket).set_recv_buffer_size(256 * 1024);
        }
        socket.set_write_timeout(Some(IO_WAIT))?;
        let incoming = socket.try_clone()?;
        incoming.set_nonblocking(true)?;
        let runtime = match session.executor() {
            Some(executor) => executor,
            None => runtime()?,
        };
        let incoming = {
            let _guard = runtime.enter();
            tokio::net::UdpSocket::from_std(incoming)?
        };
        let carrier = Arc::new(Carrier {
            session: owner,
            socket,
            family_v6,
            mux: Mux::new(session.allows_other_sources(), self.pending.clone()),
            receiving: AtomicBool::new(true),
        });
        entries.insert(key, Arc::downgrade(&carrier));
        runtime.spawn(dispatch(incoming, Receiving(carrier.clone())));
        Ok(carrier)
    }
}

fn dual_socket() -> io::Result<UdpSocket> {
    let socket = crate::network::dual_stack_udp_socket()?;
    let address = SocketAddr::from(([0; 8], 0));
    socket.bind(&address.into())?;
    Ok(socket.into())
}

fn runtime() -> io::Result<&'static tokio::runtime::Handle> {
    static RUNTIME: OnceLock<io::Result<tokio::runtime::Handle>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()?;
            let handle = runtime.handle().clone();
            std::thread::Builder::new()
                .name("kerlico-udp-sessions".into())
                .spawn(move || runtime.block_on(pending::<()>()))?;
            Ok(handle)
        })
        .as_ref()
        .map_err(|error| io::Error::new(error.kind(), error.to_string()))
}

async fn dispatch(socket: tokio::net::UdpSocket, receiver: Receiving) {
    let carrier = &receiver.0;
    // Receivers on the same thread share scratch space. Only queued routes
    // need a separate payload buffer.
    thread_local! {
        static BUFFER: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0; 65_536]);
    }
    let mut maintenance = tokio::time::interval(SESSION_CHECK);
    'session: while carrier.session.strong_count() != 0 {
        tokio::select! {
            biased;
            _ = maintenance.tick() => {
                carrier.mux.prune_idle();
                continue;
            },
            ready = socket.readable() => if ready.is_err() { break },
        }
        for _ in 0..32 {
            let result = BUFFER.with(|buffer| {
                let mut buffer = buffer.borrow_mut();
                socket.try_recv_from(&mut buffer).map(|(n, address)| {
                    let address = match address {
                        SocketAddr::V6(v6) => v6
                            .ip()
                            .to_ipv4_mapped()
                            .map_or(address, |ip| SocketAddr::from((ip, v6.port()))),
                        SocketAddr::V4(_) => address,
                    };
                    carrier.mux.deliver(&address, Some(address), &buffer[..n]);
                })
            });
            if let Err(error) = result {
                match error.kind() {
                    io::ErrorKind::WouldBlock => continue 'session,
                    io::ErrorKind::Interrupted
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionRefused => {}
                    _ => break 'session,
                }
            }
        }
        tokio::task::yield_now().await;
    }
}

struct Write {
    address: SocketAddr,
    carrier: Arc<Carrier>,
    id: u64,
}

impl Write {
    fn new(address: SocketAddr, carrier: Arc<Carrier>, id: u64) -> Self {
        let address = match address {
            SocketAddr::V4(ip) if carrier.family_v6 => {
                SocketAddr::from((ip.ip().to_ipv6_mapped(), ip.port()))
            }
            address => address,
        };
        Self {
            address,
            carrier,
            id,
        }
    }

    fn send(&self, data: &[u8]) -> io::Result<()> {
        if !self.carrier.receiving.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let size = self.carrier.socket.send_to(data, self.address)?;
        if size != data.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        self.carrier.mux.mark_sent(self.id);
        Ok(())
    }
}

impl PipeWrite for Write {
    fn write_pipe(&mut self, data: &[u8]) -> Result<usize, OpenError> {
        let deadline = std::time::Instant::now() + IO_WAIT;
        loop {
            match self.send(data) {
                Ok(()) => return Ok(data.len()),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(error) if kerlico_shared::udp_send_refused(&error) => return Err(OpenError::Again),
                Err(_) => return Err(OpenError::Transport),
            }
        }
    }
}

struct DirectState {
    pace: copy::Pace,
    counters: TrafficCounters,
    closed: AtomicBool,
}

impl DirectState {
    fn is_live(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && !self.pace.idle()
    }
}

struct DirectRead {
    address: SocketAddr,
    reply: DatagramReply,
    state: Arc<DirectState>,
}

impl DirectSink for DirectRead {
    fn is_live(&self) -> bool {
        self.state.is_live()
    }

    fn deliver(&self, source: Option<SocketAddr>, payload: &[u8]) {
        match (self.reply)(source.unwrap_or(self.address), payload) {
            Ok(()) => {
                self.state.counters.add_downlink(payload.len() as u64);
                self.state.pace.mark();
            }
            Err(PlaneFault::Again) => {}
            Err(PlaneFault::Closed | PlaneFault::Transport) => {
                self.state.closed.store(true, Ordering::Release);
            }
        }
    }
}

struct DirectWrite {
    write: Write,
    _route: Route<SocketAddr>,
    state: Arc<DirectState>,
}

impl DatagramUplink for DirectWrite {
    fn send(&self, payload: &[u8]) -> Result<(), PlaneFault> {
        if !self.is_live() {
            return Err(PlaneFault::Closed);
        }
        match self.write.send(payload) {
            Ok(()) => {
                self.state.pace.mark();
                self.state.counters.add_uplink(payload.len() as u64);
                Ok(())
            }
            Err(error) if kerlico_shared::udp_send_refused(&error) => Err(PlaneFault::Again),
            Err(_) => Err(PlaneFault::Transport),
        }
    }

    fn is_live(&self) -> bool {
        self.write.carrier.receiving.load(Ordering::Acquire) && self.state.is_live()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::copy::{PipeRead, ReadEvent};
    use std::sync::atomic::AtomicU64;

    #[test]
    fn cancelling_the_receiver_before_first_poll_retires_existing_routes() -> io::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let _entered = runtime.enter();
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let target = socket.local_addr()?;
        socket.set_nonblocking(true)?;
        let incoming = tokio::net::UdpSocket::from_std(socket.try_clone()?)?;
        let carrier = Arc::new(Carrier {
            session: Weak::new(),
            socket,
            family_v6: false,
            mux: Mux::new(false, Default::default()),
            receiving: AtomicBool::new(true),
        });
        let (id, mut reader) = carrier.mux.register(target).unwrap();
        let mut writer = Write::new(target, carrier.clone(), id);
        drop(dispatch(incoming, Receiving(carrier.clone())));
        assert!(!carrier.receiving.load(Ordering::Acquire));
        assert!(matches!(reader.read_pipe(&mut [0]), Err(OpenError::Transport)));
        assert_eq!(writer.write_pipe(b"late"), Err(OpenError::Transport));
        assert!(carrier.mux.register(target).is_err());
        Ok(())
    }

    #[test]
    fn refused_packet_keeps_the_last_successful_route_and_counters() {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let target = peer.local_addr().unwrap();
        let carrier = Arc::new(Carrier {
            socket: UdpSocket::bind("127.0.0.1:0").unwrap(),
            family_v6: false,
            session: Weak::new(),
            mux: Mux::new(true, Default::default()),
            receiving: AtomicBool::new(true),
        });
        let (id, mut replies) = carrier.mux.register(target).unwrap();
        let mut queued = Write::new(target, carrier.clone(), id);
        let too_large = vec![0; 65_508];
        assert_eq!(queued.write_pipe(&too_large), Err(OpenError::Again));
        assert_eq!(queued.write_pipe(b""), Ok(0));
        let up = std::array::from_fn(|_| Arc::new(AtomicU64::new(0)));
        let state = Arc::new(DirectState {
            pace: copy::Pace::new(),
            counters: TrafficCounters::new(up.clone(), Default::default()),
            closed: AtomicBool::new(false),
        });
        let route = carrier.mux.register_direct(target, Box::new(DirectRead {
            address: target,
            reply: Box::new(|_, packet| match packet {
                b"slow" => Err(PlaneFault::Again),
                b"closed" => Err(PlaneFault::Closed),
                _ => Ok(()),
            }),
            state: state.clone(),
        })).unwrap();
        let direct = DirectWrite {
            write: Write::new(target, carrier.clone(), route.id),
            _route: route,
            state,
        };
        assert_eq!(direct.send(&too_large), Err(PlaneFault::Again));
        let other = "127.0.0.1:1".parse().unwrap();
        carrier.mux.deliver(&other, Some(other), b"reply");
        let mut buf = [0; 8];
        assert!(matches!(replies.read_pipe(&mut buf), Ok(ReadEvent::Datagram(5, _))));
        assert_eq!(&buf[..5], b"reply");
        assert_eq!(direct.send(b"next"), Ok(()));
        assert_eq!(peer.recv(&mut buf).unwrap(), 0);
        assert_eq!(peer.recv(&mut buf).unwrap(), 4);
        assert_eq!(&buf[..4], b"next");
        carrier.mux.deliver(&target, Some(target), b"slow");
        assert!(direct.is_live());
        carrier.mux.deliver(&target, Some(target), b"closed");
        assert_eq!(direct.send(b"late"), Err(PlaneFault::Closed));
        carrier.mux.deliver(&target, Some(target), b"queued");
        assert!(matches!(replies.read_pipe(&mut buf), Ok(ReadEvent::Datagram(6, _))));
        assert_eq!(&buf[..6], b"queued");
        assert!(up.iter().all(|count| count.load(Ordering::Relaxed) == 4));
    }
}
