use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use smoltcp::iface::{Interface, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State};
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv4Address, Ipv6Address, UdpPacket,
};

use crate::fragments::Reassembly;
use crate::stack::{fragment_udp, header, ipv6_transport, max_udp_payload, parse_ip, udp_packet};
use crate::{IpNet, PacketLink, PeerId, PeerKeys, Reserved};
use rand_core::{OsRng, RngCore};

pub struct Profile {
    pub private_key: [u8; 32],
    pub peer_public: [u8; 32],
    pub endpoint: SocketAddr,
    pub addresses: Vec<IpAddr>,
    pub reserved: [u8; 3],
    pub mtu: usize,
}

enum Op {
    // The reply owns the pipe even while queued. If the opener times out,
    // dropping the unclaimed reply tells the stack to reclaim the flow.
    OpenTcp(SocketAddr, Sender<io::Result<Pipe>>),
    OpenUdp(SocketAddr, Sender<io::Result<Pipe>>),
    BindUdp(Option<bool>, Sender<io::Result<DatagramPort>>),
}

const FLOW_BYTES: usize = 64 * 1024;
pub(crate) const FLOW_PACKETS: usize = 32;

pub(crate) struct Flow {
    stream: bool,
    incoming: VecDeque<u8>,
    pub(crate) packets: VecDeque<Vec<u8>>,
    outgoing: VecDeque<u8>,
    pub(crate) datagrams: VecDeque<Vec<u8>>,
    pub(crate) established: bool,
    pub(crate) failed: bool,
    pub(crate) closed: bool,
    pub(crate) dropped: bool,
    read_done: bool,
    write_done: bool,
    local: Option<SocketAddr>,
    remote: SocketAddr,
    opened: Instant,
    notify: Option<Arc<FlowNotify>>,
    reader_waiting: bool,
    writer_waiting: bool,
    pub(crate) udp_driver: Option<UdpDriver>,
}

pub(crate) type StackWake = Arc<dyn Fn() + Send + Sync>;
pub type UdpDriver = Box<
    dyn FnMut(&mut VecDeque<Vec<u8>>, Option<&mut [u8]>, &mut dyn FnMut(&[u8]) -> bool)
        -> io::Result<()>
        + Send,
>;

struct FlowNotify {
    readable: Condvar,
    writable: Condvar,
    wake_stack: StackWake,
}

impl Flow {
    pub(crate) fn new(stream: bool, remote: SocketAddr) -> Arc<Mutex<Self>> {
        Self::with_wake(stream, remote, None)
    }

    pub(crate) fn with_wake(
        stream: bool,
        remote: SocketAddr,
        wake: Option<StackWake>,
    ) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            stream,
            incoming: VecDeque::new(),
            packets: VecDeque::new(),
            outgoing: VecDeque::new(),
            datagrams: VecDeque::new(),
            established: !stream,
            failed: false,
            closed: false,
            dropped: false,
            read_done: false,
            write_done: false,
            local: None,
            remote,
            opened: Instant::now(),
            notify: wake.map(|wake_stack| {
                Arc::new(FlowNotify {
                    readable: Condvar::new(),
                    writable: Condvar::new(),
                    wake_stack,
                })
            }),
            reader_waiting: false,
            writer_waiting: false,
            udp_driver: None,
        }))
    }

    pub(crate) fn receive_udp(&mut self, packet: &[u8]) {
        if self.packets.len() < FLOW_PACKETS && !self.closed {
            let was_empty = self.packets.is_empty();
            self.packets.push_back(packet.to_vec());
            if was_empty {
                self.notify_reader();
            }
        }
    }

    fn notify_reader(&self) {
        if self.reader_waiting {
            self.notify
                .as_ref()
                .expect("waiting reader")
                .readable
                .notify_one();
        }
    }

    pub(crate) fn wake_stack(&self) {
        if let Some(notify) = &self.notify {
            (notify.wake_stack)();
        }
    }

    pub(crate) fn notify_writer(&self) {
        if self.writer_waiting {
            self.notify
                .as_ref()
                .expect("waiting writer")
                .writable
                .notify_one();
        }
    }

    fn read_pending(&self) -> bool {
        !self.failed
            && !self.closed
            && !self.read_done
            && self.incoming.is_empty()
            && self.packets.is_empty()
    }

    fn write_pending(&self, buf: &[u8]) -> bool {
        !self.closed
            && !self.failed
            && !self.write_done
            && if self.stream {
                !buf.is_empty() && self.outgoing.len() >= FLOW_BYTES
            } else {
                self.datagrams.len() >= FLOW_PACKETS
                    && buf.len() <= max_udp_payload(self.remote.ip())
            }
    }

    pub(crate) fn close(&mut self) {
        self.closed = true;
        // A removed UDP route must not deliver requests from its old peer.
        // TCP still drains any bytes received before a graceful close.
        if !self.stream {
            self.packets.clear();
            self.datagrams.clear();
        }
        self.notify_reader();
        self.notify_writer();
    }

    pub(crate) fn fail(&mut self) {
        self.failed = true;
        self.notify_reader();
        self.notify_writer();
    }
}

struct Live {
    flow: Arc<Mutex<Flow>>,
    handle: smoltcp::iface::SocketHandle,
    local_port: u16,
}

struct LiveUdp {
    local: Vec<SocketAddr>,
    kind: UdpKind,
}

type UdpPacketBody = (SocketAddr, Vec<u8>);
type ReplyChannel = Mutex<Option<SyncSender<UdpPacketBody>>>;

enum UdpKind {
    Connected(Arc<Mutex<Flow>>),
    Bound {
        requests: Receiver<UdpPacketBody>,
        replies: Arc<ReplyChannel>,
    },
}

struct DatagramPort {
    tx: SyncSender<UdpPacketBody>,
    rx: Mutex<Receiver<UdpPacketBody>>,
    // The engine owns the only strong handle. Either end can disconnect
    // blocked readers without waiting for the next packet or timer.
    replies: std::sync::Weak<ReplyChannel>,
}

impl DatagramPort {
    fn pair(capacity: usize) -> (Self, UdpKind) {
        let (tx, requests) = mpsc::sync_channel(capacity);
        let (sender, rx) = mpsc::sync_channel(capacity);
        let replies = Arc::new(Mutex::new(Some(sender)));
        let port = Self { tx, rx: Mutex::new(rx), replies: Arc::downgrade(&replies) };
        (port, UdpKind::Bound { requests, replies })
    }

    fn close(&self) {
        if let Some(replies) = self.replies.upgrade() {
            replies.lock().expect("WireGuard UDP replies").take();
        }
    }
}

impl Drop for DatagramPort {
    fn drop(&mut self) { self.close(); }
}

/// An unconnected UDP port in the userspace tunnel. Replies retain the actual source.
pub struct Datagrams {
    port: DatagramPort,
    ipv4: bool,
    ipv6: bool,
    allowed: Vec<IpNet>,
}

impl Datagrams {
    pub fn close(&self) { self.port.close(); }

    pub fn is_closed(&self) -> bool {
        self.port.replies.upgrade().is_none_or(|replies| {
            replies.lock().expect("WireGuard UDP replies").is_none()
        })
    }

    /// A landing accepts the packet once, on the first usable address. An
    /// unsupported address can be skipped, but all targets share the queue.
    pub fn send_to_any(
        &self,
        targets: impl IntoIterator<Item = SocketAddr>,
        data: &[u8],
    ) -> io::Result<()> {
        for target in targets {
            match self.send_to(target, data) {
                Err(error) if error.kind() == io::ErrorKind::InvalidInput => continue,
                result => return result,
            }
        }
        Err(io::ErrorKind::WouldBlock.into())
    }

    pub fn send_to(&self, target: SocketAddr, data: &[u8]) -> io::Result<()> {
        let replies = self.port.replies.upgrade().ok_or(io::ErrorKind::BrokenPipe)?;
        let open = replies.lock().expect("WireGuard UDP replies");
        if open.is_none() { return Err(io::ErrorKind::BrokenPipe.into()); }
        if target.port() == 0
            || !(if target.is_ipv4() {
                self.ipv4
            } else {
                self.ipv6
            })
            || !crate::packet::contains(&self.allowed, &target.ip())
            || data.len() > max_udp_payload(target.ip())
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.port.tx
            .try_send((target, data.to_vec()))
            .map_err(|error| match error {
                TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
                TrySendError::Disconnected(_) => io::ErrorKind::BrokenPipe.into(),
            })
    }

    pub fn recv_for(&self, timeout: Duration) -> io::Result<(SocketAddr, Vec<u8>)> {
        let rx = self.port.rx.lock().expect("WireGuard UDP port");
        let result = rx.recv_timeout(timeout);
        // A disconnected channel can still yield replies queued before close.
        if self.is_closed() { return Err(io::ErrorKind::BrokenPipe.into()); }
        result.map_err(|error| match error {
            mpsc::RecvTimeoutError::Timeout => io::ErrorKind::TimedOut.into(),
            mpsc::RecvTimeoutError::Disconnected => io::ErrorKind::BrokenPipe.into(),
        })
    }
}

pub struct Tunnel {
    cmd: Sender<Op>,
    has_v4: bool,
    has_v6: bool,
    allowed: Vec<IpNet>,
    running: Arc<AtomicBool>,
}

impl Tunnel {
    pub fn spawn(profile: Profile, socket: UdpSocket) -> io::Result<Self> {
        let mtu = profile.mtu.max(1280);
        let allowed = vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
        let keys = PeerKeys {
            private: profile.private_key,
            public: profile.peer_public,
            preshared: None,
            keepalive: 25,
        };
        let link = PacketLink::start_with_reserved(
            socket,
            profile.endpoint,
            keys,
            allowed,
            mtu,
            Reserved::Warp(profile.reserved),
        )?;
        Self::from_link(profile.addresses, mtu, link)
    }

    pub fn from_link(addresses: Vec<IpAddr>, mtu: usize, link: PacketLink) -> io::Result<Self> {
        let has_v4 = addresses.iter().any(|addr| addr.is_ipv4());
        let has_v6 = addresses.iter().any(|addr| addr.is_ipv6());
        if addresses.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let allowed = link.prefixes().to_vec();
        let (cmd, rx) = mpsc::channel();
        let running = Arc::new(AtomicBool::new(true));
        let alive = running.clone();
        thread::Builder::new()
            .name("kerlico-wireguard-stack".into())
            .spawn(move || {
                struct Done(Arc<AtomicBool>);
                impl Drop for Done {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::Release);
                    }
                }
                let _done = Done(alive);
                run(addresses, mtu, link, rx);
            })?;
        Ok(Self {
            cmd,
            has_v4,
            has_v6,
            allowed,
            running,
        })
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn connect_tcp(&self, addr: SocketAddr) -> io::Result<Pipe> {
        self.open(addr, true)
    }

    pub fn connect_udp(&self, addr: SocketAddr) -> io::Result<Pipe> {
        self.open(addr, false)
    }

    pub fn associate_udp(&self, ipv4: bool) -> io::Result<Datagrams> {
        self.bind_datagrams(Some(ipv4))
    }

    pub fn associate_all_udp(&self) -> io::Result<Datagrams> {
        self.bind_datagrams(None)
    }

    fn bind_datagrams(&self, family: Option<bool>) -> io::Result<Datagrams> {
        let ipv4 = self.has_v4 && family != Some(false);
        let ipv6 = self.has_v6 && family != Some(true);
        if !(ipv4 || ipv6) {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        let (reply, response) = mpsc::channel();
        self.cmd
            .send(Op::BindUdp(family, reply))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        let port = response
            .recv_timeout(Duration::from_secs(3))
            .map_err(|err| match err {
                mpsc::RecvTimeoutError::Timeout => io::ErrorKind::TimedOut,
                mpsc::RecvTimeoutError::Disconnected => io::ErrorKind::BrokenPipe,
            })??;
        Ok(Datagrams {
            port,
            ipv4,
            ipv6,
            allowed: self.allowed.clone(),
        })
    }

    fn open(&self, addr: SocketAddr, tcp: bool) -> io::Result<Pipe> {
        let missing = addr.is_ipv4() && !self.has_v4 || addr.is_ipv6() && !self.has_v6;
        if missing || !crate::packet::contains(&self.allowed, &addr.ip()) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "warp family",
            ));
        }
        let (tx, rx) = mpsc::channel();
        let op = if tcp {
            Op::OpenTcp(addr, tx)
        } else {
            Op::OpenUdp(addr, tx)
        };
        self.cmd
            .send(op)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "warp"))?;
        let pipe = rx
            .recv_timeout(Duration::from_secs(10))
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "warp"))??;
        let start = Instant::now();
        loop {
            let (established, failed) = {
                let flow = pipe.flow.lock().expect("flow");
                (flow.established, flow.failed || flow.closed)
            };
            if failed {
                return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "warp"));
            }
            if established {
                return Ok(pipe);
            }
            if start.elapsed() > Duration::from_secs(10) {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "warp"));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

pub struct Pipe {
    flow: Arc<Mutex<Flow>>,
}

impl Pipe {
    pub(crate) fn from_flow(flow: Arc<Mutex<Flow>>) -> Self {
        Self { flow }
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.flow.lock().expect("flow").local
    }

    /// A TCP half-close still permits a handoff in the other direction.
    pub fn is_closed(&self) -> bool {
        let flow = self.flow.lock().expect("flow");
        flow.failed || flow.closed
    }

    /// Move UDP forwarding to the stack owner. The caller gives up the pipe.
    pub fn install_udp_driver(&self, driver: UdpDriver) -> io::Result<()> {
        let mut flow = self.flow.lock().expect("flow");
        if flow.stream || flow.failed || flow.closed || flow.dropped || flow.udp_driver.is_some() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        flow.udp_driver = Some(driver);
        flow.wake_stack();
        Ok(())
    }

    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut flow = self.flow.lock().expect("flow");
        Self::read_inner(&mut flow, buf)
    }

    pub fn read_for(&self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        let mut flow = self.flow.lock().expect("flow");
        if flow.read_pending() {
            if let Some(notify) = flow.notify.clone() {
                flow.reader_waiting = true;
                (flow, _) = notify
                    .readable
                    .wait_timeout_while(flow, timeout, |flow| flow.read_pending())
                    .expect("flow");
                flow.reader_waiting = false;
            }
        }
        Self::read_inner(&mut flow, buf)
    }

    fn read_inner(flow: &mut Flow, buf: &mut [u8]) -> io::Result<usize> {
        if flow.failed {
            return Err(io::ErrorKind::ConnectionReset.into());
        }
        if flow.stream {
            if flow.incoming.is_empty() {
                return if flow.closed || flow.read_done {
                    Ok(0)
                } else {
                    Err(io::Error::new(io::ErrorKind::WouldBlock, "warp"))
                };
            }
            let n = flow.incoming.len().min(buf.len());
            let (front, back) = flow.incoming.as_slices();
            let split = n.min(front.len());
            buf[..split].copy_from_slice(&front[..split]);
            buf[split..n].copy_from_slice(&back[..n - split]);
            let was_full = flow.incoming.len() == FLOW_BYTES;
            flow.incoming.drain(..n);
            if was_full && n != 0 {
                flow.wake_stack();
            }
            return Ok(n);
        }
        if let Some(packet) = flow.packets.front() {
            let n = packet.len();
            if n > buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WireGuard UDP receive buffer too short",
                ));
            }
            buf[..n].copy_from_slice(packet);
            flow.packets.pop_front();
            return Ok(n);
        }
        if flow.closed {
            Err(io::ErrorKind::BrokenPipe.into())
        } else {
            Err(io::Error::new(io::ErrorKind::WouldBlock, "warp"))
        }
    }

    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        let mut flow = self.flow.lock().expect("flow");
        Self::write_inner(&mut flow, buf)
    }

    pub fn write_for(&self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
        let mut flow = self.flow.lock().expect("flow");
        if flow.write_pending(buf) {
            if let Some(notify) = flow.notify.clone() {
                flow.writer_waiting = true;
                (flow, _) = notify
                    .writable
                    .wait_timeout_while(flow, timeout, |flow| flow.write_pending(buf))
                    .expect("flow");
                flow.writer_waiting = false;
            }
        }
        Self::write_inner(&mut flow, buf)
    }

    fn write_inner(flow: &mut Flow, buf: &[u8]) -> io::Result<usize> {
        if flow.closed || flow.failed || flow.write_done {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "warp"));
        }
        if flow.stream {
            let n = buf
                .len()
                .min(FLOW_BYTES.saturating_sub(flow.outgoing.len()));
            if n == 0 && !buf.is_empty() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let was_empty = flow.outgoing.is_empty();
            flow.outgoing.extend(buf[..n].iter().copied());
            if was_empty && n != 0 {
                flow.wake_stack();
            }
            return Ok(n);
        } else {
            if buf.len() > max_udp_payload(flow.remote.ip()) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            if flow.datagrams.len() >= FLOW_PACKETS {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let was_empty = flow.datagrams.is_empty();
            flow.datagrams.push_back(buf.to_vec());
            if was_empty {
                flow.wake_stack();
            }
        }
        Ok(buf.len())
    }

    pub fn finish(&self) -> bool {
        let mut flow = self.flow.lock().expect("flow");
        if !flow.stream {
            return false;
        }
        if !flow.write_done {
            flow.write_done = true;
            flow.notify_writer();
            flow.wake_stack();
        }
        true
    }

    pub fn abort(&self) {
        let mut flow = self.flow.lock().expect("flow");
        flow.fail();
        flow.wake_stack();
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        let mut flow = self.flow.lock().expect("flow");
        if flow.udp_driver.is_none() {
            flow.dropped = true;
            flow.wake_stack();
        }
    }
}

fn run(addresses: Vec<IpAddr>, mtu: usize, link: PacketLink, cmd: Receiver<Op>) {
    let mut device = IpDev {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
        mtu,
        tcp_checksum: Checksum::Both,
    };
    let mut config = smoltcp::iface::Config::new(HardwareAddress::Ip);
    config.random_seed = OsRng.next_u64();
    let mut iface = Interface::new(config, &mut device, smoltcp::time::Instant::now());
    iface.update_ip_addrs(|addrs| {
        for addr in &addresses {
            let cidr = match addr {
                IpAddr::V4(ip) => {
                    let o = ip.octets();
                    IpCidr::new(
                        IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3])),
                        32,
                    )
                }
                IpAddr::V6(ip) => {
                    let s = ip.segments();
                    IpCidr::new(
                        IpAddress::Ipv6(Ipv6Address::new(
                            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                        )),
                        128,
                    )
                }
            };
            addrs.push(cidr).ok();
        }
    });
    if let Some(IpAddr::V4(ip)) = addresses.iter().copied().find(|addr| addr.is_ipv4()) {
        let o = ip.octets();
        let gateway = Ipv4Address::new(o[0], o[1], o[2], if o[3] == 1 { 2 } else { 1 });
        iface.routes_mut().add_default_ipv4_route(gateway).ok();
    }
    if addresses.iter().any(|addr| addr.is_ipv6()) {
        iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))
            .ok();
    }
    let mut sockets = SocketSet::new(vec![]);
    let mut live = Vec::new();
    let mut udp = HashMap::new();
    let mut next_port = 20_000 + (OsRng.next_u32() % 40_000) as u16;
    let mut ident = OsRng.next_u32();
    let mut fragments = Reassembly::default();
    'running: loop {
        for _ in 0..64 {
            match cmd.try_recv() {
                Ok(op) => open_one(
                    &mut sockets,
                    &mut live,
                    &mut udp,
                    &mut iface,
                    &addresses,
                    &mut next_port,
                    op,
                ),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => break 'running,
            }
        }
        match link.recv_for(Duration::from_millis(2)) {
            Ok(packet) => receive(packet, &mut device, &udp, &mut fragments),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
            Err(_) => break,
        }
        for _ in 0..127 {
            match link.recv_for(Duration::ZERO) {
                Ok(packet) => receive(packet, &mut device, &udp, &mut fragments),
                Err(_) => break,
            }
        }
        iface.poll(smoltcp::time::Instant::now(), &mut device, &mut sockets);
        for item in &live {
            service_tcp(
                sockets.get_mut::<tcp::Socket>(item.handle),
                &mut item.flow.lock().expect("flow"),
            );
        }
        udp.retain(|_, item| {
            let mut send = |remote: SocketAddr, data: &[u8]| {
                let Some(source) = item
                    .local
                    .iter()
                    .copied()
                    .find(|ip| ip.is_ipv4() == remote.is_ipv4())
                else {
                    return;
                };
                if let Some(packet) = udp_packet(data, source, remote) {
                    if packet.len() <= mtu {
                        let _ = link.send(packet);
                    } else {
                        ident = ident.wrapping_add(1);
                        fragment_udp(&packet, source.ip(), remote.ip(), mtu, ident, |fragment| {
                            let _ = link.send(fragment);
                        });
                    }
                }
            };
            match &item.kind {
                UdpKind::Connected(flow) => {
                    let mut flow = flow.lock().expect("WireGuard UDP flow");
                    if flow.dropped || flow.closed || flow.failed {
                        return false;
                    }
                    for _ in 0..8 {
                        let Some(data) = flow.datagrams.pop_front() else {
                            break;
                        };
                        send(flow.remote, &data);
                    }
                }
                UdpKind::Bound { requests, replies } => {
                    if replies.lock().expect("WireGuard UDP replies").is_none() {
                        return false;
                    }
                    for _ in 0..8 {
                        match requests.try_recv() {
                            Ok((remote, data)) => send(remote, &data),
                            Err(TryRecvError::Empty) => break,
                            Err(TryRecvError::Disconnected) => return false,
                        }
                    }
                }
            }
            true
        });
        iface.poll(smoltcp::time::Instant::now(), &mut device, &mut sockets);
        while let Some(ip) = device.tx.pop_front() {
            let _ = link.send(ip);
        }
        live.retain(|item| {
            let flow = item.flow.lock().expect("flow");
            // Keep a socket with a pending abort for the next poll to emit RST.
            let remove = (flow.closed || flow.failed)
                && sockets.get::<tcp::Socket>(item.handle).state() == State::Closed;
            drop(flow);
            if remove {
                sockets.remove(item.handle);
            }
            !remove
        });
    }
    for item in live {
        item.flow.lock().expect("flow").close();
    }
    for item in udp.into_values() {
        if let UdpKind::Connected(flow) = item.kind {
            flow.lock().expect("flow").close();
        }
    }
}

fn receive(
    packet: Vec<u8>,
    device: &mut IpDev,
    udp: &HashMap<u16, LiveUdp>,
    fragments: &mut Reassembly,
) {
    let Some(mut ip) = parse_ip(&packet) else {
        return;
    };
    if ip.fragment.is_none() && ip.protocol != IpProtocol::Udp {
        device.rx.push_back(packet);
        return;
    }
    let body;
    if let Some(fragment) = ip.fragment {
        let Some(joined) =
            fragments.insert(PeerId(0), ip.src, ip.dst, ip.protocol, fragment, ip.payload)
        else {
            return;
        };
        body = joined;
        if ip.src.is_ipv6() {
            let Some((kind, payload)) = ipv6_transport(ip.protocol, &body, false) else {
                return;
            };
            ip.protocol = kind;
            ip.payload = payload;
        } else {
            ip.payload = &body;
        }
    }
    if ip.protocol != IpProtocol::Udp {
        if let Some((mut packet, offset)) = header(ip.src, ip.dst, ip.protocol, ip.payload.len()) {
            packet[offset..].copy_from_slice(ip.payload);
            device.rx.push_back(packet);
        }
        return;
    }
    let Ok(datagram) = UdpPacket::new_checked(ip.payload) else {
        return;
    };
    let Some(item) = udp.get(&datagram.dst_port()) else {
        return;
    };
    if !item.local.iter().any(|address| address.ip() == ip.dst)
        || (datagram.checksum() == 0 && ip.src.is_ipv6())
        || (datagram.checksum() != 0
            && !datagram.verify_checksum(&crate::stack::smol(ip.src), &crate::stack::smol(ip.dst)))
    {
        return;
    }
    let source = SocketAddr::new(ip.src, datagram.src_port());
    if source.port() == 0 {
        return;
    }
    match &item.kind {
        UdpKind::Connected(flow) => {
            let mut flow = flow.lock().expect("WireGuard UDP flow");
            if flow.remote == source {
                flow.receive_udp(datagram.payload());
            }
        }
        UdpKind::Bound { replies, .. } => {
            if let Some(sender) = replies.lock().expect("WireGuard UDP replies").as_ref() {
                let _ = sender.try_send((source, datagram.payload().to_vec()));
            }
        }
    }
}

fn open_one(
    sockets: &mut SocketSet<'static>,
    live: &mut Vec<Live>,
    udp: &mut HashMap<u16, LiveUdp>,
    iface: &mut Interface,
    addresses: &[IpAddr],
    next_port: &mut u16,
    op: Op,
) {
    let (addr, reply, tcp) = match op {
        Op::OpenTcp(addr, reply) => (addr, reply, true),
        Op::OpenUdp(addr, reply) => (addr, reply, false),
        Op::BindUdp(family, reply) => {
            let bind = (|| {
                if udp.len() >= 1024 {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                let port = allocate_port(next_port, |port| udp.contains_key(&port));
                let local: Vec<_> = [true, false]
                    .into_iter()
                    .filter(|ipv4| family.is_none_or(|f| *ipv4 == f))
                    .filter_map(|ipv4| addresses.iter().find(|ip| ip.is_ipv4() == ipv4).copied())
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect();
                if local.is_empty() {
                    return Err(io::ErrorKind::AddrNotAvailable.into());
                }
                let (bound, kind) = DatagramPort::pair(FLOW_PACKETS);
                udp.insert(port, LiveUdp { local, kind });
                Ok(bound)
            })();
            let _ = reply.send(bind);
            return;
        }
    };
    if if tcp {
        live.len() >= 1024
    } else {
        udp.len() >= 1024
    } {
        let _ = reply.send(Err(io::ErrorKind::WouldBlock.into()));
        return;
    }
    let port = allocate_port(next_port, |port| {
        if tcp {
            live.iter().any(|item| item.local_port == port)
        } else {
            udp.contains_key(&port)
        }
    });
    let flow = Flow::new(tcp, addr);
    if !tcp {
        let Some(local) = addresses
            .iter()
            .copied()
            .find(|ip| ip.is_ipv4() == addr.is_ipv4())
        else {
            let _ = reply.send(Err(io::ErrorKind::AddrNotAvailable.into()));
            return;
        };
        let local = SocketAddr::new(local, port);
        flow.lock().expect("flow").local = Some(local);
        udp.insert(
            port,
            LiveUdp {
                local: vec![local],
                kind: UdpKind::Connected(flow.clone()),
            },
        );
        let _ = reply.send(Ok(Pipe::from_flow(flow)));
        return;
    }
    let remote = smol(addr);
    let handle = {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 65_536]),
            tcp::SocketBuffer::new(vec![0; 65_536]),
        );
        if socket.connect(iface.context(), remote, port).is_err() {
            let _ = reply.send(Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "warp",
            )));
            return;
        }
        flow.lock().expect("flow").local = socket.local_endpoint().map(|endpoint| {
            let ip = match endpoint.addr {
                IpAddress::Ipv4(ip) => IpAddr::V4(ip),
                IpAddress::Ipv6(ip) => IpAddr::V6(ip),
            };
            SocketAddr::new(ip, endpoint.port)
        });
        socket.set_timeout(Some(smoltcp::time::Duration::from_secs(300)));
        socket.set_congestion_control(tcp::CongestionControl::None);
        sockets.add(socket)
    };
    live.push(Live {
        flow: Arc::clone(&flow),
        handle,
        local_port: port,
    });
    let _ = reply.send(Ok(Pipe::from_flow(flow)));
}

fn allocate_port(next_port: &mut u16, used: impl Fn(u16) -> bool) -> u16 {
    loop {
        let port = *next_port;
        *next_port = if port == 60_000 { 20_000 } else { port + 1 };
        if !used(port) {
            return port;
        }
    }
}

pub(crate) fn service_tcp(socket: &mut tcp::Socket<'_>, flow: &mut Flow) -> bool {
    if flow.failed
        || (flow.dropped && !flow.write_done)
        || (!flow.established
            && (socket.state() == State::Closed || flow.opened.elapsed() > Duration::from_secs(8)))
    {
        socket.abort();
        flow.fail();
        return true;
    }
    if socket.state() == State::Established || socket.may_send() {
        flow.established = true;
    }
    let terminal = matches!(socket.state(), State::Closed | State::TimeWait);
    let queued = flow.incoming.len();
    while socket.can_recv() {
        // A closed socket can still have unread bytes. Transfer the bounded
        // remainder before removal or TIME-WAIT expiry, even if the reader
        // has not yet made room in the normal pipe buffer.
        let capacity = if terminal && !flow.dropped {
            socket.recv_queue()
        } else {
            FLOW_BYTES.saturating_sub(flow.incoming.len())
        };
        if capacity == 0 {
            break;
        }
        if socket
            .recv(|data| {
                let n = capacity.min(data.len());
                flow.incoming.extend(&data[..n]);
                (n, ())
            })
            .is_err()
        {
            break;
        }
    }
    let received = flow.incoming.len() != queued;
    if queued == 0 && received {
        flow.notify_reader();
    }
    if flow.established && !flow.read_done && !socket.may_recv() {
        flow.read_done = true;
        flow.notify_reader();
    }
    let queued = flow.outgoing.len();
    while socket.can_send() && !flow.outgoing.is_empty() {
        let (front, _) = flow.outgoing.as_slices();
        let Ok(n) = socket.send_slice(front) else {
            break;
        };
        if n == 0 {
            break;
        }
        flow.outgoing.drain(..n);
    }
    let sent = flow.outgoing.len() != queued;
    if queued == FLOW_BYTES && sent {
        flow.notify_writer();
    }
    let closing = flow.write_done && flow.outgoing.is_empty() && socket.may_send();
    if closing {
        socket.close();
    }
    if flow.established && !flow.closed && terminal {
        flow.close();
    }
    received || sent || closing
}

fn smol(addr: SocketAddr) -> (IpAddress, u16) {
    match addr {
        SocketAddr::V4(addr) => {
            let o = addr.ip().octets();
            (
                IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3])),
                addr.port(),
            )
        }
        SocketAddr::V6(addr) => {
            let s = addr.ip().segments();
            (
                IpAddress::Ipv6(Ipv6Address::new(
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                )),
                addr.port(),
            )
        }
    }
}

pub(crate) struct IpDev {
    pub(crate) rx: VecDeque<Vec<u8>>,
    pub(crate) tx: VecDeque<Vec<u8>>,
    pub(crate) mtu: usize,
    pub(crate) tcp_checksum: Checksum,
}

impl Device for IpDev {
    type RxToken<'a> = RxTok;
    type TxToken<'a> = TxTok<'a>;

    fn receive(
        &mut self,
        _timestamp: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((RxTok(packet), TxTok(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        Some(TxTok(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum.tcp = self.tcp_checksum;
        caps
    }
}

pub(crate) struct RxTok(Vec<u8>);

impl RxToken for RxTok {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

pub(crate) struct TxTok<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for TxTok<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let out = f(&mut buf);
        self.0.push_back(buf);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_read_buffer_keeps_the_udp_packet_in_order() -> io::Result<()> {
        let flow = Flow::new(false, "192.0.2.1:53".parse().unwrap());
        let pipe = Pipe::from_flow(flow.clone());
        flow.lock().unwrap().receive_udp(b"first");
        flow.lock().unwrap().receive_udp(b"");
        assert_eq!(pipe.read(&mut [0; 4]).unwrap_err().kind(), io::ErrorKind::InvalidData);
        let mut out = [0; 5];
        assert_eq!(pipe.read(&mut out)?, 5);
        assert_eq!(&out, b"first");
        assert_eq!(pipe.read(&mut out)?, 0);
        assert_eq!(pipe.read(&mut out).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        Ok(())
    }

    #[test]
    fn closed_tcp_handshake_fails_without_waiting_for_timeout() {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 128]),
            tcp::SocketBuffer::new(vec![0; 128]),
        );
        let flow = Flow::new(true, "192.0.2.1:8080".parse().unwrap());
        let pipe = Pipe::from_flow(flow.clone());
        socket.listen(8080).unwrap();
        service_tcp(&mut socket, &mut flow.lock().unwrap());
        assert!(!pipe.is_closed());
        socket.abort();
        service_tcp(&mut socket, &mut flow.lock().unwrap());
        assert!(pipe.is_closed());
        assert_eq!(
            pipe.read(&mut [0; 1]).unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
    }

    #[test]
    fn tcp_half_close_keeps_the_handoff_and_drains_buffered_bytes() -> io::Result<()> {
        let flow = Flow::new(true, "192.0.2.1:8080".parse().unwrap());
        let pipe = Pipe::from_flow(flow.clone());
        {
            let mut flow = flow.lock().unwrap();
            flow.established = true;
            flow.incoming.extend(b"request");
            flow.read_done = true;
        }
        assert!(!pipe.is_closed());
        assert_eq!(pipe.write(b"reply")?, 5);
        assert!(pipe.finish());
        assert_eq!(pipe.write(b"x").unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        flow.lock().unwrap().close();
        assert!(pipe.is_closed());
        let mut buf = [0; 7];
        assert_eq!(pipe.read(&mut buf)?, buf.len());
        assert_eq!(&buf, b"request");
        assert_eq!(pipe.read(&mut buf)?, 0);
        Ok(())
    }

    #[test]
    fn tcp_fin_preserves_the_socket_tail_when_the_pipe_is_full() -> io::Result<()> {
        fn endpoint(addr: SocketAddr) -> (Interface, IpDev) {
            let mut device = IpDev {
                rx: VecDeque::new(),
                tx: VecDeque::new(),
                mtu: 1280,
                tcp_checksum: Checksum::Both,
            };
            let mut iface = Interface::new(
                smoltcp::iface::Config::new(HardwareAddress::Ip),
                &mut device,
                smoltcp::time::Instant::from_millis(0),
            );
            iface.update_ip_addrs(|addrs| {
                addrs.push(IpCidr::new(smol(addr).0, 24)).unwrap();
            });
            (iface, device)
        }

        fn socket() -> tcp::Socket<'static> {
            tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; 4096]),
                tcp::SocketBuffer::new(vec![0; 4096]),
            )
        }

        let local: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let remote: SocketAddr = "192.0.2.2:12345".parse().unwrap();
        for local_fin_first in [false, true] {
            let (mut local_iface, mut local_dev) = endpoint(local);
            let (mut peer_iface, mut peer_dev) = endpoint(remote);
            let mut listener = socket();
            listener.listen(smol(local)).unwrap();
            let mut client = socket();
            client.connect(peer_iface.context(), smol(local), remote.port()).unwrap();
            let mut sockets = SocketSet::new(vec![]);
            let handle = sockets.add(listener);
            let mut peers = SocketSet::new(vec![]);
            let peer = peers.add(client);
            let mut ms = 0i64;
            let mut exchange = |sockets: &mut SocketSet<'static>, peers: &mut SocketSet<'static>| {
                for _ in 0..8 {
                    ms += 20;
                    let now = smoltcp::time::Instant::from_millis(ms);
                    peer_iface.poll(now, &mut peer_dev, peers);
                    local_dev.rx.append(&mut peer_dev.tx);
                    local_iface.poll(now, &mut local_dev, sockets);
                    peer_dev.rx.append(&mut local_dev.tx);
                }
            };
            exchange(&mut sockets, &mut peers);
            assert_eq!(sockets.get::<tcp::Socket>(handle).state(), State::Established);
            let flow = Flow::new(true, remote);
            let pipe = Pipe::from_flow(flow.clone());
            flow.lock().unwrap().incoming.resize(FLOW_BYTES, 1);
            if local_fin_first {
                assert!(pipe.finish());
                service_tcp(sockets.get_mut::<tcp::Socket>(handle), &mut flow.lock().unwrap());
                exchange(&mut sockets, &mut peers);
            }
            let client = peers.get_mut::<tcp::Socket>(peer);
            assert_eq!(client.send_slice(b"tail").unwrap(), 4);
            client.close();
            exchange(&mut sockets, &mut peers);
            if !local_fin_first {
                assert!(pipe.finish());
                service_tcp(sockets.get_mut::<tcp::Socket>(handle), &mut flow.lock().unwrap());
                exchange(&mut sockets, &mut peers);
            }
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            assert_eq!(socket.state(), if local_fin_first { State::TimeWait } else { State::Closed });
            assert_eq!(socket.recv_queue(), 4);
            service_tcp(socket, &mut flow.lock().unwrap());
            assert_eq!(socket.recv_queue(), 0);
            drop(sockets);
            let mut data = vec![0; FLOW_BYTES + 4];
            assert_eq!(pipe.read(&mut data)?, data.len());
            assert!(data[..FLOW_BYTES].iter().all(|byte| *byte == 1));
            assert_eq!(&data[FLOW_BYTES..], b"tail");
            assert_eq!(pipe.read(&mut data)?, 0);
        }
        Ok(())
    }

    #[test]
    fn closing_a_datagram_port_wakes_waiters_and_discards_old_replies() {
        let target = "192.0.2.1:53".parse().unwrap();
        for queued in [false, true] {
            let (port, bound) = DatagramPort::pair(1);
            let datagrams = Datagrams {
                port,
                ipv4: true,
                ipv6: false,
                allowed: vec!["192.0.2.0/24".parse().unwrap()],
            };
            let UdpKind::Bound { replies, .. } = &bound else { unreachable!() };
            if queued {
                replies.lock().unwrap().as_ref().unwrap().try_send((target, vec![1])).unwrap();
                datagrams.close();
            }
            thread::scope(|scope| {
                let (tx, rx) = mpsc::channel();
                let waiting = &datagrams;
                scope.spawn(move || {
                    let result = waiting.recv_for(Duration::from_secs(5));
                    tx.send(result).unwrap();
                });
                if !queued {
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while datagrams.port.rx.try_lock().is_ok() {
                        assert!(Instant::now() < deadline, "reader did not start");
                        thread::yield_now();
                    }
                    datagrams.close();
                }
                let result = rx.recv_timeout(Duration::from_secs(1)).unwrap();
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
            });
            datagrams.close();
            assert!(replies.lock().unwrap().is_none());
            assert_eq!(datagrams.send_to(target, b"late").unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        }
    }

    #[test]
    fn landing_only_accepts_datagrams_queued_on_a_usable_address() {
        let (port, bound) = DatagramPort::pair(1);
        let UdpKind::Bound { requests: sent, replies: _replies } = bound else { unreachable!() };
        let port = Datagrams {
            port,
            ipv4: true,
            ipv6: false,
            allowed: vec!["192.0.2.0/24".parse().unwrap()],
        };
        let target = "192.0.2.1:53".parse().unwrap();
        let skip = "[::1]:53".parse().unwrap();
        for refused in [
            port.send_to_any([skip], b"x"),
            port.send_to_any([target], &vec![0; 65_508]),
        ] {
            assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        }
        port.send_to_any([skip, target], b"one").unwrap();
        assert_eq!(port.send_to_any([target], b"full").unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert_eq!(sent.try_recv().unwrap(), (target, b"one".to_vec()));
        port.send_to_any([target], b"next").unwrap();
        assert_eq!(sent.try_recv().unwrap(), (target, b"next".to_vec()));
        drop(sent);
        assert_eq!(port.send_to_any([target], b"x").unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn cancelled_tunnel_opens_release_udp_and_tcp_flows() {
        let mut device = IpDev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu: 1280,
            tcp_checksum: Checksum::Both,
        };
        let mut iface = Interface::new(
            smoltcp::iface::Config::new(HardwareAddress::Ip),
            &mut device,
            smoltcp::time::Instant::now(),
        );
        let local: SocketAddr = "192.0.2.1:12345".parse().unwrap();
        let remote = "192.0.2.2:443".parse().unwrap();
        iface.update_ip_addrs(|addrs| {
            addrs.push(IpCidr::new(smol(local).0, 24)).unwrap();
        });
        for tcp in [false, true] {
            for cancel_early in [true, false] {
                let mut sockets = SocketSet::new(vec![]);
                let mut live = Vec::new();
                let mut udp = HashMap::new();
                let mut port = 20_000;
                let (reply, rx) = mpsc::channel();
                // Cover both a failed send and a reply queued before cancellation.
                let receiver = if cancel_early {
                    drop(rx);
                    None
                } else {
                    Some(rx)
                };
                let op = if tcp {
                    Op::OpenTcp(remote, reply)
                } else {
                    Op::OpenUdp(remote, reply)
                };
                open_one(
                    &mut sockets,
                    &mut live,
                    &mut udp,
                    &mut iface,
                    &[local.ip()],
                    &mut port,
                    op,
                );
                let flow = if tcp {
                    &live[0].flow
                } else {
                    let UdpKind::Connected(flow) = &udp[&20_000].kind else {
                        panic!("expected connected UDP");
                    };
                    flow
                };
                if !cancel_early {
                    assert!(!flow.lock().unwrap().dropped);
                }
                drop(receiver);
                let mut flow = flow.lock().unwrap();
                assert!(flow.dropped);
                if tcp {
                    let socket = sockets.get_mut::<tcp::Socket>(live[0].handle);
                    service_tcp(socket, &mut flow);
                    assert_eq!(socket.state(), State::Closed);
                }
            }
        }
    }
}
