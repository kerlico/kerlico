use super::{invalid, read_exact, timed_out, Client, State};
use kerlico_shared::Stream;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const POLL: Duration = Duration::from_millis(200);
/// One copy step in each direction. 64 KiB takes a whole burst from the local socket in one read
/// and hands the protocol one write for it; 16 KiB split a 32 KiB burst into two protocol writes.
const COPY_BUF: usize = 64 * 1024;
const IDLE: Duration = Duration::from_secs(300);

fn valid_domain(host: &str) -> bool {
    !host.is_empty() && host.len() <= 255 && !host.chars().any(|ch| ch.is_control() || ch.is_whitespace())
}

fn address(stream: &mut TcpStream, state: &State, atyp: u8) -> io::Result<(String, u16)> {
    let host = match atyp {
        1 => {
            let mut b = [0; 4];
            read_exact(stream, &mut b, state)?;
            Ipv4Addr::from(b).to_string()
        }
        4 => {
            let mut b = [0; 16];
            read_exact(stream, &mut b, state)?;
            Ipv6Addr::from(b).to_string()
        }
        3 => {
            let mut n = [0];
            read_exact(stream, &mut n, state)?;
            if n[0] == 0 {
                return Err(invalid());
            }
            let mut b = vec![0; n[0] as usize];
            read_exact(stream, &mut b, state)?;
            let host = String::from_utf8(b).map_err(|_| invalid())?;
            if !valid_domain(&host) { return Err(invalid()); }
            host
        }
        _ => return Err(invalid()),
    };
    let mut p = [0; 2];
    read_exact(stream, &mut p, state)?;
    Ok((host, u16::from_be_bytes(p)))
}
fn encode_address(out: &mut Vec<u8>, host: &str, port: u16) -> io::Result<()> {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        Err(_) if valid_domain(host) => {
            out.push(3);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
        }
        _ => return Err(invalid()),
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}
fn reply(mut stream: &TcpStream, status: u8, addr: SocketAddr) -> io::Result<()> {
    let mut b = vec![5, status, 0];
    encode_address(&mut b, &addr.ip().to_string(), addr.port())?;
    stream.write_all(&b)
}
pub(super) fn serve(mut stream: TcpStream, client: Client, state: Arc<State>) -> io::Result<()> {
    let mut h = [0; 2];
    read_exact(&mut stream, &mut h, &state)?;
    if h[0] != 5 || h[1] == 0 {
        return Err(invalid());
    }
    let mut methods = vec![0; h[1] as usize];
    read_exact(&mut stream, &mut methods, &state)?;
    if !methods.contains(&0) {
        stream.write_all(&[5, 255])?;
        return Err(invalid());
    }
    stream.write_all(&[5, 0])?;
    let mut req = [0; 4];
    read_exact(&mut stream, &mut req, &state)?;
    if req[0] != 5 || req[2] != 0 {
        return Err(invalid());
    }
    let destination = match address(&mut stream, &state, req[3]) {
        Ok(addr) => addr,
        Err(e) => {
            let addr = stream_addr(&stream);
            let _ = reply(&stream, 8, addr);
            return Err(e);
        }
    };
    match req[1] {
        1 if destination.1 != 0 => match client.open_stream(&destination.0, destination.1) {
            Ok(conn) => relay(stream, conn, Vec::new(), state, |local| {
                reply(local, 0, stream_addr(local))
            }),
            Err(e) => {
                let addr = stream_addr(&stream);
                let _ = reply(&stream, 5, addr);
                Err(e)
            }
        },
        3 => associate(stream, client, state, destination),
        _ => {
            let addr = stream_addr(&stream);
            reply(&stream, 7, addr)?;
            Err(invalid())
        }
    }
}
fn stream_addr(stream: &TcpStream) -> SocketAddr {
    stream
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)))
}

pub(super) fn relay(
    local: TcpStream,
    conn: Box<dyn Stream>,
    initial: Vec<u8>,
    state: Arc<State>,
    ready: impl FnOnce(&TcpStream) -> io::Result<()>,
) -> io::Result<()> {
    let mut reader = &local;
    let mut writer = &local;
    let done = AtomicBool::new(false);
    let activity = Mutex::new(Instant::now());
    let started = Mutex::new(false);
    let (notify, progress) = std::sync::mpsc::channel();
    thread::scope(|scope| {
        // Announce success only once the worker exists. Keep subsequent
        // bytes behind the CONNECT reply and any pre-read tunnel data.
        let mut start = started.lock().unwrap();
        let uplink = thread::Builder::new().spawn_scoped(scope, || {
            let notify = notify;
            if !*started.lock().unwrap() {
                return;
            }
            if !initial.is_empty() {
                let result = conn.write_all(&initial);
                let failed = result.is_err();
                if notify.send(result).is_err() || failed {
                    return;
                }
            }
            let mut buf = vec![0u8; COPY_BUF];
            while !state.stopped()
                && !done.load(Ordering::Acquire)
                && activity.lock().unwrap().elapsed() < IDLE
            {
                match reader.read(&mut buf) {
                    Ok(0) => {
                        if conn.finish_write().is_err() { done.store(true, Ordering::Release); }
                        break;
                    }
                    Ok(n) => {
                        *activity.lock().unwrap() = Instant::now();
                        if conn.write_all(&buf[..n]).is_err() {
                            done.store(true, Ordering::Release);
                            break;
                        }
                    }
                    Err(e) if timed_out(&e) => continue,
                    Err(_) => {
                        done.store(true, Ordering::Release);
                        break;
                    }
                }
            }
            let _ = notify.send(Ok(()));
        }).inspect_err(|_| conn.close())?;
        ready(&local).inspect_err(|_| conn.close())?;
        *start = true;
        drop(start);
        // A backpressured write can need close() to return. Supervise both
        // the CONNECT prefix and the remaining upload after downstream FIN.
        let wait_for_upload = || loop {
            if state.stopped() {
                return Err(super::interrupted());
            }
            let left = IDLE.saturating_sub(activity.lock().unwrap().elapsed());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match progress.recv_timeout(POLL.min(left)) {
                Ok(result) => return result,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => return Err(io::ErrorKind::BrokenPipe.into()),
            }
        };
        if !initial.is_empty() {
            wait_for_upload().inspect_err(|_| conn.close())?;
        }
        let mut buf = vec![0u8; COPY_BUF];
        let mut finished = false;
        while !state.stopped()
            && !done.load(Ordering::Acquire)
            && activity.lock().unwrap().elapsed() < IDLE
        {
            match conn.read_for(&mut buf, POLL) {
                Ok(0) => { finished = true; break; }
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    finished = true;
                    break;
                }
                Ok(n) => {
                    *activity.lock().unwrap() = Instant::now();
                    if writer.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                Err(e) if timed_out(&e) => continue,
                Err(_) => break,
            }
        }
        if finished && conn.supports_half_close() && writer.shutdown(std::net::Shutdown::Write).is_ok() {
            let _ = wait_for_upload();
        }
        done.store(true, Ordering::Release);
        conn.close();
        let _ = uplink.join();
        Ok(())
    })
}

fn parse_udp(packet: &[u8]) -> io::Result<(String, u16, &[u8])> {
    if packet.len() < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
        return Err(invalid());
    }
    let (host, end) = match packet[3] {
        1 if packet.len() >= 10 => (
            Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]).to_string(),
            8,
        ),
        4 if packet.len() >= 22 => {
            let octets: [u8; 16] = packet[4..20].try_into().unwrap();
            (Ipv6Addr::from(octets).to_string(), 20)
        }
        3 if packet.len() >= 5 && packet[4] > 0 && packet.len() >= 7 + packet[4] as usize => {
            let end = 5 + packet[4] as usize;
            let host = std::str::from_utf8(&packet[5..end]).map_err(|_| invalid())?;
            if !valid_domain(host) { return Err(invalid()); }
            (host.to_owned(), end)
        }
        _ => return Err(invalid()),
    };
    let port = u16::from_be_bytes([packet[end], packet[end + 1]]);
    if port == 0 {
        return Err(invalid());
    }
    Ok((host, port, &packet[end + 2..]))
}
fn associate(
    control: TcpStream,
    client: Client,
    state: Arc<State>,
    requested: (String, u16),
) -> io::Result<()> {
    let peer = control.peer_addr()?;
    let reject = |status| {
        let _ = reply(&control, status, SocketAddr::from(([0, 0, 0, 0], 0)));
    };
    let requested_ip = requested.0.parse::<IpAddr>().map_err(|_| {
        reject(8);
        invalid()
    })?;
    if !requested_ip.is_unspecified() && requested_ip != peer.ip() {
        reject(2);
        return Err(invalid());
    }
    let open = || -> io::Result<_> {
        let mut bind = control.local_addr()?;
        bind.set_port(0);
        let socket = UdpSocket::bind(bind)?;
        socket.set_read_timeout(Some(POLL))?;
        socket.set_write_timeout(Some(POLL))?;
        let bound = socket.local_addr()?;
        Ok((socket, bound, client.associate()?))
    };
    let (socket, bound, assoc) = open().inspect_err(|error| {
        reject(if error.kind() == io::ErrorKind::Unsupported { 7 } else { 1 });
    })?;
    let destination = Mutex::new(None::<SocketAddr>);
    let running = AtomicBool::new(true);
    let activity = Mutex::new(Instant::now());
    let active = || running.load(Ordering::Acquire) && !state.stopped();
    thread::scope(|scope| {
        let cancel = || {
            running.store(false, Ordering::Release);
            assoc.close();
        };
        let start_failed = |_: &io::Error| {
            cancel();
            reject(1);
        };
        thread::Builder::new().spawn_scoped(scope, || {
            let mut packet = vec![0; 65535];
            while active() {
                match socket.recv_from(&mut packet) {
                    Ok((n, src)) => {
                        if !active() { break; }
                        if src.ip() != peer.ip() || (requested.1 != 0 && src.port() != requested.1)
                        {
                            continue;
                        }
                        let Ok((host, port, payload)) = parse_udp(&packet[..n]) else {
                            continue;
                        };
                        let mut fixed = destination.lock().unwrap();
                        if fixed.is_some_and(|a| a != src) {
                            continue;
                        }
                        *fixed = Some(src);
                        drop(fixed);
                        match assoc.try_send_to(src, &host, port, payload) {
                            Ok(()) => *activity.lock().unwrap() = Instant::now(),
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                            Err(_) => {
                                running.store(false, Ordering::Release);
                                break;
                            }
                        }
                    }
                    Err(e) if timed_out(&e) => continue,
                    Err(_) => {
                        running.store(false, Ordering::Release);
                        break;
                    }
                }
            }
        }).inspect_err(start_failed)?;
        thread::Builder::new().spawn_scoped(scope, || {
            while active() {
                match assoc.recv_for(POLL) {
                    Ok((host, port, payload)) => {
                        // A receive started before the control connection closed
                        // may still return a buffered datagram after cancellation.
                        if !active() { break; }
                        let mut packet = vec![0, 0, 0];
                        if encode_address(&mut packet, &host, port).is_err() {
                            continue;
                        }
                        packet.extend_from_slice(&payload);
                        let destination = *destination.lock().unwrap();
                        if let Some(dst) = destination {
                            if socket.send_to(&packet, dst).is_ok() {
                                *activity.lock().unwrap() = Instant::now();
                            }
                        }
                    }
                    Err(e) if timed_out(&e) => continue,
                    Err(_) => {
                        running.store(false, Ordering::Release);
                        break;
                    }
                }
            }
        }).inspect_err(start_failed)?;
        reply(&control, 0, bound).inspect_err(|_| cancel())?;
        let mut byte = [0; 1];
        while active() && activity.lock().unwrap().elapsed() < IDLE {
            match (&control).read(&mut byte) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(e) if timed_out(&e) => continue,
                Err(_) => break,
            }
        }
        cancel();
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_udp_returns_a_complete_command_failure() {
        struct Disabled;
        impl kerlico_shared::Upstream for Disabled {
            fn open_stream(&self, _: &str, _: u16) -> io::Result<Box<dyn Stream>> { unreachable!() }
            fn associate(&self) -> io::Result<Box<dyn kerlico_shared::Association>> {
                Err(io::ErrorKind::Unsupported.into())
            }
            fn close(&self) {}
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut app = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (local, _) = listener.accept().unwrap();
        app.write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        let result = serve(local, Arc::new(Disabled), Arc::new(State::default()));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Unsupported);
        let mut answer = Vec::new();
        app.read_to_end(&mut answer).unwrap();
        assert_eq!(answer, [5, 0, 5, 7, 0, 1, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn closing_a_relay_interrupts_a_stalled_upload_after_downlink_eof() {
        use std::sync::{mpsc, Condvar};
        struct Stalled {
            writing: mpsc::Sender<()>,
            stopped: Mutex<bool>,
            wake: Condvar,
        }
        impl Stream for Stalled {
            fn read_for(&self, _: &mut [u8], _: Duration) -> io::Result<usize> { Ok(0) }
            fn supports_half_close(&self) -> bool { true }
            fn write_all(&self, _: &[u8]) -> io::Result<()> {
                self.writing.send(()).unwrap();
                let (stopped, _) = self.wake.wait_timeout_while(
                    self.stopped.lock().unwrap(), Duration::from_secs(2), |stopped| !*stopped,
                ).unwrap();
                assert!(*stopped, "the relay waited for the upload before closing it");
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn close(&self) {
                *self.stopped.lock().unwrap() = true;
                self.wake.notify_all();
            }
        }
        for initial in [vec![], vec![42]] {
            let state = Arc::new(State::default());
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let mut app = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            app.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let (local, _) = listener.accept().unwrap();
            local.set_read_timeout(Some(POLL)).unwrap();
            let (writing, started) = mpsc::channel();
            let conn = Stalled { writing, stopped: Mutex::new(false), wake: Condvar::new() };
            let worker = state.clone();
            let no_prefix = initial.is_empty();
            let task = thread::spawn(move || relay(local, Box::new(conn), initial, worker, |_| Ok(())));
            if no_prefix {
                assert_eq!(app.read(&mut [0]).unwrap(), 0);
                app.write_all(b"late upload").unwrap();
            }
            started.recv_timeout(Duration::from_secs(2)).unwrap();
            state.stop(false);
            let start = Instant::now();
            let _ = task.join().unwrap();
            assert!(start.elapsed() < Duration::from_secs(1));
        }
    }

    #[test]
    fn udp_reply_after_control_eof_never_reaches_the_application() {
        use kerlico_shared::{Association, Upstream};
        use std::sync::{mpsc, Condvar};

        struct Late {
            events: mpsc::Sender<&'static str>,
            closed: Mutex<bool>,
            wake: Condvar,
        }
        impl Association for Late {
            fn send_to(&self, _: SocketAddr, _: &str, _: u16, _: &[u8]) -> io::Result<()> {
                self.events.send("sent").unwrap();
                Ok(())
            }
            fn recv_for(&self, _: Duration) -> io::Result<(String, u16, Vec<u8>)> {
                self.events.send("waiting").unwrap();
                let (closed, _) = self.wake.wait_timeout_while(
                    self.closed.lock().unwrap(), Duration::from_secs(3), |closed| !*closed,
                ).unwrap();
                assert!(*closed);
                Ok(("127.0.0.1".into(), 53, vec![2]))
            }
            fn close(&self) {
                *self.closed.lock().unwrap() = true;
                self.wake.notify_all();
            }
        }
        struct Client(mpsc::Sender<&'static str>);
        impl Upstream for Client {
            fn open_stream(&self, _: &str, _: u16) -> io::Result<Box<dyn Stream>> { unreachable!() }
            fn associate(&self) -> io::Result<Box<dyn Association>> {
                Ok(Box::new(Late {
                    events: self.0.clone(),
                    closed: Mutex::new(false),
                    wake: Condvar::new(),
                }))
            }
            fn close(&self) {}
        }

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut app = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        app.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let (control, _) = listener.accept().unwrap();
        control.set_read_timeout(Some(POLL)).unwrap();
        let (events, rx) = mpsc::channel();
        let task = thread::spawn(move || {
            associate(control, Arc::new(Client(events)), Arc::new(State::default()), ("0.0.0.0".into(), 0))
        });
        let mut reply = [0; 10];
        app.read_exact(&mut reply).unwrap();
        assert_eq!(&reply[..4], &[5, 0, 0, 1]);
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = u16::from_be_bytes([reply[8], reply[9]]);
        udp.send_to(&[0, 0, 0, 1, 127, 0, 0, 1, 0, 53, 1], ("127.0.0.1", port)).unwrap();
        let mut events = [(); 2].map(|_| rx.recv_timeout(Duration::from_secs(2)).unwrap());
        events.sort();
        assert_eq!(events, ["sent", "waiting"]);
        app.shutdown(std::net::Shutdown::Write).unwrap();
        task.join().unwrap().unwrap();
        udp.set_nonblocking(true).unwrap();
        assert_eq!(udp.recv(&mut [0; 32]).unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn failed_initial_upload_closes_the_stream() {
        struct Reject(Arc<AtomicBool>);
        impl Stream for Reject {
            fn read_for(&self, _: &mut [u8], _: Duration) -> io::Result<usize> { unreachable!() }
            fn write_all(&self, _: &[u8]) -> io::Result<()> { Err(io::ErrorKind::BrokenPipe.into()) }
            fn close(&self) { assert!(!self.0.swap(true, Ordering::AcqRel)); }
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let closed = Arc::new(AtomicBool::new(false));
        let result = relay(local, Box::new(Reject(closed.clone())), vec![1], Arc::new(State::default()), |_| Ok(()));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        assert!(closed.load(Ordering::Acquire));
    }

    #[test]
    fn malformed_domain_cannot_claim_the_udp_source() {
        for host in ["a\0b", "a b", "a\r\nb", "a\u{2003}b"] {
            let mut packet = vec![0, 0, 0, 3, host.len() as u8];
            packet.extend_from_slice(host.as_bytes());
            packet.extend_from_slice(&[0, 53, 1]);
            assert!(parse_udp(&packet).is_err());
            assert!(encode_address(&mut Vec::new(), host, 53).is_err());
        }
    }

    #[test]
    fn both_remote_eof_forms_keep_the_upload_open() {
        struct HalfClosed {
            received: std::sync::mpsc::Sender<Vec<u8>>,
            eof_error: bool,
        }
        impl Stream for HalfClosed {
            fn read_for(&self, _: &mut [u8], _: Duration) -> io::Result<usize> {
                if self.eof_error { Err(io::ErrorKind::UnexpectedEof.into()) } else { Ok(0) }
            }
            fn write_all(&self, buf: &[u8]) -> io::Result<()> {
                self.received.send(buf.to_vec()).unwrap();
                Ok(())
            }
            fn supports_half_close(&self) -> bool { true }
            fn close(&self) {}
        }
        for eof_error in [false, true] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let mut app = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            app.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let (local, _) = listener.accept().unwrap();
            local.set_read_timeout(Some(POLL)).unwrap();
            let (received, rx) = std::sync::mpsc::channel();
            let upstream = Box::new(HalfClosed { received, eof_error });
            let task = thread::spawn(move || relay(local, upstream, vec![], Arc::new(State::default()), |_| Ok(())));
            assert_eq!(app.read(&mut [0; 1]).unwrap(), 0);
            app.write_all(b"later").unwrap();
            app.shutdown(std::net::Shutdown::Write).unwrap();
            task.join().unwrap().unwrap();
            assert_eq!(rx.into_iter().flatten().collect::<Vec<_>>(), b"later");
        }
    }
    #[test]
    fn 数据报保留目标和空载荷() {
        let mut packet = vec![0, 0, 0];
        encode_address(&mut packet, "test.example", 5353).unwrap();
        let (host, port, payload) = parse_udp(&packet).unwrap();
        assert_eq!(
            (host.as_str(), port, payload),
            ("test.example", 5353, &[][..])
        );
        packet.extend_from_slice(&[1, 2, 0]);
        assert_eq!(parse_udp(&packet).unwrap().2, &[1, 2, 0]);
        packet[2] = 1;
        assert!(parse_udp(&packet).is_err());
    }
    #[test]
    fn 数据报地址截断时拒绝() {
        let packet = [0, 0, 0, 4, 1, 2];
        assert!(parse_udp(&packet).is_err());
    }
}
