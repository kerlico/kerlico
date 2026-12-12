//! One exit, two directions. Each direction blocks on its own read.
//! A quiet direction does not pace the other, and neither side queues
//! more bytes than the buffer it is writing.

use std::io::IoSlice;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use kerlico_shared::{
    ConnectBound,
    InboundStream, NodeTag, OpenError, PlaneFault, Traffic, TrafficCounters, Transport, UserEmail,
};

use crate::Exit;

#[cfg(target_os = "linux")]
pub(super) mod splice;

pub(super) const BUF: usize = 1024 * 1024;
const UDP_BUF: usize = 65_536;
pub(super) const IDLE: Duration = Duration::from_secs(300);

#[derive(Clone, Copy)]
pub struct Flow<'a> {
    pub user: &'a UserEmail,
    pub node: &'a NodeTag,
    pub exit: Exit,
    pub traffic: &'a dyn Traffic,
    pub transport: Transport,
}

pub trait PipeRead: Send {
    fn read_pipe(&mut self, buf: &mut [u8]) -> Result<ReadEvent, OpenError>;
    #[cfg(target_os = "linux")]
    fn native_tcp(&self) -> Option<&std::net::TcpStream> { None }
}

pub enum ReadEvent {
    Data(usize),
    Datagram(usize, std::net::SocketAddr),
    Eof,
}

pub trait PipeWrite: Send {
    /// One write attempt. TCP advances by the accepted prefix, UDP requires a whole packet.
    fn write_pipe(&mut self, buf: &[u8]) -> Result<usize, OpenError>;
    fn write_pipe_vectored(&mut self, bufs: &[IoSlice<'_>]) -> Result<usize, OpenError> {
        self.write_pipe(&bufs[0])
    }
    #[cfg(target_os = "linux")]
    fn native_tcp(&self) -> Option<&std::net::TcpStream> { None }
    fn finish(&mut self) -> Result<(), OpenError> {
        Ok(())
    }
}

pub fn report_connect<T>(stream: &dyn InboundStream, result: Result<T, OpenError>) -> Result<T, OpenError> {
    report_connect_with(stream, result, |_| None)
}

pub(super) fn report_connect_with<T>(
    stream: &dyn InboundStream,
    result: Result<T, OpenError>,
    bound: impl FnOnce(&T) -> Option<ConnectBound>,
) -> Result<T, OpenError> {
    match result {
        Ok(connected) => {
            stream.report_connect_bound(Ok(()), bound(&connected)).map_err(|_| OpenError::Transport)?;
            Ok(connected)
        }
        Err(error) => {
            let _ = stream.report_connect(Err(error.clone()));
            Err(error)
        }
    }
}

pub(super) struct Pace {
    start: Instant,
    last_ms: AtomicU64,
    stop: AtomicBool,
}

impl Pace {
    pub(super) fn new() -> Self {
        Self {
            start: Instant::now(),
            last_ms: AtomicU64::new(0),
            stop: AtomicBool::new(false),
        }
    }

    pub(super) fn mark(&self) {
        let ms = self.start.elapsed().as_millis() as u64;
        self.last_ms.fetch_max(ms, Ordering::Release);
    }

    pub(super) fn idle(&self) -> bool {
        let now = self.start.elapsed().as_millis() as u64;
        now.saturating_sub(self.last_ms.load(Ordering::Acquire)) > IDLE.as_millis() as u64
    }

    fn halt(&self) {
        self.stop.store(true, Ordering::Release);
    }

    fn halted(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
}

pub fn bridge(
    stream: &dyn InboundStream,
    toward_exit: impl PipeWrite,
    from_exit: impl PipeRead + 'static,
    flow: Flow<'_>,
) -> Result<(), OpenError> {
    let pace = Arc::new(Pace::new());
    let counters = flow.traffic.bind(flow.user, flow.node, flow.exit.tag());
    thread::scope(|scope| {
        let pace_up = Arc::clone(&pace);
        let traffic = &counters;
        let up = thread::Builder::new().spawn_scoped(scope, move || {
            let result = pump_up(stream, toward_exit, traffic, flow.transport, &pace_up);
            if result.is_err() { pace_up.halt(); }
            result
        }).map_err(|_| OpenError::Transport)?;
        let down = pump_down(stream, from_exit, &counters, flow.transport, &pace);
        if down.is_err() { pace.halt(); }
        let up = up.join().unwrap_or(Err(OpenError::Transport));
        down.and(up)
    })
}

fn pump_up(
    stream: &dyn InboundStream,
    mut toward_exit: impl PipeWrite,
    traffic: &TrafficCounters,
    transport: Transport,
    pace: &Pace,
) -> Result<(), OpenError> {
    let mut buf = vec![0u8; if transport == Transport::Udp { UDP_BUF } else { BUF }];
    #[cfg(target_os = "linux")]
    let mut check_splice = transport == Transport::Tcp
        && toward_exit.native_tcp().is_some() && stream.can_splice();
    loop {
        if pace.halted() {
            return Ok(());
        }
        // The stream may give its own bytes, so they go to the exit without a copy into `buf`.
        // A TCP read of nothing is EOF, not a write; a UDP datagram of nothing is still sent.
        let mut write = Ok(());
        let read = stream.read_from_user_vectored_to(&mut buf, &mut |bytes| {
            if write.is_err() || pace.halted() {
                return;
            }
            write = match transport {
                Transport::Tcp => write_tcp(
                    bytes,
                    pace,
                    |parts| toward_exit.write_pipe_vectored(parts),
                    |n| traffic.add_uplink(n),
                ),
                Transport::Udp => bytes.iter().try_for_each(|packet| {
                    if pace.halted() { return Ok(()); }
                    match toward_exit.write_pipe(packet) {
                        Ok(n) if n == packet.len() => {
                            pace.mark();
                            traffic.add_uplink(n as u64);
                        }
                        Ok(_) => return Err(OpenError::Transport),
                        // Like the reply path, discard just this datagram on backpressure.
                        Err(OpenError::Again) => {
                            if pace.idle() { pace.halt(); }
                        }
                        Err(error) => return Err(error),
                    }
                    Ok(())
                }),
            };
        });
        write?;
        if pace.halted() {
            return Ok(());
        }
        match read {
            Ok(0) if transport == Transport::Tcp => {
                toward_exit.finish()?;
                return Ok(());
            }
            Err(PlaneFault::Closed) => {
                if transport == Transport::Tcp {
                    toward_exit.finish()?;
                } else {
                    pace.halt();
                }
                return Ok(());
            }
            Ok(_) => {
                #[cfg(target_os = "linux")]
                if check_splice {
                    if let (Some(user), Some(target)) = (stream.raw_read(), toward_exit.native_tcp()) {
                        match splice::forward(&user, target, pace, stream.coalesce_splice_reads(), |n| traffic.add_uplink(n as u64)) {
                            Ok(splice::Outcome::Fallback) => check_splice = false,
                            Ok(splice::Outcome::Stopped) => return Ok(()),
                            Err(error) => { pace.halt(); return Err(error); }
                        }
                    }
                }
            }
            Err(PlaneFault::Again) => {
                if pace.idle() {
                    pace.halt();
                    return Ok(());
                }
            }
            Err(PlaneFault::Transport) => {
                pace.halt();
                return Err(OpenError::Transport);
            }
        }
    }
}

fn pump_down(
    stream: &dyn InboundStream,
    mut from_exit: impl PipeRead,
    traffic: &TrafficCounters,
    transport: Transport,
    pace: &Pace,
) -> Result<(), OpenError> {
    let mut buf = vec![0u8; if transport == Transport::Udp { UDP_BUF } else { BUF }];
    #[cfg(target_os = "linux")]
    let mut check_splice = transport == Transport::Tcp
        && from_exit.native_tcp().is_some() && stream.can_splice();
    loop {
        if pace.halted() {
            return Ok(());
        }
        match from_exit.read_pipe(&mut buf) {
            Ok(ReadEvent::Eof) => {
                if transport != Transport::Tcp || !stream.finish_to_user().map_err(|_| OpenError::Transport)? {
                    pace.halt();
                }
                return Ok(());
            }
            Ok(event @ (ReadEvent::Data(_) | ReadEvent::Datagram(..))) => {
                let (n, source) = match event {
                    ReadEvent::Data(n) => (n, None),
                    ReadEvent::Datagram(n, source) => (n, Some(source)),
                    _ => unreachable!(),
                };
                if transport == Transport::Udp {
                    // The inbound may have closed while the exit was reading.
                    if pace.halted() { return Ok(()); }
                    // 每次写入恰好一个数据报，零长度也必须实际调用。
                    let written = match stream.forward_datagram(&buf[..n], source) {
                        Ok(written) => written,
                        Err(PlaneFault::Again) if pace.idle() => {
                            pace.halt();
                            return Ok(());
                        }
                        Err(PlaneFault::Again) => continue,
                        Err(_) => return Err(OpenError::Transport),
                    };
                    if written != n {
                        pace.halt();
                        return Err(OpenError::Transport);
                    }
                    pace.mark();
                    traffic.add_downlink(n as u64);
                } else {
                    write_tcp(
                        &[IoSlice::new(&buf[..n])],
                        pace,
                        |parts| write_stream(stream, &parts[0]),
                        |n| traffic.add_downlink(n),
                    )?;
                }
                #[cfg(target_os = "linux")]
                if check_splice {
                    if let (Some(source), Some(user)) = (from_exit.native_tcp(), stream.raw_write()) {
                        match splice::forward(source, &user, pace, stream.coalesce_splice_reads(), |n| traffic.add_downlink(n as u64)) {
                            Ok(splice::Outcome::Fallback) => check_splice = false,
                            Ok(splice::Outcome::Stopped) => return Ok(()),
                            Err(error) => { pace.halt(); return Err(error); }
                        }
                    }
                }
            }
            Err(OpenError::Again) => {
                if pace.idle() {
                    pace.halt();
                    return Ok(());
                }
            }
            Err(error) => {
                pace.halt();
                return Err(error);
            }
        }
    }
}

pub(super) fn write_stream(stream: &dyn InboundStream, chunk: &[u8]) -> Result<usize, OpenError> {
    stream.write_to_user(chunk).map_err(|error| match error {
        PlaneFault::Again => OpenError::Again,
        _ => OpenError::Transport,
    })
}

// Each successful prefix advances the shared idle clock and the live counters.
// A retry keeps the remaining slices borrowed until delivery or cancellation.
pub(super) fn write_tcp(
    mut parts: &[IoSlice<'_>],
    pace: &Pace,
    mut write: impl FnMut(&[IoSlice<'_>]) -> Result<usize, OpenError>,
    mut count: impl FnMut(u64),
) -> Result<(), OpenError> {
    let mut offset = 0;
    while let Some(first) = parts.first() {
        if pace.halted() {
            return Ok(());
        }
        if first.is_empty() {
            parts = &parts[1..];
            continue;
        }
        // Limit the number of vectors per syscall and finish a partially
        // consumed region before offering more complete regions.
        let result = if offset == 0 {
            write(&parts[..parts.len().min(64)])
        } else {
            write(&[IoSlice::new(&first[offset..])])
        };
        let mut written = match result {
            Ok(0) => return Err(OpenError::Transport),
            Ok(n) => n,
            Err(OpenError::Again) => {
                if pace.halted() || pace.idle() {
                    pace.halt();
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(5));
                continue;
            }
            Err(error) => return Err(error),
        };
        pace.mark();
        count(written as u64);
        while !parts.is_empty() && written >= parts[0].len() - offset {
            written -= parts[0].len() - offset;
            parts = &parts[1..];
            offset = 0;
        }
        offset += written;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    struct Replies(VecDeque<&'static [u8]>);

    impl PipeRead for Replies {
        fn read_pipe(&mut self, buf: &mut [u8]) -> Result<ReadEvent, OpenError> {
            let Some(packet) = self.0.pop_front() else {
                return Ok(ReadEvent::Eof);
            };
            buf[..packet.len()].copy_from_slice(packet);
            Ok(ReadEvent::Data(packet.len()))
        }
    }

    struct Stalled<'a> {
        pace: &'a Pace,
        calls: AtomicU64,
    }

    impl InboundStream for Stalled<'_> {
        fn read_from_user(&self, _: &mut [u8]) -> Result<usize, PlaneFault> {
            unreachable!()
        }

        fn write_to_user(&self, buf: &[u8]) -> Result<usize, PlaneFault> {
            match self.calls.fetch_add(1, Ordering::Relaxed) {
                0 => Ok(2),
                1 => {
                    assert_eq!(buf, b"ply");
                    self.pace.halt();
                    Err(PlaneFault::Again)
                }
                _ => panic!("retried a cancelled write"),
            }
        }
    }

    #[test]
    fn tcp_downlink_stops_on_cancellation_and_counts_the_written_prefix() {
        let pace = Pace::new();
        let stream = Stalled { pace: &pace, calls: AtomicU64::new(0) };
        let downlink = std::array::from_fn(|_| Arc::new(AtomicU64::new(0)));
        let counters = TrafficCounters::new(Default::default(), downlink.clone());
        let replies = Replies(VecDeque::from([&b"reply"[..]]));
        pump_down(&stream, replies, &counters, Transport::Tcp, &pace).unwrap();
        assert!(downlink.iter().all(|counter| counter.load(Ordering::Relaxed) == 2));
    }

    #[test]
    fn stalled_tcp_write_observes_both_directions_idle_deadline() {
        let expired = || Pace {
            start: Instant::now() - IDLE - Duration::from_secs(1),
            ..Pace::new()
        };
        for opposite_active in [false, true] {
            let pace = expired();
            let mut calls = 0;
            let mut counted = 0;
            write_tcp(&[IoSlice::new(b"abc")], &pace, |parts| {
                calls += 1;
                if calls == 1 {
                    if opposite_active {
                        pace.mark();
                    }
                    Err(OpenError::Again)
                } else {
                    assert!(opposite_active, "retried past the idle deadline");
                    Ok(parts[0].len())
                }
            }, |n| counted += n).unwrap();
            assert_eq!(pace.halted(), !opposite_active);
            assert_eq!(counted, if opposite_active { 3 } else { 0 });
        }
    }

    #[test]
    fn tcp_uplink_finishes_after_retry_without_closing_the_downlink() {
        struct Request(AtomicBool);
        impl InboundStream for Request {
            fn read_from_user(&self, buf: &mut [u8]) -> Result<usize, PlaneFault> {
                if self.0.swap(true, Ordering::Relaxed) {
                    return Ok(0);
                }
                buf[..3].copy_from_slice(b"abc");
                Ok(3)
            }

            fn write_to_user(&self, _: &[u8]) -> Result<usize, PlaneFault> {
                unreachable!()
            }
        }

        struct Writer<'a>(&'a mut Vec<u8>, bool);
        impl PipeWrite for Writer<'_> {
            fn write_pipe(&mut self, buf: &[u8]) -> Result<usize, OpenError> {
                if !self.1 {
                    self.1 = true;
                    return Err(OpenError::Again);
                }
                self.0.push(buf[0]);
                Ok(1)
            }

            fn finish(&mut self) -> Result<(), OpenError> {
                self.0.push(b'!');
                Ok(())
            }
        }

        let pace = Pace::new();
        let uplink = std::array::from_fn(|_| Arc::new(AtomicU64::new(0)));
        let counters = TrafficCounters::new(uplink.clone(), Default::default());
        let mut sent = Vec::new();
        pump_up(
            &Request(AtomicBool::new(false)),
            Writer(&mut sent, false),
            &counters,
            Transport::Tcp,
            &pace,
        ).unwrap();
        assert_eq!(sent, b"abc!");
        assert!(!pace.halted());
        assert!(uplink.iter().all(|counter| counter.load(Ordering::Relaxed) == 3));
    }

    #[derive(Default)]
    struct Backpressure(AtomicBool);

    impl InboundStream for Backpressure {
        fn read_from_user(&self, _buf: &mut [u8]) -> Result<usize, PlaneFault> {
            Err(PlaneFault::Closed)
        }

        fn write_to_user(&self, buf: &[u8]) -> Result<usize, PlaneFault> {
            if !self.0.swap(true, Ordering::Relaxed) {
                assert_eq!(buf, b"dropped");
                return Err(PlaneFault::Again);
            }
            assert_eq!(buf, b"reply");
            Ok(buf.len())
        }
    }

    #[test]
    fn udp_uplink_skips_a_refused_packet_and_counts_the_next_one() {
        struct Packets(AtomicU64);
        impl InboundStream for Packets {
            fn read_from_user(&self, buf: &mut [u8]) -> Result<usize, PlaneFault> {
                let packet: &[u8] = match self.0.fetch_add(1, Ordering::Relaxed) {
                    0 => b"dropped",
                    1 => b"next",
                    _ => return Err(PlaneFault::Closed),
                };
                buf[..packet.len()].copy_from_slice(packet);
                Ok(packet.len())
            }

            fn write_to_user(&self, _: &[u8]) -> Result<usize, PlaneFault> {
                unreachable!()
            }
        }
        struct ExitWriter;
        impl PipeWrite for ExitWriter {
            fn write_pipe(&mut self, buf: &[u8]) -> Result<usize, OpenError> {
                if buf == b"dropped" {
                    return Err(OpenError::Again);
                }
                assert_eq!(buf, b"next");
                Ok(buf.len())
            }
        }
        let uplink = std::array::from_fn(|_| Arc::new(AtomicU64::new(0)));
        let counters = TrafficCounters::new(uplink.clone(), Default::default());
        pump_up(
            &Packets(AtomicU64::new(0)),
            ExitWriter,
            &counters,
            Transport::Udp,
            &Pace::new(),
        )
        .unwrap();
        assert!(uplink.iter().all(|counter| counter.load(Ordering::Relaxed) == 4));
    }

    #[test]
    fn closing_during_a_udp_read_prevents_a_late_delivery() {
        struct Late<'a>(&'a Pace);
        impl PipeRead for Late<'_> {
            fn read_pipe(&mut self, _: &mut [u8]) -> Result<ReadEvent, OpenError> {
                self.0.halt();
                Ok(ReadEvent::Datagram(0, "127.0.0.1:53".parse().unwrap()))
            }
        }
        struct Closed;
        impl InboundStream for Closed {
            fn read_from_user(&self, _: &mut [u8]) -> Result<usize, PlaneFault> { unreachable!() }
            fn write_to_user(&self, _: &[u8]) -> Result<usize, PlaneFault> { panic!("late UDP reply") }
        }
        let pace = Pace::new();
        let traffic = TrafficCounters::new(Default::default(), Default::default());
        pump_down(&Closed, Late(&pace), &traffic, Transport::Udp, &pace).unwrap();
    }

    #[test]
    fn udp_downlink_survives_temporary_backpressure() {
        let uplink = std::array::from_fn(|_| Arc::new(AtomicU64::new(0)));
        let downlink = std::array::from_fn(|_| Arc::new(AtomicU64::new(0)));
        let counters = TrafficCounters::new(uplink, downlink.clone());
        let replies = Replies(VecDeque::from([&b"dropped"[..], &b"reply"[..]]));
        pump_down(
            &Backpressure::default(),
            replies,
            &counters,
            Transport::Udp,
            &Pace::new(),
        )
        .unwrap();
        assert!(downlink.iter().all(|counter| counter.load(Ordering::Relaxed) == 5));
    }
}
