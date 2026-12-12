use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::RecvTimeoutError;
use std::thread;
use std::time::Duration;

use kerlico_shared::Settings;
use kerlico_shared::dispatch;
use socket2::{Domain, Protocol, Socket, Type};

use crate::Stats;

const QUEUE_WAIT: Duration = Duration::from_secs(3);
const MAX_HEADERS: usize = 64 * 1024;
const MAX_MESSAGE: usize = 1024 * 1024;
const MAX_STREAMS: usize = 64;
const MAX_BUFFERED: usize = 4 * MAX_MESSAGE;
const FRAME_SIZE: usize = 16 * 1024;
const INITIAL_WINDOW: i64 = 65_535;

pub struct Cmd {
    tag: String,
    email: String,
    settings: Option<Settings>,
    reply: dispatch::Reply<bool>,
}

impl Cmd {
    pub(super) fn apply(self, update: impl FnOnce(&str, &str, Option<&Settings>) -> bool) {
        self.reply.apply(|| update(&self.tag, &self.email, self.settings.as_ref()));
    }
}

pub fn serve(addr: SocketAddr, tx: dispatch::Sender<Cmd>, stats: Stats) -> Option<SocketAddr> {
    let listener = bind(addr).ok()?;
    let bound = listener.local_addr().ok()?;
    thread::Builder::new().spawn(move || {
        crate::serve_tcp(listener, move |stream| connection(stream, tx, stats));
    }).ok()?;
    Some(bound)
}

fn bind(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(128)?;
    Ok(TcpListener::from(socket))
}

fn connection(mut tcp: TcpStream, tx: dispatch::Sender<Cmd>, stats: Stats) -> io::Result<()> {
    tcp.set_nodelay(true).ok();
    tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(30)))?;
    let mut preface = [0u8; 24];
    if tcp.read_exact(&mut preface).is_err() || &preface != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" {
        return Ok(());
    }
    let mut settings = vec![0, 3]; // SETTINGS_MAX_CONCURRENT_STREAMS
    settings.extend_from_slice(&(MAX_STREAMS as u32).to_be_bytes());
    tcp.write_all(&frame(4, 0, 0, &settings))?;
    requests(&tcp, &tcp, &tx, &stats)
}

#[derive(Default)]
enum Method {
    Stats,
    Add,
    Remove,
    #[default]
    Unknown,
}

#[derive(Default)]
struct Request {
    method: Method,
    header_bytes: usize,
    data: Vec<u8>,
}

enum Exchange {
    Receiving(Request),
    Sending { data: Vec<u8>, sent: usize, request_len: usize },
}

struct Stream {
    window: i64,
    exchange: Exchange,
}

struct Streams {
    open: BTreeMap<u32, Stream>,
    buffered: usize,
    initial_window: i64,
    window: i64,
}

impl Streams {
    fn new() -> Self {
        Self {
            open: BTreeMap::new(),
            buffered: 0,
            initial_window: INITIAL_WINDOW,
            window: INITIAL_WINDOW,
        }
    }

    fn request(&mut self, id: u32) -> io::Result<&mut Request> {
        match &mut self.open.get_mut(&id).ok_or(io::ErrorKind::InvalidData)?.exchange {
            Exchange::Receiving(request) => Ok(request),
            Exchange::Sending { .. } => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    fn remove(&mut self, id: u32) {
        if let Some(stream) = self.open.remove(&id) {
            self.buffered -= match stream.exchange {
                Exchange::Receiving(request) => request.data.len(),
                Exchange::Sending { request_len, .. } => request_len,
            };
        }
    }

    fn settings(&mut self, payload: &[u8]) -> io::Result<()> {
        for setting in payload.chunks_exact(6) {
            let key = u16::from_be_bytes([setting[0], setting[1]]);
            let value = u32::from_be_bytes(setting[2..].try_into().unwrap());
            match key {
                4 if value <= i32::MAX as u32 => {
                    let delta = i64::from(value) - self.initial_window;
                    for stream in self.open.values_mut() {
                        // Reducing INITIAL_WINDOW_SIZE may leave negative credit.
                        add_credit(&mut stream.window, delta)?;
                    }
                    self.initial_window = i64::from(value);
                }
                4 => return Err(io::ErrorKind::InvalidData.into()),
                5 if !(16_384..=16_777_215).contains(&value) => {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn answer(
        &mut self,
        output: &mut impl Write,
        id: u32,
        tx: &dispatch::Sender<Cmd>,
        stats: &Stats,
    ) -> io::Result<()> {
        let request = self.request(id)?;
        let request_len = request.data.len();
        let (status, body) = route(request, tx, stats).unwrap_or(("3", Vec::new()));
        if status != "0" {
            write_headers(output, id, true, Some(status))?;
            self.remove(id);
            return Ok(());
        }
        write_headers(output, id, true, None)?;
        // Keep the request's reservation until these bytes drain. A successful
        // reply contains at most the echoed name and one extra varint field.
        self.open.get_mut(&id).unwrap().exchange = Exchange::Sending {
            data: grpc_prefix(&body),
            sent: 0,
            request_len,
        };
        self.flush(output)
    }

    fn flush(&mut self, output: &mut impl Write) -> io::Result<()> {
        let mut finished = Vec::new();
        for (&id, stream) in &mut self.open {
            let Exchange::Sending { data, sent, .. } = &mut stream.exchange else {
                continue;
            };
            while *sent < data.len() && self.window > 0 && stream.window > 0 {
                let credit = self.window.min(stream.window) as usize;
                let size = FRAME_SIZE.min(credit).min(data.len() - *sent);
                output.write_all(&frame(0, 0, id, &data[*sent..*sent + size]))?;
                *sent += size;
                self.window -= size as i64;
                stream.window -= size as i64;
            }
            if *sent == data.len() {
                write_headers(output, id, false, Some("0"))?;
                finished.push(id);
            }
        }
        for id in finished {
            self.remove(id);
        }
        Ok(())
    }
}

fn add_credit(window: &mut i64, delta: i64) -> io::Result<()> {
    *window += delta;
    if *window > i64::from(i32::MAX) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

fn requests(
    mut input: impl Read,
    mut output: impl Write,
    tx: &dispatch::Sender<Cmd>,
    stats: &Stats,
) -> io::Result<()> {
    let mut decoder = hpack::Decoder::new();
    let mut streams = Streams::new();
    let mut last_id = 0;
    while let Some((kind, flags, id, payload)) = read_frame(&mut input) {
        let end_stream = flags & 1 != 0;
        match kind {
            4 => {
                if id != 0 || payload.len() % 6 != 0 || (flags & 1 != 0 && !payload.is_empty()) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if flags & 1 == 0 {
                    streams.settings(&payload)?;
                    output.write_all(&frame(4, 1, 0, &[]))?;
                    streams.flush(&mut output)?;
                }
                continue;
            }
            6 => {
                if id != 0 || payload.len() != 8 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if flags & 1 == 0 {
                    output.write_all(&frame(6, 1, 0, &payload))?;
                }
                continue;
            }
            8 => {
                let bytes = payload.as_slice().try_into().map_err(|_| io::ErrorKind::InvalidData)?;
                let amount = i64::from(u32::from_be_bytes(bytes) & 0x7fff_ffff);
                if amount == 0 || id > last_id {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if id == 0 {
                    add_credit(&mut streams.window, amount)?;
                } else if let Some(stream) = streams.open.get_mut(&id) {
                    add_credit(&mut stream.window, amount)?;
                }
                streams.flush(&mut output)?;
                continue;
            }
            3 => {
                if id == 0 || id > last_id || payload.len() != 4 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                streams.remove(id);
                continue;
            }
            1 => {
                let initial = id > last_id;
                if initial {
                    if id % 2 == 0 || streams.open.len() >= MAX_STREAMS {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    last_id = id;
                    streams.open.insert(id, Stream {
                        window: streams.initial_window,
                        exchange: Exchange::Receiving(Request::default()),
                    });
                } else if !end_stream {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let request = streams.request(id)?;
                let block = read_headers(
                    &mut input, id, flags, &payload, MAX_HEADERS - request.header_bytes,
                )?;
                request.header_bytes += block.len();
                // HPACK state changes in header arrival order, even for streams
                // later reset by the client. Trailers cannot change the route.
                let method = decode_method(&mut decoder, &block)?;
                if initial {
                    request.method = method.unwrap_or_default();
                } else if method.is_some() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
            0 => {
                let bytes = data_bytes(&payload, flags).ok_or(io::ErrorKind::InvalidData)?;
                if bytes.len() > MAX_BUFFERED - streams.buffered
                    || !append(&mut streams.request(id)?.data, bytes, MAX_MESSAGE)
                {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                streams.buffered += bytes.len();
                // Return receive credit, including padding, only after admission.
                if !payload.is_empty() {
                    let credit = (payload.len() as u32).to_be_bytes();
                    output.write_all(&frame(8, 0, 0, &credit))?;
                    if !end_stream {
                        output.write_all(&frame(8, 0, id, &credit))?;
                    }
                }
            }
            9 => return Err(io::ErrorKind::InvalidData.into()),
            _ => continue,
        }
        if end_stream {
            streams.answer(&mut output, id, tx, stats)?;
        }
    }
    Ok(())
}

fn read_headers(
    input: &mut impl Read,
    id: u32,
    mut flags: u8,
    payload: &[u8],
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut block = Vec::new();
    let first = header_bytes(payload, flags).ok_or(io::ErrorKind::InvalidData)?;
    if !append(&mut block, first, limit) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    while flags & 4 == 0 {
        let Some((9, next_flags, stream, fragment)) = read_frame(input) else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        if stream != id || !append(&mut block, &fragment, limit) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        flags = next_flags;
    }
    Ok(block)
}

fn decode_method(decoder: &mut hpack::Decoder<'_>, block: &[u8]) -> io::Result<Option<Method>> {
    check_table_updates(block).ok_or(io::ErrorKind::InvalidData)?;
    let mut method = None;
    let mut duplicate = false;
    decoder.decode_with_cb(block, |key, value| {
        if key.as_ref() == b":path" {
            duplicate |= method.is_some();
            method = Some(match value.as_ref() {
                b"/kerlico.Stats/Get" => Method::Stats,
                b"/kerlico.Users/Add" => Method::Add,
                b"/kerlico.Users/Remove" => Method::Remove,
                _ => Method::Unknown,
            });
        }
    }).map_err(|_| io::ErrorKind::InvalidData)?;
    if duplicate {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(method)
}

// hpack 0.3 accepts unbounded table updates and assumes their integers are
// complete. Walk field boundaries without decoding values or allocating them.
fn check_table_updates(mut block: &[u8]) -> Option<()> {
    fn integer(input: &mut &[u8], mask: u8) -> Option<usize> {
        let (&first, rest) = input.split_first()?;
        *input = rest;
        if first & mask != mask {
            return Some(usize::from(first & mask));
        }
        let (extra, count) = varint_at(&rest[..rest.len().min(4)], 0)?;
        *input = &rest[count..];
        Some(usize::from(mask) + extra as usize)
    }

    let mut fields = false;
    while let Some(&first) = block.first() {
        if first & 0xe0 == 0x20 {
            if fields || integer(&mut block, 0x1f)? > 4096 {
                return None;
            }
            continue;
        }
        fields = true;
        if first & 0x80 != 0 {
            integer(&mut block, 0x7f)?;
            continue;
        }
        let mask = if first & 0x40 != 0 { 0x3f } else { 0x0f };
        let strings = if integer(&mut block, mask)? == 0 { 2 } else { 1 };
        for _ in 0..strings {
            let length = integer(&mut block, 0x7f)?;
            block = block.get(length..)?;
        }
    }
    Some(())
}

fn write_headers(
    output: &mut impl Write,
    id: u32,
    initial: bool,
    status: Option<&str>,
) -> io::Result<()> {
    // Replies never reference dynamic entries. Advertise a zero-sized
    // encoder table even when the client has just lowered its limit.
    let mut block = vec![0x20];
    let mut encoder = hpack::Encoder::new();
    if initial {
        block.extend(encoder.encode([
            (&b":status"[..], &b"200"[..]),
            (&b"content-type"[..], &b"application/grpc"[..]),
        ]));
    }
    if let Some(status) = status {
        block.extend(encoder.encode([(&b"grpc-status"[..], status.as_bytes())]));
    }
    let flags = if status.is_some() { 0x5 } else { 0x4 };
    output.write_all(&frame(1, flags, id, &block))
}

fn route(
    request: &Request,
    tx: &dispatch::Sender<Cmd>,
    stats: &Stats,
) -> Option<(&'static str, Vec<u8>)> {
    match request.method {
        Method::Stats => {
            let [name, _] = text_fields(grpc_message(&request.data)?, 1, None)?;
            Some(("0", stat_message(name, stats.get(name))))
        }
        Method::Add | Method::Remove => {
            let mut settings = matches!(request.method, Method::Add).then(Settings::default);
            let [tag, email] = text_fields(grpc_message(&request.data)?, 2, settings.as_mut())?;
            let status = user_status(tx, tag.into(), email.into(), settings, QUEUE_WAIT);
            Some((status, Vec::new()))
        }
        Method::Unknown => Some(("12", Vec::new())),
    }
}

fn user_status(
    tx: &dispatch::Sender<Cmd>,
    tag: String,
    email: String,
    settings: Option<Settings>,
    queue_wait: Duration,
) -> &'static str {
    if tag.is_empty() || email.is_empty() {
        return "3";
    }
    match dispatch::request(queue_wait, |reply| {
        let _ = tx.send(Cmd { tag, email, settings, reply });
    }) {
        Ok(true) => "0",
        Ok(false) => "5",
        Err(RecvTimeoutError::Disconnected) => "2",
        Err(RecvTimeoutError::Timeout) => "4",
    }
}

fn grpc_message(data: &[u8]) -> Option<&[u8]> {
    let (prefix, message) = data.split_first_chunk::<5>()?;
    let len = u32::from_be_bytes(prefix[1..].try_into().ok()?);
    (prefix[0] == 0 && len as usize == message.len()).then_some(message)
}

fn grpc_prefix(message: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 0, 0, 0, 0];
    let len = message.len() as u32;
    out[1..5].copy_from_slice(&len.to_be_bytes());
    out.extend_from_slice(message);
    out
}

fn stat_message(name: &str, value: u64) -> Vec<u8> {
    let mut out = proto_bytes(1, name.as_bytes());
    out.extend(proto_varint(2, value));
    out
}

// The unary requests have one or two text fields. Add also accepts a
// repeated key/value entry. Validate the entire message before dispatch.
fn text_fields<'a>(
    buf: &'a [u8],
    count: usize,
    mut settings: Option<&mut Settings>,
) -> Option<[&'a str; 2]> {
    let mut out = [""; 2];
    let mut offset = 0;
    while offset < buf.len() {
        let (key, next) = varint_at(buf, offset)?;
        let field = usize::try_from(key >> 3).ok()?;
        if !(1..=0x1fff_ffff).contains(&field)
            || ((field <= count || (field == 3 && settings.is_some())) && key & 7 != 2)
        {
            return None;
        }
        offset = next;
        match key & 7 {
            0 => offset = varint_at(buf, offset)?.1,
            2 => {
                let (len, next) = varint_at(buf, offset)?;
                offset = next.checked_add(usize::try_from(len).ok()?)?;
                let bytes = buf.get(next..offset)?;
                if field <= count {
                    out[field - 1] = std::str::from_utf8(bytes).ok()?;
                } else if field == 3 {
                    if let Some(settings) = settings.as_deref_mut() {
                        let [key, value] = text_fields(bytes, 2, None)?;
                        if !key.is_empty() {
                            settings.insert_text(key, value);
                        }
                    }
                }
            }
            1 => offset += 8,
            5 => offset += 4,
            _ => return None,
        }
    }
    (offset == buf.len()).then_some(out)
}

fn proto_bytes(field: u32, bytes: &[u8]) -> Vec<u8> {
    let mut out = varint_bytes(((field as u64) << 3) | 2);
    out.extend(varint_bytes(bytes.len() as u64));
    out.extend_from_slice(bytes);
    out
}

fn proto_varint(field: u32, value: u64) -> Vec<u8> {
    let mut out = varint_bytes((field as u64) << 3);
    out.extend(varint_bytes(value));
    out
}

fn varint_bytes(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
    out
}

fn varint_at(buf: &[u8], mut offset: usize) -> Option<(u64, usize)> {
    let mut value = 0u64;
    let mut shift = 0;
    while offset < buf.len() && shift <= 63 {
        let byte = buf[offset];
        offset += 1;
        if shift == 63 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some((value, offset));
        }
        shift += 7;
    }
    None
}

fn read_frame(tcp: &mut impl Read) -> Option<(u8, u8, u32, Vec<u8>)> {
    let mut head = [0u8; 9];
    tcp.read_exact(&mut head).ok()?;
    let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
    if len > MAX_MESSAGE {
        return None;
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        tcp.read_exact(&mut payload).ok()?;
    }
    let id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
    Some((head[3], head[4], id, payload))
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u32;
    let mut out = len.to_be_bytes()[1..].to_vec();
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn append(buffer: &mut Vec<u8>, bytes: &[u8], limit: usize) -> bool {
    if bytes.len() > limit.saturating_sub(buffer.len()) {
        return false;
    }
    buffer.extend_from_slice(bytes);
    true
}

fn header_bytes(payload: &[u8], flags: u8) -> Option<&[u8]> {
    let bytes = data_bytes(payload, flags)?;
    if flags & 0x20 != 0 {
        bytes.get(5..)
    } else {
        Some(bytes)
    }
}

fn data_bytes(payload: &[u8], flags: u8) -> Option<&[u8]> {
    if flags & 0x8 == 0 {
        return Some(payload);
    }
    let (&pad, bytes) = payload.split_first()?;
    let end = bytes.len().checked_sub(usize::from(pad))?;
    bytes.get(..end)
}

#[cfg(test)]
mod tests {
    #[test]
    fn request_parts_stay_bounded_and_reject_invalid_padding() {
        let mut buffer = Vec::new();
        assert!(super::append(&mut buffer, b"ab", 3));
        assert!(super::append(&mut buffer, b"c", 3));
        assert!(!super::append(&mut buffer, b"d", 3));
        assert_eq!(buffer, b"abc");
        assert_eq!(super::header_bytes(&[1, 9, 0], 0x08), Some(&[9][..]));
        assert_eq!(super::header_bytes(&[2, 0], 0x08), None);
    }

    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::mpsc::Receiver;

    fn headers(encoder: &mut hpack::Encoder<'_>, path: &[u8]) -> Vec<u8> {
        encoder.encode([
            (&b":method"[..], &b"POST"[..]),
            (&b":path"[..], path),
            (&b":scheme"[..], &b"http"[..]),
            (&b"content-type"[..], &b"application/grpc"[..]),
            (&b"x-client"[..], &b"shared"[..]),
        ])
    }

    fn replies(mut input: &[u8]) -> Vec<(u32, Vec<u8>)> {
        let mut replies = Vec::new();
        while let Some((kind, _, id, payload)) = read_frame(&mut input) {
            if kind == 0 {
                replies.push((id, grpc_message(&payload).unwrap().to_vec()));
            }
        }
        replies
    }

    fn statuses(mut input: &[u8]) -> Vec<(u32, String)> {
        let mut decoder = hpack::Decoder::new();
        let mut statuses = Vec::new();
        while let Some((kind, flags, id, payload)) = read_frame(&mut input) {
            if kind == 1 {
                for (key, value) in decoder.decode(&payload).unwrap() {
                    if key == b"grpc-status" {
                        assert_eq!(flags, 5);
                        statuses.push((id, String::from_utf8(value).unwrap()));
                    }
                }
            }
        }
        statuses
    }

    #[test]
    fn interleaved_user_changes_keep_their_method_body_and_stream_id() {
        let mut encoder = hpack::Encoder::new();
        let add = headers(&mut encoder, b"/kerlico.Users/Add");
        let remove = headers(&mut encoder, b"/kerlico.Users/Remove");
        // The later block references x-client from the first, still open stream.
        assert!(hpack::Decoder::new().decode(&remove).is_err());
        let first = grpc_prefix(&[proto_bytes(1, b"a"), proto_bytes(2, b"alice")].concat());
        let second = grpc_prefix(&[proto_bytes(1, b"b"), proto_bytes(2, b"bob")].concat());
        let wire = [
            frame(1, 4, 1, &add),
            frame(0, 0, 1, &first[..7]),
            frame(1, 4, 3, &remove),
            frame(0, 1, 3, &second),
            frame(0, 1, 1, &first[7..]),
        ].concat();
        let (tx, rx) = dispatch::channel::<Cmd>(None);
        let worker = thread::spawn(move || {
            for expected in [("b", "bob", false), ("a", "alice", true)] {
                let cmd = rx.recv_timeout(Duration::from_secs(3)).unwrap();
                cmd.apply(|tag, email, settings| {
                    assert_eq!((tag, email, settings.is_some()), expected);
                    true
                });
            }
        });
        let mut output = Vec::new();
        requests(&wire[..], &mut output, &tx, &Stats::new()).unwrap();
        worker.join().unwrap();
        assert_eq!(replies(&output), [(3, Vec::<u8>::new()), (1, Vec::<u8>::new())]);
    }

    #[test]
    fn reset_discards_only_its_request_and_fragmented_end_stream_is_honored() {
        let mut encoder = hpack::Encoder::new();
        let cancelled = headers(&mut encoder, b"/kerlico.Users/Remove");
        let stats = headers(&mut encoder, b"/kerlico.Stats/Get");
        let trailers = encoder.encode([(&b"x-end"[..], &b"done"[..])]);
        let empty = headers(&mut encoder, b"/kerlico.Stats/Get");
        let wire = [
            frame(1, 4, 1, &cancelled),
            frame(0, 0, 1, &grpc_prefix(&proto_bytes(1, b"cancelled"))),
            frame(1, 4, 3, &stats),
            frame(0, 0, 3, &grpc_prefix(&proto_bytes(1, b"counter"))),
            frame(3, 0, 1, &8u32.to_be_bytes()),
            frame(1, 1, 3, &trailers[..1]),
            frame(9, 4, 3, &trailers[1..]),
            frame(1, 1, 5, &empty[..1]),
            frame(9, 4, 5, &empty[1..]),
        ].concat();
        let (tx, rx) = dispatch::channel(None);
        let mut output = Vec::new();
        requests(&wire[..], &mut output, &tx, &Stats::new()).unwrap();
        assert!(rx.try_recv().is_err());
        assert_eq!(replies(&output), [(3, stat_message("counter", 0))]);
        assert_eq!(statuses(&output), [(3, "0".to_string()), (5, "3".to_string())]);
    }

    #[test]
    fn incomplete_user_changes_are_rejected_before_dispatch() {
        let account = [proto_bytes(1, b"node"), proto_bytes(2, b"alice")].concat();
        let valid = grpc_prefix(&account);
        let mut short = valid.clone();
        short[4] += 1;
        let mut compressed = valid.clone();
        compressed[0] = 1;
        let malformed = [
            short,
            compressed,
            [valid.clone(), valid].concat(),
            grpc_prefix(&[account.clone(), vec![0x18, 0x80]].concat()),
            grpc_prefix(&[account.clone(), vec![0x25, 0, 0]].concat()),
            grpc_prefix(&[account.clone(), vec![0x1a], varint_bytes(u64::MAX)].concat()),
            grpc_prefix(&[account.clone(), proto_bytes(2, &[0xff])].concat()),
        ];
        let mut wire = Vec::new();
        let mut encoder = hpack::Encoder::new();
        let mut expected = Vec::new();
        let mut id = 1;
        for path in ["/kerlico.Users/Add", "/kerlico.Users/Remove"] {
            for data in &malformed {
                wire.extend(frame(1, 4, id, &headers(&mut encoder, path.as_bytes())));
                wire.extend(frame(0, 1, id, data));
                expected.push((id, "3".to_string()));
                id += 2;
            }
        }
        // The outer message is complete, but its setting value is truncated.
        let setting = [proto_bytes(1, b"key"), vec![0x12, 2, b'x']].concat();
        let add = grpc_prefix(&[account, proto_bytes(3, &setting)].concat());
        wire.extend(frame(1, 4, id, &headers(&mut encoder, b"/kerlico.Users/Add")));
        wire.extend(frame(0, 1, id, &add));
        expected.push((id, "3".to_string()));
        let (tx, rx) = dispatch::channel(None);
        let mut output = Vec::new();
        requests(&wire[..], &mut output, &tx, &Stats::new()).unwrap();
        assert!(rx.try_recv().is_err());
        assert!(replies(&output).is_empty());
        assert_eq!(statuses(&output), expected);
    }

    #[test]
    fn small_stream_windows_can_resume_out_of_order_and_reset_pending_replies() {
        let mut encoder = hpack::Encoder::new();
        let one = headers(&mut encoder, b"/kerlico.Stats/Get");
        let three = headers(&mut encoder, b"/kerlico.Stats/Get");
        let input = [
            frame(4, 0, 0, &[0, 4, 0, 0, 0, 0]),
            frame(1, 4, 1, &one),
            frame(0, 1, 1, &grpc_prefix(&proto_bytes(1, b"cancelled"))),
            frame(1, 4, 3, &three),
            frame(8, 0, 3, &2u32.to_be_bytes()),
            frame(0, 1, 3, &grpc_prefix(&proto_bytes(1, b"live"))),
            frame(8, 0, 3, &100u32.to_be_bytes()),
            frame(3, 0, 1, &8u32.to_be_bytes()),
            frame(8, 0, 1, &100u32.to_be_bytes()),
        ].concat();
        let (tx, _) = dispatch::channel(None);
        let mut output = Vec::new();
        requests(&input[..], &mut output, &tx, &Stats::new()).unwrap();
        let mut pieces = Vec::new();
        let mut frames = &output[..];
        while let Some((kind, _, id, data)) = read_frame(&mut frames) {
            if kind == 0 {
                assert_eq!(id, 3);
                pieces.push(data);
            }
        }
        assert_eq!(pieces[0].len(), 2);
        assert_eq!(pieces.concat(), grpc_prefix(&stat_message("live", 0)));
        assert_eq!(statuses(&output), [(3, "0".to_string())]);
    }

    #[test]
    fn long_stats_reply_waits_for_both_windows_before_trailers() {
        let name = "n".repeat(70_000);
        let request = grpc_prefix(&proto_bytes(1, name.as_bytes()));
        let mut wire = frame(1, 4, 1, &headers(&mut hpack::Encoder::new(), b"/kerlico.Stats/Get"));
        for part in request.chunks(FRAME_SIZE) {
            wire.extend(frame(0, 0, 1, part));
        }
        wire.extend(frame(0, 1, 1, &[]));
        wire.extend(frame(8, 0, 1, &65_535u32.to_be_bytes()));
        wire.extend(frame(6, 0, 0, b"boundary"));
        wire.extend(frame(8, 0, 0, &65_535u32.to_be_bytes()));

        let (tx, _) = dispatch::channel(None);
        let mut output = Vec::new();
        requests(&wire[..], &mut output, &tx, &Stats::new()).unwrap();
        let mut frames = &output[..];
        let mut received = Vec::new();
        let mut boundary = false;
        let expected = grpc_prefix(&stat_message(&name, 0));
        while let Some((kind, flags, id, data)) = read_frame(&mut frames) {
            match kind {
                0 => {
                    assert_eq!((id, flags), (1, 0));
                    assert!(data.len() <= FRAME_SIZE);
                    received.extend(data);
                }
                6 => {
                    assert_eq!(received.len(), INITIAL_WINDOW as usize);
                    boundary = true;
                }
                1 if flags == 5 => {
                    assert!(boundary);
                    assert_eq!(received, expected);
                }
                _ => {}
            }
        }
        assert_eq!(statuses(&output), [(1, "0".to_string())]);
    }

    #[test]
    fn connection_limits_and_continuation_ownership_are_enforced() {
        let (tx, _) = dispatch::channel(None);
        let check = |wire: &[u8]| requests(wire, io::sink(), &tx, &Stats::new());
        let mixed = [frame(1, 0, 1, &[]), frame(9, 4, 3, &[])].concat();
        assert!(check(&mixed).is_err());
        assert!(check(&frame(1, 4, 1, &[0x3f])).is_err());
        assert!(check(&frame(1, 4, 1, &[0x3f, 0xe2, 0x1f])).is_err());
        let block = headers(&mut hpack::Encoder::new(), b"/kerlico.Stats/Get");
        let mut wire = Vec::new();
        for index in 0..=MAX_STREAMS as u32 {
            wire.extend(frame(1, 4, 2 * index + 1, &block));
        }
        assert!(check(&wire).is_err());

        wire.clear();
        let data = vec![0; 16 * 1024];
        for index in 0..(MAX_BUFFERED / MAX_MESSAGE) as u32 {
            let id = 2 * index + 1;
            wire.extend(frame(1, 4, id, &block));
            for _ in 0..MAX_MESSAGE / data.len() {
                wire.extend(frame(0, 0, id, &data));
            }
        }
        let id = 2 * (MAX_BUFFERED / MAX_MESSAGE) as u32 + 1;
        wire.extend(frame(1, 4, id, &block));
        let full = wire.len();
        wire.extend(frame(0, 0, id, &[0]));
        assert!(check(&wire).is_err());
        wire.truncate(full);
        wire.extend(frame(3, 0, 1, &8u32.to_be_bytes()));
        wire.extend(frame(0, 0, id, &[0]));
        check(&wire).unwrap();
    }

    #[test]
    fn timed_out_user_changes_cannot_run_from_the_queue() {
        let (tx, rx) = dispatch::channel(None);
        for account in [None, Some(Settings::default())] {
            let status = user_status(&tx, "n".into(), "u".into(), account, Duration::ZERO);
            assert_eq!(status, "4");
            let cmd = rx.try_recv().unwrap();
            cmd.apply(|_, _, _| panic!("cancelled update ran"));
        }
    }

    #[test]
    fn dispatcher_skips_expired_changes_even_before_the_waiter_cancels() {
        let result = dispatch::request(Duration::ZERO, |reply| {
            Cmd { tag: "n".into(), email: "u".into(), settings: None, reply }
                .apply(|_, _, _| panic!("expired removal ran"));
        });
        assert_eq!(result, Err(RecvTimeoutError::Timeout));
    }

    #[test]
    fn reply_write_failure_stops_before_the_next_frame() {
        struct Stalled(bool);
        impl Write for Stalled {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                assert!(!self.0, "attempted another frame after a write error");
                self.0 = true;
                Err(std::io::ErrorKind::TimedOut.into())
            }
            fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
        }
        let (tx, _) = dispatch::channel(None);
        let mut streams = Streams::new();
        streams.open.insert(1, Stream {
            window: INITIAL_WINDOW,
            exchange: Exchange::Receiving(Request {
                method: Method::Stats,
                data: grpc_prefix(&[]),
                header_bytes: 0,
            }),
        });
        streams.buffered = 5;
        let error = streams.answer(&mut Stalled(false), 1, &tx, &Stats::new()).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    fn call(addr: SocketAddr, path: &str, message: &[u8]) -> (String, Vec<u8>) {
        let mut tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        tcp.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").unwrap();
        tcp.write_all(&frame(4, 0, 0, &[])).unwrap();
        let mut encoder = hpack::Encoder::new();
        let headers = encoder.encode([
            (&b":method"[..], &b"POST"[..]),
            (&b":path"[..], path.as_bytes()),
            (&b":scheme"[..], &b"http"[..]),
            (&b"content-type"[..], &b"application/grpc"[..]),
        ]);
        tcp.write_all(&frame(1, 0x4, 1, &headers)).unwrap();
        tcp.write_all(&frame(0, 1, 1, &grpc_prefix(message)))
            .unwrap();
        let mut decoder = hpack::Decoder::new();
        let mut status = String::new();
        let mut body = Vec::new();
        loop {
            let Some((kind, _flags, _id, payload)) = read_frame(&mut tcp) else {
                break;
            };
            if kind == 1 {
                if let Ok(headers) = decoder.decode(&payload) {
                    for (name, value) in headers {
                        if name.as_slice() == b"grpc-status" {
                            status = String::from_utf8_lossy(&value).into_owned();
                        }
                    }
                }
            } else if kind == 0 {
                body.extend(payload);
            }
            if !status.is_empty() {
                break;
            }
        }
        (status, grpc_message(&body).unwrap_or_default().to_vec())
    }

    #[test]
    fn stats_and_users_round_trip() {
        let wake = dispatch::Wake::default();
        let (tx, rx): (_, Receiver<Cmd>) = dispatch::channel(Some(&wake));
        let worker = thread::spawn(move || {
            for _ in 0..2 {
                wake.wait();
                let Ok(cmd) = rx.try_recv() else { break; };
                cmd.apply(|_, _, settings| {
                    settings.is_some_and(|settings| settings.text("password").is_ok())
                });
            }
        });
        let stats = Stats::new();
        let email = kerlico_shared::UserEmail::parse("a@b.c").unwrap();
        let node = kerlico_shared::NodeTag::parse("node-a").unwrap();
        stats.add_uplink(&email, &node, 12);
        let addr = serve(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), tx, stats).unwrap();
        thread::sleep(Duration::from_millis(50));
        let name = "user>>>a@b.c>>>traffic>>>uplink";
        let (status, body) = call(addr, "/kerlico.Stats/Get", &proto_bytes(1, name.as_bytes()));
        assert_eq!(status, "0");
        assert_eq!(body, stat_message(name, 12));
        let mut add = proto_bytes(1, b"node-a");
        add.extend(proto_bytes(2, b"a@b.c"));
        let mut setting = proto_bytes(1, b"password");
        setting.extend(proto_bytes(2, b"secret"));
        add.extend(proto_bytes(3, &setting));
        let (status, _) = call(addr, "/kerlico.Users/Add", &add);
        assert_eq!(status, "0");
        let mut remove = proto_bytes(1, b"node-a");
        remove.extend(proto_bytes(2, b"a@b.c"));
        let (status, _) = call(addr, "/kerlico.Users/Remove", &remove);
        assert_eq!(status, "5");
        worker.join().unwrap();
    }
}
