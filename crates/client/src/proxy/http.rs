use super::socks;
use super::{interrupted, invalid, timed_out, Client, State};
use kerlico_shared::Stream;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const HEAD_LIMIT: usize = 32768;
const LINE_LIMIT: usize = 8192;
const HEADER_COUNT: usize = 128;
const IDLE: Duration = Duration::from_secs(300);
const POLL: Duration = Duration::from_millis(200);
const FAILED_UPLOAD_WAIT: Duration = Duration::from_secs(1);

// The delimiter used to collect a head must also be the delimiter seen
// by the parser. In particular a bare LF cannot end a head early.
fn check_line(line: &[u8]) -> io::Result<()> {
    if line.len() > LINE_LIMIT
        || !line.ends_with(b"\r\n")
        || line[..line.len() - 2].iter().any(|&b| (b < 32 && b != b'\t') || b == 127)
    {
        return Err(invalid());
    }
    Ok(())
}

struct LocalInput {
    stream: TcpStream,
    state: Arc<State>,
    last: Instant,
}
impl Read for LocalInput {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.state.stopped() {
                return Err(interrupted());
            }
            if self.last.elapsed() >= IDLE {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match self.stream.read(data) {
                Err(e) if timed_out(&e) => continue,
                Ok(n) => {
                    if n != 0 {
                        self.last = Instant::now();
                    }
                    return Ok(n);
                }
                Err(e) => return Err(e),
            }
        }
    }
}
struct RemoteInput<'a> {
    conn: &'a dyn Stream,
    state: &'a State,
    last: Instant,
    received: bool,
    upload: Option<&'a Mutex<Upload>>,
}

#[derive(Clone, Copy)]
enum Upload {
    Sending(Instant),
    Complete(Instant),
    Invalid,
    WriteFailed(Instant),
    Cancelled,
}

fn upload_body(
    input: &mut Input<LocalInput>,
    body: Body,
    conn: &dyn Stream,
    status: &Mutex<Upload>,
) {
    let mut failure = Upload::Invalid;
    let result = pump(input, body, |bytes| {
        if matches!(*status.lock().unwrap(), Upload::Cancelled) {
            return Err(interrupted());
        }
        conn.write_all(bytes)
            .inspect_err(|_| failure = Upload::WriteFailed(Instant::now()))?;
        let mut progress = status.lock().unwrap();
        if matches!(*progress, Upload::Cancelled) {
            return Err(interrupted());
        }
        *progress = Upload::Sending(Instant::now());
        Ok(())
    });
    let mut progress = status.lock().unwrap();
    if !matches!(*progress, Upload::Cancelled) {
        *progress = if result.is_ok() {
            Upload::Complete(Instant::now())
        } else {
            failure
        };
    }
}

// Once a final response is available, an unfinished body rules out reuse.
// Wake a blocked local read now. The stream guard releases a blocked write
// after the response body has been forwarded, before joining the worker.
fn stop_upload(local: &TcpStream, upload: &Mutex<Upload>) -> Upload {
    let mut progress = upload.lock().unwrap();
    let status = *progress;
    if matches!(status, Upload::Sending(_)) {
        *progress = Upload::Cancelled;
        let _ = local.shutdown(std::net::Shutdown::Read);
    }
    status
}

// Every ordinary HTTP request owns a separate upstream stream, including
// requests whose bodies or upstream responses turn out to be incomplete.
struct RequestStream<'a>(&'a dyn Stream);

impl Drop for RequestStream<'_> {
    fn drop(&mut self) { self.0.close(); }
}

impl Read for RemoteInput<'_> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.state.stopped() {
                return Err(interrupted());
            }
            let mut wait = POLL;
            if let Some(upload) = self.upload {
                match *upload.lock().unwrap() {
                    Upload::Invalid => return Err(invalid()),
                    Upload::WriteFailed(failed) => {
                        // The upstream can reject the body before its response
                        // reaches us. Allow several polls for the first byte,
                        // including after a completed informational response.
                        if !self.received {
                            let elapsed = self.last.max(failed).elapsed();
                            wait = wait.min(FAILED_UPLOAD_WAIT.saturating_sub(elapsed));
                        }
                    }
                    Upload::Sending(last) => self.last = self.last.max(last),
                    Upload::Complete(last) => {
                        self.last = self.last.max(last);
                        self.upload = None;
                    }
                    Upload::Cancelled => return Err(interrupted()),
                }
            }
            wait = wait.min(IDLE.saturating_sub(self.last.elapsed()));
            if wait.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match self.conn.read_for(data, wait) {
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                Err(e) if timed_out(&e) => continue,
                Ok(n) => {
                    if n != 0 {
                        self.received = true;
                        self.last = Instant::now();
                    }
                    return Ok(n);
                }
                Err(e) => return Err(e),
            }
        }
    }
}
struct Input<R> {
    reader: R,
    data: Vec<u8>,
}
impl<R: Read> Input<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            data: Vec::new(),
        }
    }
    fn fill(&mut self) -> io::Result<bool> {
        let mut buf = [0; 8192];
        let n = self.reader.read(&mut buf)?;
        self.data.extend_from_slice(&buf[..n]);
        Ok(n != 0)
    }
    fn line_end(&mut self, start: usize, limit: usize) -> io::Result<usize> {
        let mut scan = start;
        loop {
            if let Some(at) = self.data[scan..].iter().position(|&b| b == b'\n') {
                let end = scan + at + 1;
                if end - start > limit {
                    return Err(invalid());
                }
                check_line(&self.data[start..end])?;
                return Ok(end);
            }
            scan = self.data.len();
            if scan - start >= limit || !self.fill()? {
                return Err(invalid());
            }
        }
    }
    fn head(&mut self) -> io::Result<Vec<u8>> {
        let start = self.line_end(0, LINE_LIMIT)?;
        self.section(start)
    }
    // A regular head includes a start line. A trailer section starts directly
    // with its fields. Drain once so the next request or tunnel prefix remains.
    fn section(&mut self, mut start: usize) -> io::Result<Vec<u8>> {
        loop {
            let end = self.line_end(start, LINE_LIMIT.min(HEAD_LIMIT - start))?;
            if end - start == 2 {
                return Ok(self.data.drain(..end).collect());
            }
            start = end;
        }
    }
    fn copy_exact(
        &mut self,
        mut n: u64,
        mut write: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        while n > 0 {
            if self.data.is_empty() && !self.fill()? {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let take = self.data.len().min(n.min(usize::MAX as u64) as usize);
            write(&self.data[..take])?;
            self.data.drain(..take);
            n -= take as u64;
        }
        Ok(())
    }
    fn chunked(&mut self, mut write: impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
        loop {
            let end = self.line_end(0, LINE_LIMIT)?;
            let line: Vec<_> = self.data.drain(..end).collect();
            let text = std::str::from_utf8(&line[..line.len() - 2]).map_err(|_| invalid())?;
            let number = text.split(';').next().unwrap_or("").trim_end_matches([' ', '\t']);
            if number.is_empty() || !number.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(invalid());
            }
            let n = u64::from_str_radix(number, 16).map_err(|_| invalid())?;
            if n == 0 {
                let trailers = self.trailers()?;
                write(&line)?;
                return write(&trailers);
            }
            write(&line)?;
            self.copy_exact(n, &mut write)?;
            let end = self.line_end(0, 2)?;
            write(&self.data[..end])?;
            self.data.drain(..end);
        }
    }
    fn trailers(&mut self) -> io::Result<Vec<u8>> {
        let raw = self.section(0)?;
        let mut slots = [httparse::EMPTY_HEADER; HEADER_COUNT];
        let httparse::Status::Complete((used, fields)) =
            httparse::parse_headers(&raw, &mut slots).map_err(|_| invalid())?
        else {
            return Err(invalid());
        };
        // Trailers must not change routing or message framing, or reintroduce
        // hop-by-hop credentials stripped from the initial headers.
        if used != raw.len() || fields.iter().any(|field| forbidden_trailer(field.name)) {
            return Err(invalid());
        }
        Ok(raw)
    }
}

fn forbidden_trailer(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host" | "content-length" | "transfer-encoding" | "trailer" | "connection"
            | "proxy-connection" | "proxy-authorization" | "proxy-authenticate"
            | "keep-alive" | "te" | "expect" | "upgrade"
    )
}
#[derive(Clone, Copy)]
enum Body {
    None,
    Length(u64),
    Chunked,
    Eof,
}
struct Headers {
    lines: Vec<(String, String)>,
    body: Body,
    close: bool,
}
fn headers(headers: &[httparse::Header<'_>], version: u8, response: bool) -> io::Result<Headers> {
    let mut lines = Vec::new();
    let mut length = None;
    let mut transfer = false;
    let mut close = false;
    let mut keep_alive = false;
    for h in headers {
        let name = h.name.to_ascii_lowercase();
        let value = std::str::from_utf8(h.value)
            .map_err(|_| invalid())?
            .trim_matches([' ', '\t'])
            .to_string();
        if value.bytes().any(|b| b < 32 && b != b'\t' || b == 127) {
            return Err(invalid());
        }
        match name.as_str() {
            "content-length" => {
                if length.is_some()
                    || value.is_empty()
                    || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(invalid());
                }
                length = Some(value.parse::<u64>().map_err(|_| invalid())?);
            }
            "transfer-encoding" => {
                if transfer || !value.eq_ignore_ascii_case("chunked") {
                    return Err(invalid());
                }
                transfer = true;
            }
            "connection" | "proxy-connection" => {
                for token in value.split(',').map(str::trim) {
                    if token.eq_ignore_ascii_case("close") {
                        close = true;
                    }
                    if token.eq_ignore_ascii_case("keep-alive") {
                        keep_alive = true;
                    }
                    // 任意 Connection 扩展头可能改变转发语义，拒绝而非透传。
                    if !token.eq_ignore_ascii_case("close")
                        && !token.eq_ignore_ascii_case("keep-alive")
                        && !token.eq_ignore_ascii_case("te")
                    {
                        return Err(invalid());
                    }
                }
                continue;
            }
            "proxy-authorization" | "proxy-authenticate" | "keep-alive" | "te" => continue,
            "trailer" if value.split(',').map(str::trim).any(forbidden_trailer) => return Err(invalid()),
            "expect" | "upgrade" => return Err(invalid()),
            _ => {}
        }
        lines.push((h.name.to_owned(), value));
    }
    if transfer && length.is_some() {
        return Err(invalid());
    }
    let body = if transfer {
        Body::Chunked
    } else if let Some(n) = length {
        Body::Length(n)
    } else if response {
        Body::Eof
    } else {
        Body::None
    };
    Ok(Headers { lines, body, close: close || (version == 0 && !keep_alive) })
}
fn authority(value: &str, default_port: Option<u16>) -> io::Result<(String, u16)> {
    fn port(text: &str) -> io::Result<u16> {
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        text.parse().map_err(|_| invalid())
    }
    if value.contains(['@', '/', '\\', '?', '#']) || value.is_empty() {
        return Err(invalid());
    }
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(invalid)?;
        let host = rest[..end].parse::<std::net::Ipv6Addr>().map_err(|_| invalid())?;
        let after = &rest[end + 1..];
        let p = if after.is_empty() {
            default_port.ok_or_else(invalid)?
        } else {
            port(after.strip_prefix(':').ok_or_else(invalid)?)?
        };
        (host.to_string(), p)
    } else {
        if value.matches(':').count() > 1 || value.contains(['[', ']']) {
            return Err(invalid());
        }
        match value.rsplit_once(':') {
            Some((host, text)) => (host.to_owned(), port(text)?),
            None => (value.to_owned(), default_port.ok_or_else(invalid)?),
        }
    };
    if host.is_empty() || port == 0 || host.bytes().any(|b| b <= 32 || b >= 127) {
        return Err(invalid());
    }
    Ok((host, port))
}
fn destination(
    endpoint: &str,
    default_port: Option<u16>,
    headers: &Headers,
) -> io::Result<(String, u16)> {
    let (host, port) = authority(endpoint, default_port)?;
    let mut hosts = headers.lines.iter().filter(|(name, _)| name.eq_ignore_ascii_case("host"));
    if let Some((_, value)) = hosts.next() {
        let (other, other_port) = authority(value, default_port.or(Some(port)))?;
        if hosts.next().is_some() || !host.eq_ignore_ascii_case(&other) || port != other_port {
            return Err(invalid());
        }
    }
    Ok((host, port))
}
fn pump<R: Read>(
    input: &mut Input<R>,
    body: Body,
    mut write: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    match body {
        Body::None => Ok(()),
        Body::Length(n) => input.copy_exact(n, write),
        Body::Chunked => input.chunked(write),
        Body::Eof => loop {
            if !input.data.is_empty() {
                write(&input.data)?;
                input.data.clear();
            }
            if !input.fill()? {
                return Ok(());
            }
        },
    }
}
pub(super) fn serve(mut local: TcpStream, client: Client, state: Arc<State>) -> io::Result<()> {
    let mut response_status = None;
    let result = serve_inner(&mut local, client, state.clone(), &mut response_status);
    if result.is_err() && !state.stopped() {
        let reply = match response_status {
            Some(400) => Some(
                &b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"[..],
            ),
            Some(502) => Some(
                &b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"[..],
            ),
            _ => None,
        };
        if let Some(reply) = reply {
            let _ = local.write_all(reply);
        }
    }
    result
}
fn serve_inner(
    local: &mut TcpStream,
    client: Client,
    state: Arc<State>,
    response_status: &mut Option<u16>,
) -> io::Result<()> {
    let input_stream = local.try_clone()?;
    let mut input = Input::new(LocalInput {
        stream: input_stream,
        state: state.clone(),
        last: Instant::now(),
    });
    while !state.stopped() {
        // EOF between requests (including an unused connection) is normal.
        // Only a client that started another request can receive a 400.
        *response_status = None;
        if input.data.is_empty() && !input.fill()? {
            return Ok(());
        }
        *response_status = Some(400);
        let raw = input.head()?;
        let mut slots = [httparse::EMPTY_HEADER; HEADER_COUNT];
        let mut request = httparse::Request::new(&mut slots);
        if request.parse(&raw).map_err(|_| invalid())? != httparse::Status::Complete(raw.len()) {
            return Err(invalid());
        }
        let method = request.method.ok_or_else(invalid)?.to_owned();
        let target = request.path.ok_or_else(invalid)?.to_owned();
        let version = request.version.ok_or_else(invalid)?;
        let parsed = headers(request.headers, version, false)?;
        if method == "CONNECT" {
            if !matches!(parsed.body, Body::None | Body::Length(0)) {
                return Err(invalid());
            }
            let (host, port) = destination(&target, None, &parsed)?;
            *response_status = Some(502);
            let conn = client.open_stream(&host, port)?;
            return socks::relay(input.reader.stream, conn, input.data, state, |_| {
                *response_status = None;
                local.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            });
        }
        let (scheme, rest) = target.split_once("://").ok_or_else(invalid)?;
        if !scheme.eq_ignore_ascii_case("http") || rest.contains('#') {
            return Err(invalid());
        }
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let endpoint = &rest[..split];
        let path = if split == rest.len() {
            "/".to_owned()
        } else if rest.as_bytes()[split] == b'?' {
            format!("/{}", &rest[split..])
        } else {
            rest[split..].to_owned()
        };
        let (host, port) = destination(endpoint, Some(80), &parsed)?;
        *response_status = Some(502);
        let conn = client.open_stream(&host, port)?;
        let request_stream = RequestStream(&*conn);
        let mut outgoing = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", method, path, endpoint);
        for (name, value) in &parsed.lines {
            if !name.eq_ignore_ascii_case("host") {
                outgoing.push_str(&format!("{}: {}\r\n", name, value));
            }
        }
        outgoing.push_str("Connection: close\r\n\r\n");
        conn.write_all(outgoing.as_bytes())?;
        let mut remote = RemoteInput {
            conn: &*conn,
            state: &state,
            last: Instant::now(),
            received: false,
            upload: None,
        };
        let close = if matches!(parsed.body, Body::None | Body::Length(0)) {
            forward_response(local, remote, &method, parsed.close, response_status)?
        } else {
            let upload = Mutex::new(Upload::Sending(Instant::now()));
            let finished = Condvar::new();
            std::thread::scope(|scope| {
                let _request = request_stream;
                std::thread::Builder::new().spawn_scoped(scope, || {
                    upload_body(&mut input, parsed.body, &*conn, &upload);
                    finished.notify_one();
                })?;
                // Let a short upload finish or report malformed framing first.
                // A slow upload cannot prevent reading an early final response.
                drop(
                    finished
                        .wait_timeout_while(upload.lock().unwrap(), POLL, |status| {
                            matches!(status, Upload::Sending(_))
                        })
                        .unwrap(),
                );
                remote.upload = Some(&upload);
                let result = forward_response(local, remote, &method, parsed.close, response_status);
                if matches!(stop_upload(local, &upload), Upload::Invalid) && response_status.is_some()
                {
                    *response_status = Some(400);
                }
                result
            })?
        };
        if close {
            return Ok(());
        }
        // Time spent waiting for or streaming a response is not idle time
        // between two requests from this client.
        input.reader.last = Instant::now();
    }
    Ok(())
}

fn forward_response(
    local: &mut TcpStream,
    reader: RemoteInput<'_>,
    method: &str,
    close: bool,
    response_status: &mut Option<u16>,
) -> io::Result<bool> {
    let mut remote = Input::new(reader);
    loop {
        let raw = remote.head()?;
        let mut slots = [httparse::EMPTY_HEADER; HEADER_COUNT];
        let mut response = httparse::Response::new(&mut slots);
        if response.parse(&raw).map_err(|_| invalid())? != httparse::Status::Complete(raw.len()) {
            return Err(invalid());
        }
        let code = response.code.ok_or_else(invalid)?;
        if !(100..600).contains(&code) || code == 101 {
            return Err(invalid());
        }
        let parsed = headers(response.headers, response.version.ok_or_else(invalid)?, true)?;
        if (code < 200 || code == 204) && !matches!(parsed.body, Body::Eof | Body::Length(0)) {
            return Err(invalid());
        }
        let body = if method == "HEAD" || code < 200 || code == 204 || code == 304 {
            Body::None
        } else {
            parsed.body
        };
        let mut must_close = close || matches!(body, Body::Eof);
        let reason = response.reason.unwrap_or("");
        let mut head = format!("HTTP/1.1 {} {}\r\n", code, reason);
        for (name, value) in &parsed.lines {
            head.push_str(&format!("{}: {}\r\n", name, value));
        }
        if code >= 200 {
            if let Some(upload) = remote.reader.upload.take() {
                match stop_upload(local, upload) {
                    Upload::Invalid => return Err(invalid()),
                    Upload::Complete(_) => {}
                    _ => must_close = true,
                }
            }
            head.push_str(if must_close {
                "Connection: close\r\n"
            } else {
                "Connection: keep-alive\r\n"
            });
        }
        head.push_str("\r\n");
        *response_status = None;
        local.write_all(head.as_bytes())?;
        if code < 200 {
            *response_status = Some(502);
            remote.reader.received = !remote.data.is_empty();
            continue;
        }
        pump(&mut remote, body, |b| local.write_all(b))?;
        return Ok(must_close);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kerlico_shared::{Association, Upstream};
    use std::io::Cursor;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

    #[derive(Default)]
    struct Traffic {
        opened: AtomicUsize,
        closed: AtomicUsize,
        upload: Mutex<Vec<u8>>,
    }
    struct TestUpstream(Arc<Traffic>, &'static [u8]);
    struct TestStream(Arc<Traffic>, Mutex<Cursor<&'static [u8]>>);
    impl Stream for TestStream {
        fn read_for(&self, buf: &mut [u8], _: Duration) -> io::Result<usize> {
            self.1.lock().unwrap().read(buf)
        }
        fn write_all(&self, bytes: &[u8]) -> io::Result<()> {
            self.0.upload.lock().unwrap().extend_from_slice(bytes);
            Ok(())
        }
        fn supports_half_close(&self) -> bool { true }
        fn close(&self) { self.0.closed.fetch_add(1, Ordering::Relaxed); }
    }
    impl Upstream for TestUpstream {
        fn open_stream(&self, _: &str, _: u16) -> io::Result<Box<dyn Stream>> {
            self.0.opened.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(TestStream(self.0.clone(), Mutex::new(Cursor::new(self.1)))))
        }
        fn associate(&self) -> io::Result<Box<dyn Association>> { unreachable!() }
        fn close(&self) {}
    }

    fn exchange(requests: &str, upstream: &'static [u8], fail_reply: bool)
        -> (io::Result<()>, String, Arc<Traffic>)
    {
        let traffic = Arc::new(Traffic::default());
        let client = Arc::new(TestUpstream(traffic.clone(), upstream));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut app = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        app.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let (local, _) = listener.accept().unwrap();
        app.write_all(requests.as_bytes()).unwrap();
        app.shutdown(std::net::Shutdown::Write).unwrap();
        if fail_reply {
            local.shutdown(std::net::Shutdown::Write).unwrap();
        }
        let result = serve(local, client, Arc::new(State::default()));
        let mut response = String::new();
        app.read_to_string(&mut response).unwrap();
        assert_eq!(traffic.closed.load(Ordering::Relaxed), traffic.opened.load(Ordering::Relaxed));
        (result, response, traffic)
    }

    #[test]
    fn eof_between_requests_does_not_generate_an_extra_response() {
        let get = "GET http://example.test/path HTTP/1.1\r\nHost: example.test\r\n\r\n";
        for (requests, ok, bad, streams) in [
            (String::new(), 0, 0, 0),
            (get.repeat(2), 2, 0, 2),
            (format!("{get}GET http://"), 1, 1, 1),
            (format!("{get}POST http://example.test/ HTTP/1.1\r\nContent-Length: 5\r\n\r\nx"), 1, 1, 2),
        ] {
            let (result, response, traffic) = exchange(&requests, OK, false);
            assert_eq!(result.is_err(), bad != 0);
            assert_eq!(response.matches("HTTP/1.1 200").count(), ok);
            assert_eq!(response.matches("HTTP/1.1 400").count(), bad);
            assert_eq!(traffic.closed.load(Ordering::Relaxed), streams);
        }
    }

    #[test]
    fn early_final_response_survives_a_failed_or_blocked_upload() {
        const HINTS: &str = "HTTP/1.1 103 Early Hints\r\n\r\n";
        const EARLY: &[u8] = b"HTTP/1.1 413 Too Large\r\nContent-Length: 4\r\n\r\nsize";
        struct Early {
            traffic: Arc<Traffic>,
            blocked: bool,
            writing: Mutex<bool>,
            wake: Condvar,
            reads: AtomicUsize,
        }
        impl Stream for Early {
            fn read_for(&self, buf: &mut [u8], wait: Duration) -> io::Result<usize> {
                let (writing, _) = self.wake.wait_timeout_while(
                    self.writing.lock().unwrap(), wait, |writing| !*writing,
                ).unwrap();
                if !*writing {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                // Polls can expire before either response and between
                // fragments of the final status line.
                let mut part = match self.reads.fetch_add(1, Ordering::Relaxed) {
                    0 => return Err(io::ErrorKind::WouldBlock.into()),
                    1 => HINTS.as_bytes(),
                    2 | 4 => return Err(io::ErrorKind::TimedOut.into()),
                    3 => &EARLY[..12],
                    5 => &EARLY[12..],
                    _ => return Ok(0),
                };
                part.read(buf)
            }
            fn write_all(&self, bytes: &[u8]) -> io::Result<()> {
                if bytes.starts_with(b"POST ") {
                    return Ok(());
                }
                let mut writing = self.writing.lock().unwrap();
                *writing = true;
                self.wake.notify_all();
                if self.blocked {
                    let (_writing, timeout) = self.wake.wait_timeout_while(
                        writing, Duration::from_secs(3),
                        |_| self.traffic.closed.load(Ordering::Acquire) == 0,
                    ).unwrap();
                    assert!(!timeout.timed_out(), "a blocked upload was never cancelled");
                }
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn close(&self) {
                let _writing = self.writing.lock().unwrap();
                self.traffic.closed.fetch_add(1, Ordering::Release);
                self.wake.notify_all();
            }
        }
        struct Reject(Arc<Traffic>, bool);
        impl Upstream for Reject {
            fn open_stream(&self, _: &str, _: u16) -> io::Result<Box<dyn Stream>> {
                self.0.opened.fetch_add(1, Ordering::Relaxed);
                Ok(Box::new(Early {
                    traffic: self.0.clone(),
                    blocked: self.1,
                    writing: Mutex::new(false),
                    wake: Condvar::new(),
                    reads: AtomicUsize::new(0),
                }))
            }
            fn associate(&self) -> io::Result<Box<dyn Association>> { unreachable!() }
            fn close(&self) {}
        }
        for blocked in [Some(false), Some(true), None] {
            for body in [
                "Content-Length: 1048576\r\n\r\nx",
                "Transfer-Encoding: chunked\r\n\r\n100000\r\nx",
            ] {
                let traffic = Arc::new(Traffic::default());
                let client: Client = match blocked {
                    Some(blocked) => Arc::new(Reject(traffic.clone(), blocked)),
                    // The upstream accepts everything so far, but the local
                    // application is waiting for the reply before sending more.
                    None => Arc::new(TestUpstream(traffic.clone(), EARLY)),
                };
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let mut app = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
                app.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
                let (local, _) = listener.accept().unwrap();
                local.set_read_timeout(Some(POLL)).unwrap();
                let server = std::thread::spawn(move || serve(local, client, Arc::new(State::default())));
                write!(app, "POST http://example.test/ HTTP/1.1\r\n{body}").unwrap();
                let mut reply = String::new();
                app.read_to_string(&mut reply).unwrap();
                server.join().unwrap().unwrap();
                let hints = if blocked.is_some() { HINTS } else { "" };
                assert_eq!(
                    reply,
                    format!("{hints}HTTP/1.1 413 Too Large\r\nContent-Length: 4\r\nConnection: close\r\n\r\nsize")
                );
                assert_eq!(traffic.opened.load(Ordering::Relaxed), 1);
                assert_eq!(traffic.closed.load(Ordering::Relaxed), 1);
            }
        }
    }

    #[test]
    fn failed_upload_wait_is_bounded_and_preserves_partial_responses() {
        let stream = TestStream(Arc::new(Traffic::default()), Mutex::new(Cursor::new(OK)));
        let state = State::default();
        let now = Instant::now();
        let expired = now - FAILED_UPLOAD_WAIT;
        let upload = Mutex::new(Upload::WriteFailed(expired));
        let mut reader = RemoteInput {
            conn: &stream,
            state: &state,
            last: expired,
            received: false,
            upload: Some(&upload),
        };
        let mut buf = [0; 1];
        assert_eq!(reader.read(&mut buf).unwrap_err().kind(), io::ErrorKind::TimedOut);
        reader.received = true;
        assert_eq!(reader.read(&mut buf).unwrap(), 1);
        assert_eq!(buf, [b'H']);

        // A recent failure cannot extend the normal idle deadline.
        *upload.lock().unwrap() = Upload::WriteFailed(Instant::now());
        reader.last = now - IDLE;
        reader.received = false;
        assert_eq!(reader.read(&mut buf).unwrap_err().kind(), io::ErrorKind::TimedOut);
        reader.last = Instant::now();
        state.stop(false);
        assert_eq!(reader.read(&mut buf).unwrap_err().kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn te_is_accepted_as_a_connection_option_and_consumed_locally() {
        let get = "GET http://example.test/ HTTP/1.1\r\nConnection: keep-alive, TE\r\nTE: trailers\r\n\r\n";
        let (result, response, traffic) = exchange(get, OK, false);
        result.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
        assert_eq!(&*traffic.upload.lock().unwrap(), b"GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n");
        let connect = "CONNECT example.test:443 HTTP/1.1\r\nConnection: TE\r\nTE: trailers\r\n\r\n";
        let (result, response, _) = exchange(connect, b"reply", false);
        result.unwrap();
        assert_eq!(response, "HTTP/1.1 200 Connection Established\r\n\r\nreply");
    }

    #[test]
    fn connect_checks_the_authority_and_closes_on_failed_acknowledgement() {
        let connect = "CONNECT test.local:443 HTTP/1.1\r\nHost: TEST.local:443\r\n\r\n";
        let (result, response, traffic) = exchange(connect, b"", true);
        assert!(result.is_err());
        assert!(response.is_empty());
        assert_eq!(traffic.closed.load(Ordering::Relaxed), 1);
        let (result, response, traffic) = exchange(&format!("{connect}early"), b"reply", false);
        result.unwrap();
        assert_eq!(response, "HTTP/1.1 200 Connection Established\r\n\r\nreply");
        assert_eq!(&*traffic.upload.lock().unwrap(), b"early");
        for bad in [
            "CONNECT example.test:443 HTTP/1.1\r\nHost: wrong.test:443\r\n\r\n",
            "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:80\r\n\r\n",
            "CONNECT example.test:+443 HTTP/1.1\r\n\r\n",
            "CONNECT [::1]:+443 HTTP/1.1\r\n\r\n",
            "GET http://example.test/x#bad HTTP/1.1\r\n\r\n",
            "GET http://example.test/ HTTP/1.1\n\nGET http://second.test/ HTTP/1.1\r\n\r\n",
        ] {
            let (result, response, traffic) = exchange(bad, OK, false);
            assert!(result.is_err(), "{bad:?}");
            assert!(response.starts_with("HTTP/1.1 400"));
            assert_eq!(traffic.opened.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn malformed_response_fails_once_and_never_replaces_a_started_response() {
        let request = "GET http://example.test/ HTTP/1.1\r\n\r\n";
        for raw in [
            &b"HTTP/1.1 101 Switching Protocols\r\n\r\n"[..],
            b"HTTP/1.1 204 No Content\r\nContent-Length: 3\r\n\r\nbad",
            b"HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 000 Bad\r\n\r\n",
        ] {
            let (result, response, traffic) = exchange(request, raw, false);
            assert!(result.is_err());
            assert_eq!(response.matches("HTTP/1.1 502").count(), 1);
            assert_eq!(traffic.closed.load(Ordering::Relaxed), 1);
        }
        let short = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nx";
        let (result, response, _) = exchange(request, short, false);
        assert!(result.is_err());
        assert!(response.ends_with("\r\n\r\nx"));
        assert!(!response.contains("502"));
    }

    #[test]
    fn line_limits_apply_before_waiting_for_the_rest_of_the_head() {
        struct NoMoreReads;
        impl Read for NoMoreReads {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                panic!("already enough data to reject the request");
            }
        }
        for data in [
            b"GET / HTTP/1.1\n".to_vec(),
            b"GET / HTTP/1.1\r\nHost: x\n".to_vec(),
            vec![b'x'; LINE_LIMIT],
        ] {
            let mut input = Input { reader: NoMoreReads, data };
            assert_eq!(input.head().unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
        let mut head = b"GET / HTTP/1.1\r\n".to_vec();
        while head.len() < HEAD_LIMIT - 2 {
            let len = LINE_LIMIT.min(HEAD_LIMIT - head.len() - 2);
            head.extend_from_slice(b"X: ");
            head.resize(head.len() + len - 5, b'x');
            head.extend_from_slice(b"\r\n");
        }
        head.extend_from_slice(b"\r\n");
        let mut input = Input {
            reader: Cursor::new(b"\nNEXT"),
            data: head[..head.len() - 1].to_vec(),
        };
        assert_eq!(input.head().unwrap(), head);
        assert_eq!(input.data, b"NEXT");
    }

    #[test]
    fn chunked_trailers_are_bounded_and_do_not_change_message_framing() {
        let good = "POST HTTP://example.test?x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        let body = "1;name=value\r\na\r\n0\r\nX-Test: yes\r\n\r\n";
        let next = "GET http://next.test/ HTTP/1.1\r\n\r\n";
        let (result, response, traffic) = exchange(&format!("{good}{body}{next}"), OK, false);
        result.unwrap();
        assert_eq!(response.matches("HTTP/1.1 200").count(), 2);
        let upload = String::from_utf8(traffic.upload.lock().unwrap().clone()).unwrap();
        assert!(upload.starts_with("POST /?x HTTP/1.1\r\nHost: example.test\r\n"));
        assert!(upload.contains(&format!("{body}GET / HTTP/1.1\r\nHost: next.test\r\n")));
        for malformed in [
            "0\r\nProxy-Authorization: secret\r\n\r\n",
            "0\r\nContent-Length: 2\r\n\r\n",
            "0\r\nBad name: bad\r\n\r\n",
            "0;test\nextra\r\n\r\n",
        ] {
            let (result, response, traffic) = exchange(&format!("{good}{malformed}{next}"), OK, false);
            assert!(result.is_err());
            assert!(response.starts_with("HTTP/1.1 400"));
            assert_eq!(traffic.closed.load(Ordering::Relaxed), 1);
            assert!(traffic.upload.lock().unwrap().ends_with(b"Connection: close\r\n\r\n"));
        }
        let long = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "x".repeat(LINE_LIMIT));
        assert!(Input::new(Cursor::new(long)).head().is_err());
        for fields in [
            "X: ok\r\n".repeat(HEADER_COUNT + 1),
            format!("X: {}\r\n", "x".repeat(4096)).repeat(8),
        ] {
            let mut input = Input::new(Cursor::new(format!("0\r\n{fields}\r\n")));
            assert!(input.chunked(|_| Ok(())).is_err());
        }
    }

    #[test]
    fn close_wins_over_keep_alive_in_either_order() {
        for value in ["close, keep-alive", "keep-alive, close"] {
            let raw = [httparse::Header { name: "Connection", value: value.as_bytes() }];
            assert!(headers(&raw, 0, false).unwrap().close);
        }
        let upgrade = [httparse::Header { name: "Upgrade", value: b"example" }];
        assert!(headers(&upgrade, 1, false).is_err());
    }
    #[test]
    fn 分块消息不吞后续请求() {
        let mut input = Input::new(Cursor::new(b"3\r\nabc\r\n0\r\n\r\nNEXT".to_vec()));
        let mut sent = Vec::new();
        input
            .chunked(|b| {
                sent.extend_from_slice(b);
                Ok(())
            })
            .unwrap();
        assert_eq!(sent, b"3\r\nabc\r\n0\r\n\r\n");
        assert_eq!(input.data, b"NEXT");
    }
    #[test]
    fn 拒绝冲突长度与传输编码() {
        let raw = b"POST http://example.test/ HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n";
        let mut slots = [httparse::EMPTY_HEADER; 8];
        let mut req = httparse::Request::new(&mut slots);
        req.parse(raw).unwrap();
        assert!(headers(req.headers, 1, false).is_err());
    }
    #[test]
    fn 解析目标地址() {
        assert_eq!(
            authority("[::1]:8080", None).unwrap(),
            ("::1".to_owned(), 8080)
        );
        assert_eq!(
            authority("example.test", Some(80)).unwrap(),
            ("example.test".to_owned(), 80)
        );
        assert!(authority("anonymous@example.invalid", Some(80)).is_err());
    }
}
