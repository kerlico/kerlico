use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::thread;
use std::time::Duration;

use kerlico_outbound::{select_exit, Native, Outbound, OutboundChoice, Reachability};
use socket2::{Domain, Protocol, Socket, Type};

use crate::fakedns::Pool;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Strategy {
    UseIp,
    UseV4,
    UseV6,
}

#[derive(Clone, Debug)]
pub struct Upstream {
    pub address: IpAddr,
    pub port: u16,
    pub tcp: bool,
    pub choice: OutboundChoice,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub hosts: BTreeMap<String, Vec<IpAddr>>,
    pub upstreams: Vec<Upstream>,
    pub strategy: Strategy,
    pub listen: Option<SocketAddr>,
}

impl Config {
    pub fn lookup_srv(&self, name: &str, native: Native, outbound: &Outbound) -> std::io::Result<Vec<kerlico_shared::runtime::SrvRecord>> {
        let response = self.record_query(name, 33, native, outbound)?;
        let mut result = Vec::new();
        for Record { kind, offset, length, target } in record_locations(&response)? {
            if kind != 33 { continue; }
            if length < 7 { return Err(bad_dns("short SRV record")); }
            let u16_at = |at| u16::from_be_bytes([response[at], response[at + 1]]);
            let target = target.ok_or_else(|| bad_dns("bad SRV target"))?;
            result.push(kerlico_shared::runtime::SrvRecord { target, port: u16_at(offset + 4), priority: u16_at(offset), weight: u16_at(offset + 2) });
        }
        Ok(result)
    }

    pub fn lookup_txt(&self, name: &str, native: Native, outbound: &Outbound) -> std::io::Result<Vec<String>> {
        let response = self.record_query(name, 16, native, outbound)?;
        let mut result = Vec::new();
        for Record { kind, offset, length, .. } in record_locations(&response)? {
            if kind != 16 { continue; }
            let mut at = offset;
            let mut text = Vec::new();
            while at < offset + length {
                let size = response[at] as usize;
                at += 1;
                if at + size > offset + length { return Err(bad_dns("short TXT segment")); }
                text.extend_from_slice(&response[at..at + size]);
                at += size;
            }
            result.push(String::from_utf8(text).map_err(|_| bad_dns("non-UTF8 TXT endpoint"))?);
        }
        Ok(result)
    }

    fn record_query(&self, name: &str, kind: u16, native: Native, outbound: &Outbound) -> std::io::Result<Vec<u8>> {
        let message = message(name, kind)?;
        self.exchange_configured(&message, native, outbound)
    }

    pub(super) fn exchange_configured(&self, message: &[u8], native: Native, outbound: &Outbound) -> std::io::Result<Vec<u8>> {
        if message.len() < 12 || message[2] & 0xf8 != 0 || question(message).is_none() {
            return Err(bad_dns("invalid DNS query"));
        }
        let fallback = Upstream { address: "1.1.1.1".parse().expect("literal DNS"), port: 53, tcp: false, choice: OutboundChoice::Default };
        let upstreams = if self.upstreams.is_empty() { std::slice::from_ref(&fallback) } else { self.upstreams.as_slice() };
        let mut error = bad_dns("no DNS upstream answered");
        for upstream in upstreams {
            let reach = if upstream.address.is_ipv4() { Reachability::HasV4 } else { Reachability::V6Only };
            let exit = select_exit(upstream.choice, reach, native).map_err(|_| bad_dns("DNS upstream has no address"))?;
            let peer = SocketAddr::new(upstream.address, upstream.port);
            let response = exchange_upstream(outbound, exit, peer, upstream.tcp, message);
            match response {
                Ok(response) if matches_reply(message, &response) => return Ok(response),
                Ok(_) => error = bad_dns("invalid DNS response"),
                Err(_) => error = std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "DNS upstream exchange failed"),
            }
        }
        Err(error)
    }

    pub fn lookup(&self, host: &str, native: Native, outbound: &Outbound) -> Vec<IpAddr> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return vec![ip];
        }
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(ips) = self.hosts.get(&key) {
            return filter_family(ips, self.strategy);
        }
        let fallback = Upstream {
            address: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            port: 53,
            tcp: false,
            choice: OutboundChoice::Default,
        };
        let upstreams = if self.upstreams.is_empty() {
            std::slice::from_ref(&fallback)
        } else {
            self.upstreams.as_slice()
        };
        let mut found = Vec::new();
        for upstream in upstreams {
            if self.strategy != Strategy::UseV6 {
                found.extend(query(host, upstream, 1, native, outbound));
            }
            if self.strategy != Strategy::UseV4 {
                found.extend(query(host, upstream, 28, native, outbound));
            }
            if !found.is_empty() {
                break;
            }
        }
        found
    }
}

impl Default for Config {
    fn default() -> Self { Self { hosts: BTreeMap::new(), upstreams: Vec::new(), strategy: Strategy::UseIp, listen: None } }
}

fn bad_dns(message: &str) -> std::io::Error { std::io::Error::new(std::io::ErrorKind::InvalidData, message) }

fn question(message: &[u8]) -> Option<(String, [u8; 4], usize)> {
    Names::default().question(message)
}

fn valid_response(message: &[u8]) -> bool {
    message.len() >= 12 && message[2] & 0xfa == 0x80 && message[3] & 0xf == 0
}

fn matches_reply(request: &[u8], response: &[u8]) -> bool {
    if !valid_response(response) || request.get(..2) != response.get(..2) {
        return false;
    }
    let Some((name, fields, _)) = question(request) else { return false };
    question(response).is_some_and(|(host, record, _)| name == host && record == fields)
}

struct Record {
    kind: u16,
    offset: usize,
    length: usize,
    target: Option<String>,
}

fn record_locations(message: &[u8]) -> std::io::Result<Vec<Record>> {
    if !valid_response(message) { return Err(bad_dns("invalid DNS response")); }
    let mut names = Names::default();
    let (mut name, _, mut at) = names.question(message).ok_or_else(|| bad_dns("bad DNS question"))?;
    let answers = u16::from_be_bytes([message[6], message[7]]);
    let mut aliases = BTreeMap::new();
    let mut records = Vec::new();
    for _ in 0..answers {
        let (owner, end) = names.read(message, at).ok_or_else(|| bad_dns("bad DNS record name"))?;
        at = end;
        if at + 10 > message.len() { return Err(bad_dns("short DNS record")); }
        let kind = u16::from_be_bytes([message[at], message[at + 1]]);
        let class = u16::from_be_bytes([message[at + 2], message[at + 3]]);
        let length = u16::from_be_bytes([message[at + 8], message[at + 9]]) as usize;
        at += 10;
        if at + length > message.len() { return Err(bad_dns("short DNS record data")); }
        if class == 1 {
            let owner = owner.to_ascii_lowercase();
            let target = names.embedded(&message[..at + length], kind, at);
            if kind == 5 {
                let target = target.ok_or_else(|| bad_dns("bad CNAME"))?.to_ascii_lowercase();
                if aliases.insert(owner, target.clone()).is_some_and(|old| old != target) {
                    return Err(bad_dns("conflicting CNAMEs"));
                }
            } else {
                records.push((owner, Record { kind, offset: at, length, target }));
            }
        }
        at += length;
    }
    // The address can precede the CNAME that makes it relevant.
    for _ in 0..=aliases.len() {
        match aliases.get(&name) {
            Some(target) => name = target.clone(),
            None => return Ok(records.into_iter()
                .filter_map(|(owner, record)| (owner == name).then_some(record))
                .collect()),
        }
    }
    Err(bad_dns("CNAME loop"))
}

pub fn reply(
    query: &[u8],
    config: &Config,
    pool: &Pool,
    fake: bool,
    native: Native,
    outbound: &Outbound,
    udp: bool,
) -> Option<Vec<u8>> {
    if query.len() < 12 || query[2] & 0xf8 != 0 || query[4..6] == [0, 0] {
        return None;
    }
    let mut names = Names::default();
    let (name, after_name) = names.read(query, 12)?;
    if after_name + 4 > query.len() || name.is_empty() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[after_name], query[after_name + 1]]);
    let qclass = u16::from_be_bytes([query[after_name + 2], query[after_name + 3]]);
    let question_end = after_name + 4;
    let edns = edns_size(query, question_end, &mut names)?;
    let limit = if udp {
        edns.unwrap_or(512).clamp(512, UDP_RESPONSE_LIMIT)
    } else {
        u16::MAX as usize
    };
    let ips = if qclass == 1 {
        addresses(config, pool, fake, native, outbound, &name, qtype)
    } else {
        Vec::new()
    };
    // Reserve the empty OPT before deciding if the entire RRset fits.
    // Never leave a partial record in a UDP packet.
    let room = limit - if edns.is_some() { 11 } else { 0 };
    let width = if qtype == 28 { 28 } else { 16 };
    let mut answer = if ips.len() > room.saturating_sub(question_end) / width {
        let mut truncated = encode(query, question_end, &[]);
        truncated[2] |= 2;
        truncated
    } else {
        encode(query, question_end, &ips)
    };
    if edns.is_some() {
        answer[11] = 1;
        answer.extend([0, 0, 41]);
        answer.extend((UDP_RESPONSE_LIMIT as u16).to_be_bytes());
        answer.extend([0; 6]);
    }
    Some(answer)
}

const UDP_RESPONSE_LIMIT: usize = 4096;

// The listener answers the first question only. Additional records carry
// the optional EDNS UDP payload size, independent of any query padding.
fn edns_size(query: &[u8], mut at: usize, names: &mut Names) -> Option<Option<usize>> {
    if query[4..6] != [0, 1] || query[6..10] != [0; 4] {
        return Some(None);
    }
    let mut size = None;
    for _ in 0..u16::from_be_bytes([query[10], query[11]]) {
        let (name, end) = names.read(query, at)?;
        let header = query.get(end..end + 10)?;
        let length = u16::from_be_bytes([header[8], header[9]]) as usize;
        at = end + 10 + length;
        if at > query.len() { return None; }
        let kind = u16::from_be_bytes([header[0], header[1]]);
        if kind == 41 {
            if !name.is_empty() || size.is_some() { return None; }
            size = Some(u16::from_be_bytes([header[2], header[3]]) as usize);
        } else if header[2..4] == [0, 1] {
            let _ = names.embedded(&query[..at], kind, end + 10);
        }
    }
    Some(size)
}

pub fn serve(
    addr: SocketAddr,
    config: Config,
    pool: Pool,
    fake: bool,
    outbound: Outbound,
) -> Option<SocketAddr> {
    let udp = bind_udp(addr).ok()?;
    let bound = udp.local_addr().ok()?;
    let tcp = bind_tcp(bound).ok()?;
    let udp_config = config.clone();
    let udp_pool = pool.clone();
    let udp_outbound = outbound.clone();
    let (udp, tcp) = paired_listeners(
        move || udp_loop(udp, udp_config, udp_pool, fake, udp_outbound),
        move || {
            crate::serve_tcp(tcp, move |stream| tcp_one(stream, &config, &pool, fake, &outbound));
        },
    );
    let udp_worker = thread::Builder::new().spawn(udp).ok()?;
    if thread::Builder::new().spawn(tcp).is_err() {
        // Dropping the unstarted TCP worker disconnects the rendezvous.
        let _ = udp_worker.join();
        return None;
    }
    Some(bound)
}

// Neither listener should run until both workers have been created.
fn paired_listeners(udp: impl FnOnce(), tcp: impl FnOnce()) -> (impl FnOnce(), impl FnOnce()) {
    let (start, ready) = std::sync::mpsc::sync_channel(0);
    (
        move || {
            if ready.recv().is_ok() {
                udp();
            }
        },
        move || {
            if start.send(()).is_ok() {
                tcp();
            }
        },
    )
}

fn addresses(
    config: &Config,
    pool: &Pool,
    fake: bool,
    native: Native,
    outbound: &Outbound,
    name: &str,
    qtype: u16,
) -> Vec<IpAddr> {
    let want_v4 = qtype == 1 && config.strategy != Strategy::UseV6;
    let want_v6 = qtype == 28 && config.strategy != Strategy::UseV4;
    if !want_v4 && !want_v6 {
        return Vec::new();
    }
    if fake {
        return if want_v4 {
            vec![IpAddr::V4(pool.assign_v4(name))]
        } else {
            vec![IpAddr::V6(pool.assign_v6(name))]
        };
    }
    config
        .lookup(name, native, outbound)
        .into_iter()
        .filter(|ip| (want_v4 && ip.is_ipv4()) || (want_v6 && ip.is_ipv6()))
        .collect()
}

fn encode(query: &[u8], question_end: usize, ips: &[IpAddr]) -> Vec<u8> {
    let mut out = query[..question_end].to_vec();
    out[2] = 0x81;
    out[3] = 0x80;
    out[4] = 0;
    out[5] = 1;
    let count = ips.len() as u16;
    out[6] = (count >> 8) as u8;
    out[7] = count as u8;
    out[8] = 0;
    out[9] = 0;
    out[10] = 0;
    out[11] = 0;
    for ip in ips {
        out.extend_from_slice(&[0xc0, 0x0c]);
        let (kind, rdata): (u16, Vec<u8>) = match ip {
            IpAddr::V4(addr) => (1, addr.octets().to_vec()),
            IpAddr::V6(addr) => (28, addr.octets().to_vec()),
        };
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&rdata);
    }
    out
}

fn udp_loop(
    socket: UdpSocket,
    config: Config,
    pool: Pool,
    fake: bool,
    outbound: Outbound,
) {
    let mut buf = vec![0u8; u16::MAX as usize];
    loop {
        let (n, peer) = match socket.recv_from(&mut buf) {
            Ok(packet) => packet,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if let Some(response) = reply(&buf[..n], &config, &pool, fake, crate::route::local_network().0, &outbound, true) {
            let _ = socket.send_to(&response, peer);
        }
    }
}

fn tcp_one(
    mut stream: TcpStream,
    config: &Config,
    pool: &Pool,
    fake: bool,
    outbound: &Outbound,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut query = Vec::new();
    loop {
        let mut size = [0; 2];
        match stream.read(&mut size[..1]) {
            Ok(0) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            result => { result?; }
        }
        stream.read_exact(&mut size[1..])?;
        let len = u16::from_be_bytes(size) as usize;
        if len == 0 { return Err(bad_dns("invalid TCP query length")); }
        query.resize(len, 0);
        stream.read_exact(&mut query)?;
        let Some(response) = reply(&query, config, pool, fake, crate::route::local_network().0, outbound, false)
        else { return Err(bad_dns("invalid TCP query")); };
        let length = u16::try_from(response.len()).map_err(|_| bad_dns("response too long"))?;
        stream.write_all(&length.to_be_bytes())?;
        stream.write_all(&response)?;
    }
}

fn bind_udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let socket = open_socket(addr, Type::DGRAM, Protocol::UDP)?;
    socket.bind(&addr.into())?;
    socket.set_write_timeout(Some(Duration::from_secs(3)))?;
    Ok(UdpSocket::from(socket))
}

fn bind_tcp(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = open_socket(addr, Type::STREAM, Protocol::TCP)?;
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(128)?;
    Ok(TcpListener::from(socket))
}

fn open_socket(addr: SocketAddr, kind: Type, protocol: Protocol) -> std::io::Result<Socket> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, kind, Some(protocol))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    Ok(socket)
}

// Only a previously decoded label, root or pointer can start a suffix.
// Keep the table local to one message, including when the TCP stream is reused.
#[derive(Default)]
struct Names {
    suffixes: BTreeMap<usize, String>,
}

impl Names {
    fn question(&mut self, message: &[u8]) -> Option<(String, [u8; 4], usize)> {
        if message.get(4..6)? != [0, 1] { return None; }
        let (name, at) = self.read(message, 12)?;
        let fields = message.get(at..at + 4)?.try_into().ok()?;
        Some((name.to_ascii_lowercase(), fields, at + 4))
    }

    fn read(&mut self, buf: &[u8], start: usize) -> Option<(String, usize)> {
        let mut name = String::new();
        let mut labels = Vec::new();
        let mut at = start;
        let end = loop {
            let len = *buf.get(at)? as usize;
            let (label, end) = match len {
                0 => ("", Some(at + 1)),
                1..=63 => {
                    let label = std::str::from_utf8(buf.get(at + 1..at + 1 + len)?).ok()?;
                    if label.contains(['.', '\0']) { return None; }
                    (label, None)
                }
                192..=255 => {
                    let target = ((len & 0x3f) << 8) | *buf.get(at + 1)? as usize;
                    if target < 12 || target >= start { return None; }
                    (self.suffixes.get(&target)?.as_str(), Some(at + 2))
                }
                _ => return None,
            };
            if !name.is_empty() && !label.is_empty() { name.push('.'); }
            if at < 1 << 14 { labels.push((at, name.len())); }
            name.push_str(label);
            if name.len() > 253 { return None; }
            if let Some(end) = end { break end; }
            at += len + 1;
        };
        // Commit only after the whole name has terminated. A pointer to a
        // pointer resolves directly to the same suffix without another walk.
        for (at, index) in labels {
            self.suffixes.insert(at, name[index..].to_owned());
        }
        Some((name, end))
    }

    // The slice ends at RDLENGTH so a name cannot borrow bytes from the next RR.
    // Remember embedded names for subsequent records, even for types we skip.
    fn embedded(&mut self, buf: &[u8], kind: u16, at: usize) -> Option<String> {
        let start = match kind {
            2..=9 | 12 | 14 | 17 | 23 | 30 | 39 | 47 => at, // NS, CNAME, SOA, PTR, MINFO, RP, ...
            15 | 18 | 21 | 26 | 36 | 64 | 65 | 107 => at + 2, // MX, AFSDB, RT, PX, KX, SVCB, HTTPS, LP
            24 | 46 => at + 18, // SIG and RRSIG signer
            33 => at + 6, // SRV
            35 => { // NAPTR replacement follows three character strings
                let mut pos = at + 4;
                for _ in 0..3 {
                    pos += 1 + *buf.get(pos)? as usize;
                }
                pos
            }
            _ => return None,
        };
        let (name, end) = self.read(buf, start)?;
        if matches!(kind, 6 | 14 | 17 | 26) { self.read(buf, end)?; }
        (matches!(kind, 5 | 33) && end == buf.len()).then_some(name)
    }
}

fn filter_family(ips: &[IpAddr], strategy: Strategy) -> Vec<IpAddr> {
    ips.iter()
        .copied()
        .filter(|ip| match strategy {
            Strategy::UseV4 => ip.is_ipv4(),
            Strategy::UseV6 => ip.is_ipv6(),
            Strategy::UseIp => true,
        })
        .collect()
}

fn query(
    host: &str,
    upstream: &Upstream,
    kind: u16,
    native: Native,
    outbound: &Outbound,
) -> Vec<IpAddr> {
    let Ok(message) = message(host, kind) else { return Vec::new() };
    let reach = if upstream.address.is_ipv4() {
        Reachability::HasV4
    } else {
        Reachability::V6Only
    };
    let Ok(exit) = select_exit(upstream.choice, reach, native) else {
        return Vec::new();
    };
    let peer = SocketAddr::new(upstream.address, upstream.port);
    let Ok(buf) = exchange_upstream(outbound, exit, peer, upstream.tcp, &message) else {
        return Vec::new();
    };
    if !matches_reply(&message, &buf) {
        return Vec::new();
    }
    answers(&buf, kind)
}

fn exchange_upstream(outbound: &Outbound, exit: kerlico_outbound::Exit, peer: SocketAddr, tcp: bool, message: &[u8])
    -> Result<Vec<u8>, kerlico_shared::OpenError> {
    let response = outbound.exchange(exit, peer, tcp, message)?;
    if !tcp && response.len() >= 12 && response[..2] == message[..2] && response[2] & 0x82 == 0x82 {
        outbound.exchange(exit, peer, true, message)
    } else {
        Ok(response)
    }
}

fn message(host: &str, kind: u16) -> std::io::Result<Vec<u8>> {
    static NEXT_ID: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(1);
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.len() > 253 || host.contains('\0') {
        return Err(bad_dns("invalid DNS name"));
    }
    let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed).to_be_bytes();
    let mut out = vec![id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in host.split('.') {
        if !(1..=63).contains(&label.len()) {
            return Err(bad_dns("invalid DNS label length"));
        }
        out.push(label.len() as u8);
        out.extend(label.as_bytes());
    }
    out.extend([0, (kind >> 8) as u8, kind as u8, 0, 1]);
    Ok(out)
}

fn answers(buf: &[u8], kind: u16) -> Vec<IpAddr> {
    let Ok(records) = record_locations(buf) else { return Vec::new() };
    let mut found = Vec::new();
    for Record { kind: record, offset, length, .. } in records {
        if record != kind { continue; }
        let bytes = &buf[offset..offset + length];
        let address = match (kind, length) {
            (1, 4) => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).unwrap())),
            (28, 16) => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).unwrap())),
            _ => return Vec::new(),
        };
        found.push(address);
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_answers_match_the_question_not_just_the_id() {
        let query = message("example.test.", 1).unwrap();
        let mut response = encode(&query, query.len(), &[IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        response[13] = b'E';
        assert!(matches_reply(&query, &response));
        response[13] = b'f';
        assert!(!matches_reply(&query, &response));
        response[13] = b'e';
        response[query.len() - 3] = 28;
        assert!(!matches_reply(&query, &response));
        assert!(message("a..b", 1).is_err());
        assert!(message(&"x".repeat(64), 1).is_err());
        assert!(message(&vec!["a".repeat(63); 4].join("."), 1).is_err());
    }

    #[test]
    fn dns_names_require_a_complete_terminated_chain() {
        let mut cyclic = vec![0; 12];
        cyclic.extend([1, b'a', 0xc0, 12]);
        assert!(Names::default().read(&cyclic, 12).is_none());
        let mut missing = cyclic.clone();
        missing[15] = 99;
        assert!(Names::default().read(&missing, 12).is_none());
        let mut reserved = vec![64];
        reserved.extend([b'a'; 64]);
        reserved.push(0);
        assert!(Names::default().read(&reserved, 0).is_none());
    }

    #[test]
    fn dns_compression_rejects_address_bytes_that_look_like_a_name() {
        let query = message("x", 1).unwrap();
        let mut response = encode(&query, query.len(), &[]);
        response[7] = 2;
        response.extend([1, b'y', 0, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4]);
        let address = response.len() as u8;
        response.extend([1, b'x', 0, 1]);
        response.extend([0xc0, address, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 127, 0, 0, 1]);
        assert!(record_locations(&response).is_err());
    }

    #[test]
    fn dns_compression_keeps_embedded_labels_and_pointer_suffixes() {
        fn add(response: &mut Vec<u8>, owner: u8, kind: u8, data: &[u8]) -> u8 {
            response.extend([0xc0, owner, 0, kind, 0, 1, 0, 0, 0, 5, 0, data.len() as u8]);
            let offset = u8::try_from(response.len()).unwrap();
            response.extend_from_slice(data);
            offset
        }
        let query = message("alias.test", 1).unwrap();
        let mut response = encode(&query, query.len(), &[]);
        response[7] = 5;
        let mx = add(&mut response, 18, 15, &[0, 1, 1, b'm', 1, b'x', 0xc0, 18]);
        let mut soa = vec![0xc0, mx + 4, 1, b'r', 0xc0, mx + 6];
        soa.extend([0; 20]);
        let soa = add(&mut response, 18, 6, &soa);
        let srv = add(&mut response, 18, 33, &[0, 0, 0, 0, 0, 80, 0xc0, soa + 2]);
        let cname = add(&mut response, 12, 5, &[1, b'a', 0xc0, srv + 6]);
        add(&mut response, cname, 1, &[127, 0, 0, 1]);
        assert_eq!(answers(&response, 1), [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    }

    #[test]
    fn dns_replies_are_never_treated_as_client_queries() {
        let query = message("example.test", 1).unwrap();
        let config = Config::default();
        let pool = Pool::new();
        let outbound = Outbound::new();
        let resolve = |q: &[u8]| reply(q, &config, &pool, true, Native { v4: true, v6: true }, &outbound, true);
        let response = resolve(&query).unwrap();
        assert!(resolve(&response).is_none());
        let mut no_questions = query;
        no_questions[5] = 0;
        assert!(resolve(&no_questions).is_none());
    }

    #[test]
    fn dns_address_records_must_be_complete_and_belong_to_the_question() {
        let query = message("alias.test", 1).unwrap();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let response = encode(&query, query.len(), &[ip]);
        assert_eq!(answers(&response, 1), [ip]);
        let mut failed = response.clone();
        failed[3] |= 2;
        assert!(answers(&failed, 1).is_empty());
        let mut not_in = response.clone();
        not_in[query.len() + 5] = 3;
        assert!(answers(&not_in, 1).is_empty());
        let mut short = response.clone();
        short[7] = 2;
        assert!(answers(&short, 1).is_empty());
        let mut unrelated = response.clone();
        unrelated.splice(query.len()..query.len()+2, [1, b'x', 0xc0, 18]);
        assert!(answers(&unrelated, 1).is_empty());
        // The same address becomes relevant when the answer includes a CNAME.
        unrelated[7] = 2;
        unrelated.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 5, 0, 4, 1, b'x', 0xc0, 18]);
        assert_eq!(answers(&unrelated, 1), [ip]);
    }

    #[test]
    fn udp_dns_respects_edns_capacity_and_tcp_can_retry_the_full_answer() {
        let mut config = Config::default();
        config.hosts.insert("bulk.test".into(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST); 44]);
        let pool = Pool::new();
        let outbound = Outbound::new();
        let resolve = |q: &[u8], udp| reply(
            q, &config, &pool, false, Native { v4: true, v6: true }, &outbound, udp,
        ).unwrap();
        let mut q = message("bulk.test", 1).unwrap();
        let small = resolve(&q, true);
        assert_eq!(small.len(), q.len());
        assert_ne!(small[2] & 2, 0);
        assert_eq!(small[7], 0);
        assert_eq!(answers(&resolve(&q, false), 1).len(), 44);
        q[11] = 1;
        q.extend([0, 0, 41, 2, 0, 0, 0, 0, 0, 0, 0]);
        let small = resolve(&q, true);
        assert_eq!(small[11], 1);
        assert_ne!(small[2] & 2, 0);
        assert_eq!(answers(&resolve(&q, false), 1).len(), 44);
        let size = q.len() - 8;
        q[size..size + 2].copy_from_slice(&1232u16.to_be_bytes());
        let large = resolve(&q, true);
        assert_eq!(large[11], 1);
        assert_eq!(large[2] & 2, 0);
        assert_eq!(answers(&large, 1).len(), 44);
    }

    #[test]
    fn dns_tcp_accepts_pipelined_queries_on_one_connection() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut app = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        app.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let (stream, _) = listener.accept().unwrap();
        let mut first = message("first.test", 1).unwrap();
        first[11] = 1;
        first.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0x0b, 0xbc, 0, 12, 0x0b, 0xb8]);
        first.resize(first.len() + 3000, 0);
        let queries = [first, message("second.test", 28).unwrap()];
        for q in &queries {
            app.write_all(&(q.len() as u16).to_be_bytes()).unwrap();
            app.write_all(q).unwrap();
        }
        app.shutdown(std::net::Shutdown::Write).unwrap();
        tcp_one(stream, &Config::default(), &Pool::new(), true, &Outbound::new()).unwrap();
        for q in &queries {
            let mut size = [0; 2];
            app.read_exact(&mut size).unwrap();
            let mut response = vec![0; u16::from_be_bytes(size) as usize];
            app.read_exact(&mut response).unwrap();
            assert_eq!(&response[..2], &q[..2]);
            assert_eq!(response[7], 1);
        }
    }

    #[test]
    fn failed_second_listener_start_releases_both_sockets() {
        let udp = bind_udp(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = bind_tcp(addr).unwrap();
        let (udp, tcp) = paired_listeners(
            move || panic!("unexpected UDP listener at {:?}", udp.local_addr()),
            move || panic!("unexpected TCP listener at {:?}", tcp.local_addr()),
        );
        drop(tcp);
        udp();
        let _udp = bind_udp(addr).unwrap();
        let _tcp = bind_tcp(addr).unwrap();
    }

    #[test]
    fn hosts_match_is_exact_and_obeys_strategy() {
        let mut hosts = BTreeMap::new();
        hosts.insert(
            "example.com".to_string(),
            vec![
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ],
        );
        let config = Config {
            hosts,
            upstreams: Vec::new(),
            strategy: Strategy::UseV4,
            listen: None,
        };
        assert_eq!(
            config.lookup(
                "Example.com.",
                Native { v4: true, v6: true },
                &Outbound::new(),
            ),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]
        );
    }

    #[test]
    fn fakedns_listener_repeats_the_same_address() {
        let config = Config {
            hosts: BTreeMap::new(),
            upstreams: Vec::new(),
            strategy: Strategy::UseIp,
            listen: None,
        };
        let pool = Pool::new();
        let outbound = Outbound::new();
        let query = message("Example.COM", 1).unwrap();
        let bound = serve(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            config.clone(),
            pool.clone(),
            true,
            outbound.clone(),
        )
        .unwrap();
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket.send_to(&query, bound).unwrap();
        let mut buf = [0u8; 512];
        let n = socket.recv(&mut buf).unwrap();
        let first = answers(&buf[..n], 1);
        assert_eq!(first.len(), 1);
        assert_eq!(pool.rewrite(first[0]).as_deref(), Some("example.com"));
        socket.send_to(&query, bound).unwrap();
        let n = socket.recv(&mut buf).unwrap();
        assert_eq!(answers(&buf[..n], 1), first);
    }
}
