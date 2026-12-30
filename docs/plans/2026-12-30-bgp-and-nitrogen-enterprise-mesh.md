# Layered MP-BGP Router (`sdk/kerlico/bgp`) and Nitrogen TCP Link Module (`kerlico/nitrogen`)

- Status: proposed
- Owner: Kerlico maintainers
- Repositories: kerlico/kerlico, kerlico/wireguard, kerlico/nitrogen

## Goal

Add an optional, protocol-agnostic Layer-3 enterprise routing subsystem (`sdk/kerlico/bgp`) to `kerlico/kerlico` and implement a companion peer-to-peer TCP link module in a new protocol repository (`kerlico/nitrogen`, included at `protocols/nitrogen`) so `kerlico-server` nodes can form dynamic multi-hop IPv4/IPv6 enterprise networks using standard Multiprotocol BGP (`RFC 4271`, `RFC 4760`, `RFC 6793`, `RFC 8950`, `RFC 7311`, `RFC 4456`) over a single host `TUN` interface (or pure user-space transit with no `TUN`), running directly over TCP with `RFC 8229` (`IKETCP` + IKEv2/ESP) or length-framed WireGuard (`Noise_IKpsk2`) wire formats on domestic cross-province links and seamlessly layering over any existing `kerlico-outbound` `Landing` (`vless` with `REALITY` or `mlkem768x25519plus`, `anytls`, `mieru`, `hysteria2`, `shadowsocks`, `socks`) on cross-border links.

## Context

Enterprise server-to-server networking across domestic multi-province clouds and cross-border links hits four structural constraints that neither standalone Layer-3 VPNs nor Layer-4 proxy protocols solve cleanly on their own:

1. **Cross-province UDP degradation vs. domestic inbound TLS restrictions**: Pure UDP tunnels (`WireGuard`, `IPSec/UDP`) suffer carrier UDP QoS throttling and state drops across domestic provincial boundaries and are actively blocked on cross-border links. Conversely, running TLS/HTTPS listeners on domestic cloud servers triggers IDC unfiled-SNI (`ICP`) inspection systems and long-lived TLS relay security controls while imposing domain and certificate management on IP-to-IP server links.
2. **Proxy directionality vs. Layer-3 symmetry**: Censorship-resistant proxy protocols in `kerlico` (`vless`, `anytls`, `mieru`, `hysteria2`) traverse cross-border links reliably over outbound TCP `443`, where the domestic node has zero public listening ports. However, they implement unidirectional `Client -> Server` Layer-4 stream handoffs ([`sdk/kerlico/outbound/outbound.hpp`](../../sdk/kerlico/outbound/outbound.hpp)), terminate inner TCP connections (losing original client source IPs and breaking `connect()` failure propagation), carry no ICMP or routing protocol traffic, and suffer single-TCP head-of-line blocking plus control-packet starvation when carrying a whole `WireGuard` UDP interface inside one `XUDP` TCP stream.
3. **`WireGuard + FRR/BIRD` interface proliferation**: External BGP daemons paired with standard `WireGuard` cannot assign `AllowedIPs = 0.0.0.0/0, ::/0` to multiple dynamic neighbors on one `wg0` device, forcing one kernel interface and port per peer.
4. **Codebase integration points verified during survey**:
   - [`sdk/kerlico/module/module.hpp`](../../sdk/kerlico/module/module.hpp) defines `ProtocolModule` (`name`, `aliases`, `make_inbound`, `make_landing`). Adding an optional `make_link` factory preserves aggregate initialization across all eight existing protocol repositories without source edits and obeys [`docs/standards.md` §1.2](../standards.md#12-main-repository-only) (`No SDK file names a specific protocol`).
   - [`sdk/kerlico/outbound/outbound.cpp`](../../sdk/kerlico/outbound/outbound.cpp) (`private_ip_native_override` at lines `453`, `1925`, and `2083`) overrides `Exit::Landing` to `Exit::NativeV4`/`NativeV6` whenever `Server::start` sets `bypass_private_ip(true)` and the target is a private or loopback IP. For cross-border links where the domestic `kerlico-server` dials a remote `nitrogen` listener bound to `127.0.0.1:<port>` on the overseas `kerlico-server` *through* a `Landing` (for example `vless + reality`), `Outbound` needs a dedicated `dial_landing_stream(landing_ref, destination)` entry point that dials the resolved `LandingSelection` directly under `LandingRecursionGuard`. On the overseas `kerlico-server`, the existing `private_ip_native_override` on `127.0.0.1:<port>` already selects `Exit::NativeV4`, allowing `vless` (`eBPF SOCKHASH` / `splice()` / `VlessRelayReactor`) to forward into the local loopback `nitrogen` listener with zero extra configuration.
   - [`kerlico/wireguard`](https://github.com/kerlico/wireguard) implements `RFC 7693` `BLAKE2s` privately in `src/wg.cpp`. Per [`docs/standards.md` §1.3](../standards.md#13-protocol-repositories-only), promoting `kerlico-blake2s` into `sdk/third_party/blake2s` lets `kerlico/wireguard` and `kerlico/nitrogen` share one tested `BLAKE2s` target alongside `kerlico-blake3` and BoringSSL (`kerlico-crypto`).
   - When `bgp` (and `links`) are omitted from `config.json`, `kerlico-server` opens no `TUN` device, opens no Netlink/routing sockets, requires no `CAP_NET_ADMIN`, and preserves 100% of existing proxy server behavior.

## Design

### 1. Two-layer architecture and repository boundaries

The design strictly separates **Layer 1 (point-to-peer authenticated packet/control links)** from **Layer 2 (MP-BGP control plane, LPM FIB, and optional host `TUN` routing)**.

```mermaid
flowchart TB
    subgraph MAIN["kerlico/kerlico (sdk/kerlico/bgp + server)"]
        TUN["TunDevice<br/>Linux /dev/net/tun · macOS utun · MemoryTun"]
        BGP["BgpEngine (MP-BGP Speaker)<br/>RFC 4271 / 4760 / 6793 / 8950 / 7311 / 4456"]
        FIB["Immutable FibSnapshot<br/>FlatRadixTrie v4/v6 + user-space transit"]
        KSYNC["KernelRouteSync<br/>Linux NETLINK_ROUTE (RTPROT_BGP) · macOS PF_ROUTE"]
        CONTRACT["sdk/kerlico/module<br/>PeerLink + LinkSpec + LinkDialFn"]
        OUT["sdk/kerlico/outbound<br/>tune_tcp_socket + dial_landing_stream"]
    end
    subgraph N2["kerlico/nitrogen (protocols/nitrogen)"]
        POOL["NitrogenPeerLink<br/>1 Control TCP + N Flow-Hashed Data TCPs"]
        F1["ipsec-tcp: RFC 8229 IKETCP + IKEv2/ESP"]
        F2["wg-tcp: 2B Length + Noise_IKpsk2 / Type 4"]
        F3["plain: BLAKE3 auth + raw frames (via landing only)"]
    end
    subgraph LAND["Existing protocol landings (protocols/*)"]
        VL["vless · anytls · mieru · hysteria2 · shadowsocks · socks"]
    end

    TUN --> FIB
    BGP -->|"Loc-RIB updates"| FIB
    BGP -->|"install / withdraw"| KSYNC
    BGP -->|"in-band BgpByteChannel"| CONTRACT
    FIB -->|"L3 IPv4/IPv6 spans"| CONTRACT
    CONTRACT --> POOL
    POOL --> F1 & F2 & F3
    OUT -->|"LinkDialFn (direct TCP or via landing)"| POOL
    OUT --> VL
```

`sdk/kerlico/bgp` depends only on `kerlico-core`, `kerlico-ipstack` (for `IpAddr`, `IpCidr`, and `trim_and_extract_ips`), and `kerlico-module`. It never includes headers from `protocols/nitrogen` or names any protocol alias. `Server` resolves `links[].protocol` through `ModuleRegistry::find(alias)->make_link(...)` and binds each named `PeerLink` instance to matching `bgp.neighbors[].link` references at startup.

### 2. SDK `PeerLink` contract and `Outbound::dial_landing_stream`

Extend `sdk/kerlico/module/module.hpp` while keeping `make_inbound` and `make_landing` unchanged:

| Type / Method | Role |
|---|---|
| `LinkMode` | `Listen` (passive TCP acceptor) or `Dial` (active multi-stream connector with exponential backoff `100 ms -> 5,000 ms`). |
| `LinkDialFn` | `std::function<std::shared_ptr<InboundStream>(std::string& error)>` supplied by `Server`: either dials direct non-blocking tuned TCP (`tune_tcp_socket`: `TCP_NODELAY`, `TCP_CONGESTION="bbr"`, `TCP_NOTSENT_LOWAT=131072`) or calls `Outbound::dial_landing_stream(via_ref, Destination{address, port, Transport::Tcp})`. |
| `RawTcpStream` | Concrete `InboundStream` returned by direct TCP `LinkDialFn` exposing `int raw_fd()` / `release_fd()` so link reactors can adopt native descriptors onto `kqueue` / `epoll` / `io_uring` with zero relay threads. |
| `LinkMetrics` | Lock-free snapshot `{ uint32_t rtt_us; uint32_t loss_ppm; uint16_t active_data_streams; bool control_up; }` updated by link probes. |
| `BgpByteChannel` | Full-duplex reliable in-band byte channel (`read`, `write`, `close`, `on_state_change`) carried exclusively over the link's dedicated `Control` stream (`stream_index = 0`). |
| `PeerLink` | Abstract link handle owned by `Server` and borrowed by `BgpEngine` / `FibRouter`: `send_ip_packet(std::span<const uint8_t> pkt, uint32_t flow_hash)`, `set_packet_sink(PacketSinkFn)`, `bgp_channel()`, `metrics()`, `set_link_state_callback(StateFn)`, and deterministic destructor shutdown. |
| `ProtocolModule::make_link` | Optional factory `std::function<std::unique_ptr<PeerLink>(const LinkSpec&, Stats&, std::string& error)>` (defaults to empty `{}`). |

**Cross-border `Outbound::dial_landing_stream` rules**:
- Resolves `via` (`"landing"` or `"landing:<name>"`) through `Outbound::resolve_landing`.
- Guards against recursion with `LandingRecursionGuard` (`g_in_landing_dial`) and skips `private_ip_native_override` on the *originating* host so `"address": "127.0.0.1", "port": 14500` is sent inside the `Landing` request to the remote server's loopback interface rather than looping back locally.
- Tries ordered endpoints in a `LandingPolicy` before any link handshake bytes are committed; if the primary cross-border `vless` endpoint is unreachable, dialing fails over cleanly to the next policy endpoint (for example `xhttp` or `mieru`).
- Never logs or surfaces landing credentials or link keys in error strings (`"link via landing dial failed"`).

### 3. `kerlico/nitrogen`: `1 Control + N Data` multi-TCP link pool

Running an overlay exclusively over TCP avoids domestic cross-province UDP throttling, but a single TCP connection carrying all tunnel traffic suffers two classic failure modes: (a) single-packet loss stalls unrelated inner flows (head-of-line blocking), and (b) bulk transfers fill `SO_SNDBUF` and delay BGP `KEEPALIVE` messages until `HoldTime` expires (route flapping). `kerlico/nitrogen` eliminates both by splitting every `PeerLink` into **`1` dedicated `Control` TCP stream (`stream_index = 0`) + `N` parallel `Data` TCP streams (`stream_index = 1..N`, default `N = 4`, configurable `1..16`)**:

```mermaid
flowchart LR
    BGP_CH["BgpByteChannel<br/>RFC 4271 frames"] --> CTRL["Stream 0 (Control TCP)<br/>BGP + 1 Hz ProbePing/Echo + small ICMP"]
    PROBE["Telemetry timer (1 Hz)<br/>64-slot loss bitmap + EWMA RTT"] --> CTRL
    FIB_TX["FIB egress IP packet"] --> HASH["5-tuple SipHash/XXH3<br/>(src, dst, sport, dport, proto)"]
    HASH -->|"slot = active[h % count]"| D1["Stream 1 (Data TCP · BBR)"]
    HASH -->|"slot = active[h % count]"| D2["Stream 2 (Data TCP · BBR)"]
    HASH -->|"slot = active[h % count]"| DN["Stream N (Data TCP · BBR)"]
```

Key data-plane invariants:
1. **Strict control/data queue isolation**: `Stream 0` never carries bulk TCP/UDP data frames. It carries in-band BGP messages, `1 Hz` microsecond timestamp probes (`ProbePing` / `ProbeEcho`), and optional `<= 128 B` ICMP Echo packets. Even when `Streams 1..N` saturate a `10 Gbit/s` link, `Stream 0` maintains sub-millisecond queueing delay.
2. **Order-preserving per-flow striping**: `FibRouter` computes a 32-bit flow hash from `(src_ip, dst_ip, src_port, dst_port, ip_proto)` (falling back to `(src_ip, dst_ip, ip_proto)` for fragmented or non-port IP packets). All packets of one inner TCP/UDP flow map to the same active data stream (`active_streams[flow_hash % active_count]`), preventing artificial inner TCP out-of-order DupACK storms while distributing concurrent flows across `N` independent TCP congestion windows.
3. **Hitless data-stream healing and bounded `Control` grace window**:
   - Dropping a `Data` stream (`1..N`) removes it atomically from `active_streams`, triggers background redial onto the same `128-bit session_id`, and **never** resets `BgpByteChannel` or withdraws BGP routes. Only when `active_count == 0` AND `Control` is down does the link declare physical down.
   - If `Stream 0` (`Control`) resets transiently while at least one `Data` stream remains alive, the dialer attempts immediate reconnection within `fastFailoverMs` (default `1,500 ms`), rebinding the stream via `(session_id, role=Control, seq_ack)` replay buffer (`64 KiB` `ContiguousByteRing`) so brief TCP resets do not flap BGP; exceeding `fastFailoverMs` fires `on_link_down` immediately so BGP converges in `< 1.5 s` instead of waiting for `HoldTime`.
4. **Reactor threading model**:
   - Direct TCP sockets (`RawTcpStream`) run on a `1..4`-shard event-driven reactor (`kqueue` on macOS/BSD, `epoll` / `io_uring` on Linux) using `AlignedRawBuf` slabs (`64 KiB` per stream) and `ParallelCryptoPool` batch AEAD (`>= 6` frames), spawning **zero** per-stream threads.
   - Non-fd `Landing` streams (`via = "landing:..."`) use bounded `1 MiB`-stack `CompactThread` readers paired with non-blocking ring-buffered batch writers (`256 KiB / 64 KiB` high/low watermarks).

### 4. `kerlico/nitrogen`: Wire formats and session handshakes

`kerlico/nitrogen` supports three explicit `framing` modes over TCP, all sharing the same `1 + N` multi-stream session model and inner payload demultiplexer:

```mermaid
sequenceDiagram
    participant O as Dialer (Originator)
    participant R as Listener (Responder)
    alt framing = ipsec-tcp (RFC 8229)
        O->>R: "IKETCP" (6 B, originator only)
        O->>R: Len(2B) | 0x00000000(4B) | IKE_SA_INIT (X25519 KE, Ni)
        R-->>O: Len(2B) | 0x00000000(4B) | IKE_SA_INIT (X25519 KE, Nr)
        O->>R: Len(2B) | 0x00000000(4B) | IKE_AUTH (IDi, AUTH, SA, session_id, role, idx)
        R-->>O: Len(2B) | 0x00000000(4B) | IKE_AUTH (IDr, AUTH, SA, child SPIs)
        O<<->>R: Len(2B) | ESP(SPI, Seq, 8B IV, AEAD[Payload + Pad + NextHdr], 16B ICV)
    else framing = wg-tcp (Noise_IKpsk2)
        O->>R: Len(2B)=148 | WG Type 1 Initiation (Noise_IKpsk2)
        R-->>O: Len(2B)=92 | WG Type 2 Response
        O->>R: Len(2B) | WG Type 4 AEAD[0x01 LinkBind(session_id, role, idx)]
        R-->>O: Len(2B) | WG Type 4 AEAD[0x01 LinkBindAck]
        O<<->>R: Len(2B) | WG Type 4 AEAD[IPv4 (0x4x) / IPv6 (0x6x) / Ctrl (0x0x)]
    else framing = plain (permitted only when via = landing:*)
        O->>R: Len(2B) | 0x01 AuthInit(client_nonce 32B, session_id, role, idx, BLAKE3-MAC)
        R-->>O: Len(2B) | 0x02 AuthAck(server_nonce 32B, BLAKE3-MAC)
        O<<->>R: Len(2B) | Type(1B) | Raw Payload (0 AEAD overhead)
    end
```

Exact wire layouts for all three framings:

#### 4.1 `ipsec-tcp` (`RFC 8229` / `RFC 9329` + `RFC 7296` minimal IKEv2 + `RFC 4303` ESP)

Designed for domestic cross-province direct TCP links to match standard enterprise VPN TCP DPI signatures:

- **Stream prefix**: Originator sends `6 B` ASCII `"IKETCP"` (`0x49 0x4B 0x45 0x54 0x43 0x50`) once at byte `0` of every TCP connection. Per `RFC 8229` §3, the responder waits for `"IKETCP"` and **never** sends `"IKETCP"` back. Connections with a mismatched prefix are closed silently after draining with a bounded timeout.
- **IKEv2 control frames**:
  - `Length` (`2 B` big-endian unsigned): total frame size **including** the `2 B` `Length` field and `4 B` `Non-ESP Marker` (`>= 34 B`).
  - `Non-ESP Marker` (`4 B`): `0x00 0x00 0x00 0x00`.
  - `IKEv2 Header` (`28 B`, `RFC 7296` §3.1): `Initiator SPI (8 B) | Responder SPI (8 B) | Next Payload (1 B) | Version 0x20 (1 B) | Exchange Type (1 B) | Flags (1 B) | Message ID (4 B BE) | Length (4 B BE)`.
  - Supported minimal exchanges:
    - `IKE_SA_INIT` (`34`): negotiates `ENCR_CHACHA20_POLY1305` (`28`, `RFC 7634`, default) or `ENCR_AES_GCM_16` (`20`, `256-bit`, `RFC 4106`), `PRF_HMAC_SHA2_256` (`5`), and `DH Group 31` (`Curve25519`, `RFC 8031`), exchanging `KE` (`32 B`) and `Ni`/`Nr` (`32 B`).
    - `IKE_AUTH` (`35`): encrypted `SK` payload authenticating via `PSK` (`AUTH Method 2`, `psk`) or `Ed25519` (`AUTH Method 14`, `RFC 8420`), negotiating Child SA non-zero 32-bit `SPI`s, full-range `TSi`/`TSr` (`0.0.0.0–255.255.255.255` and `::–ffff:...`), plus private `NOTIFY` (`41001`) carrying `{ uint8_t session_id[16]; uint8_t role; uint8_t stream_index; uint64_t resume_seq; }`.
    - `CREATE_CHILD_SA` (`36`) and `INFORMATIONAL` (`37`): lossless Child SA rekeying before `2^31` packets or `rekeySeconds` (default `3,600 s`) with two active inbound `SPI` slots during transition.
- **ESP data frames (`RFC 8229` §3.2 + `RFC 4106` / `RFC 7634`)**:

| Offset | Field | Size | Encoding & Notes |
|---|---|---|---|
| `0` | `Length` | `2 B` | Big-endian total length **including** these `2 B` (`2 + ESP size`). |
| `2` | `SPI` | `4 B` | Big-endian Child SA Security Parameters Index (`!= 0`). |
| `6` | `Sequence Number` | `4 B` | Big-endian monotonic counter (checked against 64-packet anti-replay window; TCP guarantees in-order delivery per stream). |
| `10` | `Explicit IV` | `8 B` | Per-packet 64-bit counter (`12 B` AEAD nonce = `4 B SA Salt || 8 B IV`; `8 B` AAD = `SPI || SeqNum`). |
| `18` | `Ciphertext` | `N + P + 2 B` | Encrypted `Inner Payload (N) || Padding (0..3 B to 4 B alignment) || PadLen (1 B) || NextHeader (1 B)`. |
| `18+...` | `ICV` | `16 B` | `AES-256-GCM` or `ChaCha20-Poly1305` authentication tag (`36..39 B` total framing overhead per packet). |

`NextHeader` values inside the ESP trailer:
- `4` (`IPPROTO_IPIP`): inner IPv4 packet.
- `41` (`IPPROTO_IPV6`): inner IPv6 packet.
- `59` (`IPPROTO_NONE`): in-band link control payload (`1 B` subtype: `0x02 BgpData` `[4 B stream_offset + bytes]`, `0x03 BgpAck` `[4 B ack_offset]`, `0x04 ProbePing` `[8 B tx_mono_ns + 8 B seq]`, `0x05 ProbeEcho` `[8 B orig_tx_ns + 8 B rx_seq + 8 B peer_rx_bitmap]`).

#### 4.2 `wg-tcp` (Length-framed WireGuard `Noise_IKpsk2`)

Provides lightweight Curve25519 static-key configuration reusing `Noise_IKpsk2` (`kerlico-blake2s` + `X25519` + `ChaCha20-Poly1305`):

| Offset | Field | Size | Encoding & Notes |
|---|---|---|---|
| `0` | `Length` | `2 B` | Big-endian WireGuard message length **excluding** these `2 B` (`148` for Type 1, `92` for Type 2, `32 + N` for Type 4). |
| `2` | `Type` | `1 B` | `1` (Initiation), `2` (Response), `4` (Transport Data); `reserved[3]` (`3..5`) fixed to `0x000000`. |
| `6` | `WG Body` | `Length - 4` | Standard WireGuard fields (`receiver_index` `4 B LE`, `counter` `8 B LE`, `ChaCha20-Poly1305` ciphertext + `16 B` tag). |

Inside decrypted `Type 4` payloads, the high nibble of byte `0` demultiplexes traffic without extra header bytes on IP packets:
- `byte[0] >> 4 == 4`: raw IPv4 packet (`0 B` inner mux header).
- `byte[0] >> 4 == 6`: raw IPv6 packet (`0 B` inner mux header).
- `byte[0] >> 4 == 0`: link control frame (`0x01 LinkBind`, `0x02 BgpData`, `0x03 BgpAck`, `0x04 ProbePing`, `0x05 ProbeEcho`; `0 B` empty payload remains a valid WireGuard keepalive).

#### 4.3 `plain` (Authenticated zero-AEAD framing for encrypted `via` landings)

Permitted **only** when `links[].via` references a `Landing` (`ServerConfig::parse` rejects `framing: "plain"` on direct TCP links at startup so unencrypted frames never touch a public socket):
- **Handshake (`1 RTT`)**: Mutual `BLAKE3` keyed-MAC (`blake3_hasher_init_keyed` over `32 B` key derived from `psk`) authenticating `client_nonce (32 B)`, `server_nonce (32 B)`, `session_id (16 B)`, `role (1 B)`, and `stream_index (1 B)`. This guarantees that even on the remote server's `127.0.0.1:<port>` loopback socket, an unauthorized proxy user on the same host cannot spoof or hijack a BGP link.
- **Steady-state frame (`3 B` total overhead)**: `Length (2 B BE, payload + 1) | Type (1 B: 0x40 IPv4, 0x60 IPv6, 0x02..0x05 Control) | Payload`. Eliminates redundant inner AEAD encryption when outer `vless` (`REALITY` or `mlkem768x25519plus`) already provides confidentiality and integrity.

### 5. `sdk/kerlico/bgp`: Standard MP-BGP control plane

`BgpEngine` implements a self-contained, single-threaded deterministic event-loop BGP speaker operating over abstract `BgpByteChannel` instances — serving **both** in-band `PeerLink` control channels and optional standard kernel `TCP 179` sockets (for peering with external `FRRouting`, `BIRD2`, `Cilium`, `Calico`, or hardware routers).

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Connect : peer enabled / link control_up
    Connect --> OpenSent : channel ready, send OPEN
    Connect --> Active : dial failed, retry timer
    Active --> OpenSent : inbound channel accepted, send OPEN
    OpenSent --> OpenConfirm : valid OPEN + capabilities matched, send KEEPALIVE
    OpenSent --> Idle : capability mismatch -> NOTIFICATION
    OpenConfirm --> Established : KEEPALIVE received, flush Adj-RIB-Out
    Established --> Established : UPDATE / KEEPALIVE / telemetry AIGP refresh
    Established --> Idle : HoldTimer expired / NOTIFICATION / fastFailoverMs down
```

Implemented BGP RFC feature set:

| Specification | Exact Wire / Capability Behavior |
|---|---|
| `RFC 4271` (BGP-4) | `16 B` `0xFF` Marker + `2 B` BE Length (`19..4096 B`; `RFC 8654` `65535 B` optional) + `1 B` Type (`1 OPEN`, `2 UPDATE`, `3 NOTIFICATION`, `4 KEEPALIVE`). |
| `RFC 5492` & `RFC 4760` (MP-BGP) | `OPEN` Capability Code `1`: `(AFI=1, Res=0, SAFI=1)` IPv4 Unicast and `(AFI=2, Res=0, SAFI=1)` IPv6 Unicast; Path Attributes `14` (`MP_REACH_NLRI`) and `15` (`MP_UNREACH_NLRI`). |
| `RFC 6793` (4-Octet ASN) | `OPEN` Capability Code `65` (`4 B` local ASN); legacy `2 B` `My AS` field set to `AS_TRANS` (`23456`) whenever `asn > 65535`; `4 B` `AS_PATH` segment encoding. |
| `RFC 8950` (BGP Unnumbered) | `OPEN` Capability Code `5` (`Extended Next Hop Encoding`): `(NLRI AFI=1, SAFI=1, NextHop AFI=2)`. Every `PeerLink` deterministically derives an IPv6 link-local address `fe80::...` from the speaker's `routerId` (`fe80::aefe:<router_id_hi>:<router_id_lo>`), advertising both IPv4 and IPv6 prefixes with `16 B` IPv6 link-local Next-Hop (`MP_REACH_NLRI` `NextHopLen = 16`) with zero `/30` or `/31` transit IP allocation. |
| `RFC 7311` (`AIGP` Telemetry Routing) | Optional non-transitive Path Attribute Type `26` (`TLV Type=1, Length=11, uint64_t metric_us`). When `telemetryRouting: true` (default on internal `PeerLink`s), `link_cost_us = ewma_rtt_us + (loss_ppm * lossPenaltyUsPerPpm)`. Dampened updates (re-originated only when cost changes by `>= 20%` and `>= 5,000 us` over a `10 s` hysteresis window) prevent route churn while steering around high-loss direct links automatically. |
| `RFC 4456` (Route Reflection) | Supports both multi-ASN `eBGP` topologies (recommended default: one private ASN per site) and single-ASN `iBGP` topologies via per-neighbor `routeReflectorClient: true`, stamping/checking Path Attributes `9` (`ORIGINATOR_ID`) and `10` (`CLUSTER_LIST`) to prevent iBGP loops without requiring full-mesh peering. |

**Best-path selection order (`Loc-RIB`)**:
1. **Inbound Prefix-List ACL (`allowInPrefixes`)**: Default-deny `0.0.0.0/0` and `::/0` unless explicitly listed in `allowInPrefixes`; reject prefixes overlapping local `tun` interface addresses or failing bogon checks.
2. Highest `LOCAL_PREF` (default `100`; configurable per neighbor `localPref`).
3. Lowest accumulated `AIGP` metric (`RFC 7311`, when present and enabled).
4. Shortest `AS_PATH` length (routes containing local `asn` rejected on ingress).
5. Lowest `ORIGIN` (`IGP = 0 < EGP = 1 < INCOMPLETE = 2`).
6. Lowest `MED` (compared across paths from the same neighbor AS).
7. `eBGP` preferred over `iBGP`.
8. Lowest peer `BGP Identifier` (`routerId`).

**WAN timers**:
- Internal `PeerLink` neighbors default to `keepaliveSec = 3`, `holdTimeSec = 9`, coupled with `PeerLink` `fastFailoverMs = 1500` physical-down notification.
- External `TCP 179` neighbors (`externalNeighbors`) default to standard `keepaliveSec = 60`, `holdTimeSec = 180` (configurable down to `3 / 9`).

### 6. `sdk/kerlico/bgp`: Lock-free LPM FIB, user-space transit, and OS `TUN` sync

```mermaid
flowchart LR
    TUN_RX["OS TUN RX / MemoryTun"] --> PARSE1["ip_stack::trim_and_extract_ips"]
    LINK_RX["PeerLink A RX"] --> PARSE2["trim_and_extract_ips + RPF check"]
    PARSE1 & PARSE2 --> FIB_LK["Atomic FibSnapshot<br/>FlatRadixTrie#lt;32#gt; / FlatRadixTrie#lt;128#gt;"]
    FIB_LK -->|"NextHop = LocalTun"| TUN_TX["OS TUN TX<br/>(Linux raw IP / macOS 2-iovec AF hdr)"]
    FIB_LK -->|"NextHop = PeerLink B<br/>(TTL #gt; 1)"| TRANSIT["Decrement TTL + RFC 1624 checksum<br/>PeerLink B->send_ip_packet()"]
    FIB_LK -->|"TTL #lt;= 1 or unreachable"| ICMP["Inline ICMPv4/v6<br/>Time Exceeded / Dest Unreachable"]
```

1. **Cache-resident `FibSnapshot`**:
   - Built as two flat contiguous index arrays (`std::vector<RadixNode>`) for IPv4 (`32-bit`) and IPv6 (`128-bit`) using 8-bit stride multibit nodes (`< 64 KiB` memory residency for typical enterprise tables of `10..2,000` prefixes, preserving `kerlico`'s `2–4 MiB` process footprint baseline).
   - Published via an atomic epoch counter + immutable `std::shared_ptr<const FibSnapshot>` (`thread_local` epoch-cached pointer on every `TUN` and `PeerLink` reactor thread — zero locks and zero `shared_ptr` refcount churn on steady-state packets).
2. **User-space transit fast path (`PeerLink A -> PeerLink B`)**:
   - On intermediate hub servers (for example `Beijing -> Shanghai -> Tokyo`), transit packets matching `NextHop::Peer(tokyo)` never enter or leave Shanghai's kernel `TUN` device.
   - `FibRouter` checks `TTL > 1` (IPv4) or `Hop Limit > 1` (IPv6), decrements the field in place (updating the IPv4 header checksum incrementally in 3 instructions via `RFC 1624`), computes the 5-tuple flow hash, and dispatches straight to `PeerLink(tokyo)->send_ip_packet(...)`.
   - When `TTL <= 1`, `FibRouter` synthesizes an inline `ICMPv4 Type 11 Code 0` or `ICMPv6 Type 3 Code 0` (`Time Exceeded`) packet sourced from `bgp.routerId` / IPv6 router address back to the ingress `PeerLink`, enabling multi-hop `mtr` and `traceroute` diagnostics across the overlay.
   - Pure transit hubs can set `"tun": { "enabled": false }`, running the entire multi-hop BGP router and cross-border relay completely unprivileged without `/dev/net/tun`.
3. **Cross-platform `TunDevice` and `KernelRouteSync`**:
   - **Linux**: Opens `/dev/net/tun` (`IFF_TUN | IFF_NO_PI`, `O_NONBLOCK`); configures addresses, MTU, and `IFF_UP` via `AF_NETLINK` (`NETLINK_ROUTE`: `RTM_NEWADDR`, `RTM_NEWLINK`). Installs learned `Loc-RIB` prefixes via `RTM_NEWROUTE` (`NLM_F_CREATE | NLM_F_REPLACE`, `rtm_protocol = RTPROT_BGP` (`186`), `rtm_scope = RT_SCOPE_LINK`, `RTA_DST`, `RTA_OIF = tun_ifindex`, omitting `RTA_GATEWAY` so the kernel bypasses ARP/NDP on the Layer-3 `TUN` device). On startup and clean shutdown, sweeps stale `RTPROT_BGP` routes bound to `tun_ifindex`.
   - **macOS**: Opens `PF_SYSTEM` / `SYSPROTO_CONTROL` (`"com.apple.net.utun_control"`); reads and writes packets using a `2-iovec` `::readv` / `::writev` with stack-resident 4-byte network-order `AF_INET` (`2`) / `AF_INET6` (`30`) family prefix (zero buffer shifting). Installs and withdraws kernel routes via `PF_ROUTE` (`RTM_ADD` / `RTM_DELETE` targeting the `utunN` `AF_LINK` interface index).
   - **Unprivileged test backend (`MemoryTunDevice`)**: Injects and captures raw IPv4/IPv6 packets in memory so all CTest unit, sanitizers, multi-hop BGP convergence, failover, and `ABBA` throughput tests run unprivileged on Ubuntu and macOS CI runners.

### 7. Configuration model (`ServerConfig`) and safety rules

`ServerConfig` ([`sdk/kerlico/server/config.hpp`](../../sdk/kerlico/server/config.hpp)) gains two optional top-level sections: `links` (a named map, mirroring `landings`) and `bgp` (an object). Both are validated by `kerlico-server -t -c config.json` (`Server::check_config`) without opening sockets or `TUN` devices.

#### `links.<name>` keys

| Key | Type | Default | Notes |
|---|---|---|---|
| `protocol` | string | required | Module alias registered with `make_link` (for example `"nitrogen"`). |
| `mode` | string | required | `"listen"` or `"dial"`. |
| `listen` / `address` | string | required | Bind IP for `"listen"` (IPv4 or IPv6 literal, `IPV6_V6ONLY` on v6); target host/IP for `"dial"`. |
| `port` | uint16 | required | Must be `!= 0`. |
| `via` | string | `""` | Only valid when `mode == "dial"`: `"landing"` or `"landing:<name>"` (endpoint or ordered `landingPolicy`). |
| `streams` | uint16 | `4` | Number of parallel `Data` TCP streams (`1..16`), in addition to `1` `Control` stream (`mode == "dial"`). |
| `fastFailoverMs` | uint32 | `1500` | Grace window (`0..15000 ms`) for `Control` stream reconnection before notifying BGP link-down. |
| `settings` | object | `{}` | Passed opaque to `ProtocolModule::make_link`: for `nitrogen`, `framing` (`"ipsec-tcp"` \| `"wg-tcp"` \| `"plain"`), `cipher` (`"chacha20-poly1305"` \| `"aes-256-gcm"`), `psk`, `privateKey`, `peerPublicKey`, `rekeySeconds` (`3600`). |

#### `bgp` keys

| Key | Type | Default | Notes |
|---|---|---|---|
| `asn` | uint32 | required | Local 2-byte or 4-byte Autonomous System Number (`1..4294967294`). |
| `routerId` | string | required | IPv4 dotted-quad BGP Identifier (`!= 0.0.0.0`). |
| `tun` | object | `{ "enabled": false }` | `{ "enabled": bool, "name": string, "addresses": [cidr...], "mtu": 1360 }`. |
| `networks` | string[] | `[]` | Local IPv4/IPv6 CIDRs originated into `Loc-RIB` (`ORIGIN = IGP`). |
| `telemetryRouting` | bool | `true` | Enables `RFC 7311` `AIGP` metric advertisement and selection over `PeerLink`s. |
| `listen` | string | `""` | Optional host `IP:port` (for example `"127.0.0.1:179"`) for external standard BGP peers. |
| `neighbors` | array | `[]` | Internal link peers `{ "link": "<name>", "remoteAsn": uint32, "allowInPrefixes": [cidr...], "allowOutPrefixes": [cidr...], "localPref": 100, "routeReflectorClient": false, "keepaliveSec": 3, "holdTimeSec": 9 }`. |
| `externalNeighbors` | array | `[]` | External `TCP 179` BGP peers `{ "address": string, "port": 179, "remoteAsn": uint32, "passive": false, "allowInPrefixes": [cidr...], "allowOutPrefixes": [cidr...], "keepaliveSec": 60, "holdTimeSec": 180 }`. |

**Startup security invariants**:
- `framing: "plain"` without a non-empty `via: "landing..."` fails `ServerConfig::parse` immediately.
- Every BGP neighbor **must** declare `allowInPrefixes` explicitly (an empty list accepts zero routes; `"0.0.0.0/0"` or `"::/0"` is accepted only if literally present in `allowInPrefixes`), preventing accidental default-route or private-subnet hijacking.
- `psk`, `privateKey`, and landing credentials never appear in logs, gRPC API output, or startup/runtime error strings.
- `Stats` records per-link atomic byte counters (`link>>><name>>>>traffic>>>uplink` and `downlink`) using the existing lock-free counter handle pattern.

## Steps

- [ ] **Phase 0: Shared `kerlico-blake2s` and SDK `PeerLink` / `dial_landing_stream` contract** — `kerlico/kerlico`, `kerlico/wireguard` — promote RFC 7693 `BLAKE2s` into `sdk/third_party/blake2s` (`kerlico-blake2s`), switch `kerlico/wireguard` to link `kerlico-blake2s`, extend `sdk/kerlico/module/module.hpp` with optional `make_link` and `PeerLink` / `BgpByteChannel` types, add `Outbound::dial_landing_stream` + `RawTcpStream`, and verify all 8 existing protocols build and pass standalone `ctest`.
- [ ] **Phase 1: Create `kerlico/nitrogen` and implement `ipsec-tcp`, `wg-tcp`, `plain`, and `1+N` reactor pool** — `kerlico/nitrogen` — bootstrap repository per [`docs/standards.md` §1.3](../standards.md#13-protocol-repositories-only) (`AGENTS.md`, `CLAUDE.md`, `README.md`, `LICENSE`, `cmake/KerlicoSdk.cmake`, `docs/design.md`), implement `RFC 8229` `IKETCP` + minimal IKEv2/ESP (`ChaCha20-Poly1305` and `AES-256-GCM`), length-framed WireGuard `Noise_IKpsk2`, `BLAKE3`-authenticated `plain` framing, `1 Control + N Data` flow-hashed striping, `1 Hz` RTT/loss telemetry, and hitless stream healing; pass all 6 standalone gates (`Release`, `leaks`, `ASan+UBSan`, `TSan`, Linux `x86_64` and `aarch64` cross-builds).
- [ ] **Phase 2: Implement `sdk/kerlico/bgp` `FlatRadixTrie` FIB, user-space transit, and `TunDevice` / `KernelRouteSync`** — `kerlico/kerlico` — implement lock-free `FibSnapshot` (`FlatRadixTrie<32>` and `FlatRadixTrie<128>`), user-space transit forwarding with `RFC 1624` TTL decrement and inline `ICMPv4/v6 Time Exceeded`, `MemoryTunDevice`, Linux `/dev/net/tun` + `NETLINK_ROUTE` (`RTPROT_BGP`), and macOS `utun` (`2-iovec` AF header) + `PF_ROUTE`; verify with unit tests under `ASan+UBSan` and `TSan`.
- [ ] **Phase 3: Implement `sdk/kerlico/bgp` MP-BGP speaker (`RFC 4271 / 4760 / 6793 / 8950 / 7311 / 4456`)** — `kerlico/kerlico` — implement wire codec, FSM, `RFC 8950` IPv6 link-local unnumbered Next-Hop, `RFC 7311` `AIGP` telemetry cost dampening, `RFC 4456` Route Reflection, `allowInPrefixes`/`allowOutPrefixes` ACLs, `Loc-RIB -> FibSnapshot -> KernelRouteSync` pipeline, and external `TCP 179` listener/dialer; verify wire interoperability against `BIRD2` / `FRR` BGP test vectors and state-machine chaos tests.
- [ ] **Phase 4: Server assembly, cross-border `vless + reality` 3-node mesh E2E, `2x ABBA` benchmark, and documentation** — `kerlico/kerlico` — wire `links` and `bgp` into `ServerConfig` and `Server`, add `protocols/nitrogen` submodule and `KERLICO_WITH_NITROGEN` in root `CMakeLists.txt`, run 3-node unprivileged E2E tests (`Node A [Beijing] <--ipsec-tcp--> Node B [Shanghai] --via vless+reality(wg-tcp/plain)--> Node C [Tokyo]` including bidirectional L3 routing, `TTL=1` `traceroute`, primary->backup failover, and bulk-load BGP keepalive stability), record `2x ABBA` `1 vs 4` data-stream benchmarks, and update [`docs/architecture.md`](../architecture.md), [`docs/optimization.md`](../optimization.md), and `docs/adr/0002-layered-bgp-and-link-modules.md`.

## Verification

1. **SDK and standalone backwards compatibility (after Phase 0 and Phase 4)**:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error

for p in socks shadowsocks anytls mieru hysteria2 vless wireguard openvpn nitrogen; do
  cmake -S "../$p" -B "build-$p" -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD"
  cmake --build "build-$p" -j8
  ctest --test-dir "build-$p" --output-on-failure --no-tests=error
done
```

2. **Sanitizer, leak, and Linux cross-compilation gates**:

```bash
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE="" \
  -DCMAKE_CXX_FLAGS="-O1 -g -UNDEBUG -fsanitize=address,undefined -fno-omit-frame-pointer"
cmake --build build-asan -j8
ctest --test-dir build-asan --output-on-failure --no-tests=error

cmake -S . -B build-tsan -DCMAKE_BUILD_TYPE="" \
  -DCMAKE_CXX_FLAGS="-O1 -g -UNDEBUG -fsanitize=thread -fno-omit-frame-pointer"
cmake --build build-tsan -j8
ctest --test-dir build-tsan --output-on-failure --no-tests=error
```

- macOS `/usr/bin/leaks --atExit`: `0 leaks` across `kerlico_test_bgp`, `kerlico_test_fib`, `kerlico_test_nitrogen`, and 3-node mesh integration tests, with exact pre/post-`stop()` file descriptor parity.
- Zig Linux `x86_64-linux-gnu.2.28` and `aarch64-linux-gnu.2.28` clean cross-builds of both `kerlico/nitrogen` and assembled `kerlico/kerlico` (exercising Linux `/dev/net/tun` and `NETLINK_ROUTE` compilation paths).

3. **Functional & performance acceptance criteria**:
- **3-node hybrid domestic + cross-border mesh E2E**: `Node A` (`ASN 65001`, `10.1.0.0/16`) connects to `Node B` (`ASN 65002`, `10.2.0.0/16`) via direct `nitrogen` `ipsec-tcp`; `Node B` dials `Node C` (`ASN 65003`, `10.3.0.0/16`) outbound-only `via: "landing:tokyo-vless-reality"` (`Node B` exposes zero public cross-border listeners). Verify BGP `Established` on both hops, bidirectional IPv4/IPv6 packet delivery `10.3.0.10 -> 10.1.0.10` (proving overseas-initiated reverse reachability with preserved source IP), user-space transit at `Node B` with `TTL` decrement and `ICMP Time Exceeded`, and `< 1.5 s` reroute to a backup hub on primary link kill.
- **BGP stability and head-of-line isolation under saturation (`2x ABBA`, `3.0 s` windows, isolated child process)**:
  - Saturating `Data` streams (`1..4`) at `>= 1,000 Mbit/s` keeps `Control` stream (`Stream 0`) `ProbePing` RTT p99 `< 2.0 ms` on loopback and drops `0` BGP `KEEPALIVE`s.
  - Under injected `2%` outer packet delay/stall on one data connection, `4`-stream flow-hashed striping sustains multi-flow aggregate throughput without stalling flows hashed to the unaffected `3` connections, while keeping idle `FibSnapshot` + `BgpEngine` memory overhead `< 512 KiB`.

## Outcome

Pending review and implementation.
