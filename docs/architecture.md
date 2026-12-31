# Kerlico Architecture

This is the project's single overall design document. It describes what the project does, which protocol combinations it supports, and the architecture and key details of each part. All architecture diagrams are written in mermaid. The implementation language is C++20.

> Branch conventions: the earlier Rust implementation is archived in full on branch `archive/rust` (and the even older `archive/unsupported-combinations`). The `old` branch is never consulted. The main branch is a from-scratch C++ rewrite, and this document is authoritative for it.

> **Scope (since 2026-12-18): server only.** Clients (local SOCKS5/HTTP entry points, TUN devices, proxy-upstream entry points) are out of scope for this project. Protocol "client" code exists in exactly one case: as a server **landing** (the server acting as a client of that protocol to dial a remote proxy).

## 1. What the project does

The Kerlico server is a multi-protocol proxy server:

- One process runs multiple inbound nodes at once (same or different protocols, different ports and credentials); each node can have its own routing rules and default exit.
- A unified outbound module does all the dialing.
- Multiple landings (multiple upstream exit nodes) with automatic failover (no load balancing).
- Optional authenticated router-to-router peer links (`links`), Multiprotocol BGP Layer-3 autonomous-system routing (`bgp`) across Tier 1 / Tier 2 / downstream hierarchies (pure user-space transit or a secondary host `TUN` interface without hijacking the host default route), and built-in TUN-bypassing host port forwarding (`forwards`) across the BGP network.
- A gRPC management API (add/remove users, traffic statistics).

### 1.1 Supported protocol combinations (server inbound / landing)

| # | Combination | Notes |
|---|-------------|-------|
| 1 | ss2022 | Shadowsocks 2022 (SIP022: `2022-blake3-aes-128-gcm` / `256-gcm` / `chacha20-poly1305`) |
| 2 | ss / shadowsocks | Classic Shadowsocks AEAD (SIP004: `aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305`, TCP + UDP) |
| 3 | socks5 | Both password and no-auth authentication |
| 4 | vless + tcp + XTLS-Vision + REALITY | tcp/raw transport |
| 5 | vless + xhttp + REALITY | XHTTP (H2) transport |
| 6 | vless + `mlkem768x25519plus` (`VLESS Encryption`) | `security: "none"` (raw TCP or `h2c` XHTTP) or layered inside REALITY; `native`/`xorpub`/`random`, `1rtt`/`0rtt`, optional `xtls-rprx-vision` |
| 7 | AnyTLS + TLS | |
| 8 | AnyTLS + ShadowTLS v1/v2/v3 | |
| 9 | mieru | Interoperates with the official mita/mihomo |
| 10 | hy2 | Hysteria 2 |
| 11 | wg | WireGuard |
| 12 | openvpn + tcp | TCP outer transport only |
| 13 | nitrogen (`PeerLink`) | Authenticated low-entropy polymorphic TCP router-to-router peer links (`PSK` and/or static `X25519` pinning, `AES-256-GCM` / `ChaCha20-Poly1305`, keyed `15-to-17` hybrid low-entropy wire encoding + 1-byte-granularity printable sandwich suffixes, multi-stream striping, optional `5 ms` Cauchy RS FEC + duplication) over direct TCP or an existing `Landing` |

No other combination is supported (the historical implementations are archived in `archive/unsupported-combinations`).

Landings (the server hands the whole stream to a remote proxy) are supported for: VLESS, AnyTLS, SOCKS5, SS2022, SS (AEAD), mieru, Hy2, WireGuard. OpenVPN has no landing capability.

## 2. Overall architecture

### 2.1 Process and module layout

```mermaid
flowchart TB
    subgraph SERVER["kerlico-server process (the only executable)"]
        subgraph NODES["Inbound nodes (multiple, same or different protocols)"]
            N1["Node A vless:443<br/>rules/outbound"]
            N2["Node B socks5:1080<br/>rules/outbound"]
            N3["Node C hy2:8443<br/>rules/outbound"]
        end
        SCHED["Dispatch thread<br/>polls each node for ready streams"]
        OUT["Unified outbound module<br/>sdk/kerlico/outbound"]
        DNS["DNS module<br/>hosts/upstreams/listeners"]
        FAKE["FakeDNS / sniffing"]
        STATS["Stats counters"]
        API["gRPC management API<br/>Users/Stats"]
        subgraph EXITS["Five exits (Exit)"]
            E1["NativeV4/V6"]
            E2["WarpV4/V6"]
            E3["Landing → multi-landing policy"]
        end
        LAND["Landing client pool<br/>vless/anytls/socks/ss2022/mieru/hy2/wg"]
    end
    PEER["Remote proxy client<br/>(any external implementation)"] -->|"Internet: protocol handshake"| NODES
    NODES --> SCHED --> OUT
    SCHED --> FAKE
    FAKE --> OUT
    OUT --> DNS
    OUT --> E1 & E2
    E3 --> LAND --> NET1["Internet<br/>upstream landing nodes"]
    OUT --> STATS
    API --> STATS
```

Key points:

1. **Inbounds never dial**: after authentication a protocol inbound hands off a `Handoff` (node, user, target, byte stream); dialing happens only in the outbound module.
2. **One process, many nodes**: each node has its own listener, credentials, rules and default exit.
3. **Landing is one of the outbound module's exits**: behind the `Landing` exit sit the multi-landing policies and multiple named landing endpoints.

### 2.2 Full lifecycle of a stream (server side)

```mermaid
sequenceDiagram
    participant C as External proxy client
    participant I as Inbound node
    participant S as Dispatch thread
    participant R as Routing (FakeDNS/sniffing/rules)
    participant O as Outbound module
    participant L as Landing policy
    participant T as Target

    C->>I: Protocol handshake + target request
    I->>I: Authenticate, parse target
    I->>S: Handoff(node, user, target, stream)
    S->>R: Take ready stream
    R->>R: Restore FakeDNS address (optional) / sniff hostname
    R->>R: Match node rules in order (domain/full/keyword/regexp/geosite/geoip)
    R->>R: No match → node default exit, then built-in private-network rule
    R-->>O: Exit + DialTarget
    alt Exit = Native/Warp
        O->>T: Dial directly (once, terminate on failure)
    else Exit = Landing
        O->>L: Ordered endpoint list resolved from the policy
        L->>L: Endpoint 1 fails → endpoint 2 … (only before user data is committed)
        L-->>O: Established remote stream
    end
    O->>T: Bidirectional copy, counted
    T-->>C: Return traffic written back via the same node
```

### 2.3 The five exits and default selection

| Node choice | Target | Native connectivity on host | Exit |
|---|---|---|---|
| Manual (any) | Any | Any | The specified exit |
| Default | Has IPv4 | Has v4 | NativeV4 |
| Default | Has IPv4 | No v4 | WarpV4 |
| Default | IPv6 only | Has v6 | NativeV6 |
| Default | IPv6 only | No v6 | WarpV6 |

Once an exit is chosen it is **dialed exactly once**; on failure the stream ends. There is no automatic fallback between exits. `Landing` is used only when a rule or the node explicitly selects it.

```mermaid
flowchart LR
    F["Handoff"] --> P1{"Target is an IP literal?"}
    P1 -->|"No / UDP session"| SN{"Hostname sniffed?"}
    SN -->|"Yes"| RU["rule_host"]
    P1 -->|"Yes"| NR["No rule hostname"]
    SN -->|"No"| NR
    RU & NR --> M{"Match node rules in order"}
    M -->|"Hit"| CH["Rule OutboundChoice"]
    M -->|"Miss"| FB["Node default OutboundChoice"]
    CH & FB --> PV{"Private / local address?"}
    PV -->|"Yes"| NAT["Native, same family"]
    PV -->|"No"| FIN["Exit"]
    FIN --> D{"Exit?"}
    D -->|"NativeV4/V6"| DN["Native dial"]
    D -->|"WarpV4/V6"| DW["WARP tunnel"]
    D -->|"Landing"| DL["Landing policy → named endpoint → failover"]
```

## 3. Multi-landing extension (core new feature)

### 3.1 Configuration model

```json
{
  "landings": {
    "hk-socks-a": { "protocol": "socks", "address": "203.0.113.10", "port": 1080, "settings": { "user": "u", "pass": "p" } },
    "hk-socks-b": { "protocol": "socks", "address": "203.0.113.11", "port": 1080, "settings": { } },
    "us-vless":   { "protocol": "vless", "address": "198.51.100.5", "port": 443, "settings": { "id": "...", "security": "reality", "flow": "xtls-rprx-vision", "serverName": "www.example.com", "publicKey": "...", "shortId": "12ab" } }
  },
  "landingPolicies": {
    "pool-a": { "targets": ["hk-socks-a", "hk-socks-b", "us-vless"] }
  },
  "defaultLandingPolicy": "pool-a"
}
```

Node-level permissions and defaults:

```json
{
  "tag": "node1",
  "protocol": "socks",
  "listen": "0.0.0.0",
  "port": 1080,
  "outbound": "default",
  "landingPolicy": "pool-a",
  "landingAccess": ["pool-a", "hk-socks-b"],
  "rules": [
    { "geosite": ["netflix"], "outbound": "landing:pool-a" },
    { "domain": ["example.com"], "outbound": "landing:hk-socks-b" }
  ]
}
```

Extended values for a rule's `outbound`:

- `default` / `native-v4` / `native-v6` / `warp-v4` / `warp-v6`: unchanged.
- `landing`: uses the node's `landingPolicy`; if unset, the global `defaultLandingPolicy`; if neither exists, the stream fails.
- `landing:<name>`: references a landing policy or a single landing endpoint by name. Names are globally unique (a policy and an endpoint may not share a name).

### 3.2 Resolution and permission model

```mermaid
flowchart TB
    CFG["Config parsing"] --> EP["landings: named endpoint registry<br/>checks: unique names, protocol compiled in, port≠0"]
    CFG --> POL["landingPolicies: named policies<br/>checks: targets non-empty and all exist, no clash with endpoint names"]
    CFG --> DEF["defaultLandingPolicy: global default<br/>check: must point to an existing policy"]
    CFG --> NODE["Per node: landingPolicy / landingAccess"]
    NODE --> CHK1{"Node landingPolicy<br/>set?"}
    CHK1 -->|"No, global default exists"| OK1["Use global default"]
    CHK1 -->|"No, no default"| BARE["Bare landing on this node fails"]
    NODE --> CHK2{"landingAccess set?"}
    CHK2 -->|"Not set"| ALL["All policies and endpoints allowed"]
    CHK2 -->|"Set"| STRICT["Only listed names allowed;<br/>empty list = no landing at all"]
    CHK2 -->|"Invalid name"| REJECT["Startup fails (no silent fallback)"]
    EP & POL --> REG["Registry inside the outbound module<br/>(endpoint → dial function + settings + associated pool)"]
    DEF --> REG
```

Permission boundaries:

1. **The inbound node is the authentication boundary.** Users belong only to a node; adding or removing users via the API affects only that node.
2. **User or protocol settings cannot select a landing.** Only server administrator configuration (node-level fields and rules) can.
3. **Landing credentials never leak**: not into logs, not into the API, not into error messages (errors only say "landing dial failed").
4. **A node may only use the policies/endpoints it is authorized for**; unauthorized names are rejected at startup.
5. **Recursion guard**: a landing client's transport dial may never select any `Landing` (the landing runtime with `landing_allowed=false` is kept and generalized to multiple landings).
6. **The management API only reads traffic and adds/removes users**; it cannot change landings, rules or DNS.

### 3.3 Failover (no load balancing)

```mermaid
flowchart TB
    subgraph POLICY["policy: [e1, e2, e3] (fixed order)"]
        T1["TCP, per connection"] --> L1{"land(e1) succeeds?"}
        L1 -->|"Yes"| C1["report_connect(success)<br/>bind e1, start copying"]
        L1 -->|"No"| L2{"land(e2) succeeds?"}
        L2 -->|"Yes"| C1
        L2 -->|"No"| L3{"land(e3) succeeds?"}
        L3 -->|"Yes"| C1
        L3 -->|"No"| FAIL["All failed<br/>report_connect(failure), stream ends"]
        C1 --> MID["Failure during copy: no switch, no replay<br/>stream ends"]
    end
```

- **TCP**: user data is committed only after `land()` succeeds and `report_connect(success)` has been sent to the inbound; until then each endpoint is tried in order. Once copying starts, a mid-stream failure never triggers a switch.
- **UDP (bridged landings, no shared association)**: a UDP session (keyed by node/user/source/target) is bound to the endpoint of its first successful `land()`; once bound it never switches mid-session. The session resets after 300 seconds idle, and re-selection again follows the fixed order (bad endpoints are not remembered; there are no active health checks).
- **UDP (shared-association landings: SOCKS5/AnyTLS/Hy2/SS2022/mieru/WireGuard)**: the association is attempted in order before the first datagram is committed; once bound it never switches mid-session.
- **Always fixed order**: no round-robin, no weights, no randomization.
- **DNS over landing**: a policy name resolves to its ordered endpoints, and each endpoint gets one DNS exchange attempt.

### 3.4 Statistics

Counter names follow the Xray style:

```text
user>>>email>>>traffic>>>uplink / downlink
inbound>>>node>>>traffic>>>uplink / downlink
outbound>>>exit-name>>>traffic>>>uplink / downlink      (native-v4/native-v6/warp-v4/warp-v6/landing)
outbound>>>landing>>>endpoint>>>name>>>traffic>>>uplink / downlink   (extra breakdown per endpoint name)
```

When a stream is established, `Traffic::bind` fetches 6 atomic counter handles; the data path then accumulates without locks.

## 4. Server component details

### 4.0 Node granularity: one node = one combination of protocol × TCP/UDP × IPv4/IPv6

An inbound node is the smallest deployment unit. A node carries exactly **one** fixed combination:

- **One protocol** (vless / socks5 / ss2022 / …)
- **One transport** (TCP or UDP): TCP and UDP protocols get separate nodes
- **One address family** (listens on IPv4 only or IPv6 only; v6 listeners set `IPV6_V6ONLY`)

To accept both families, or both TCP and UDP for the same protocol, create multiple nodes. Each node has its own port, credentials, rules and default exit; credentials are not reused across nodes. Every "node" below refers to such a single-combination node.

Outbound is not bound by this constraint: one of the five exits is chosen per stream for each node, and the v4/v6 in an `Exit` is the **dial address family**, unrelated to the family the inbound listens on. A stream from a v4 node can perfectly well leave through a v6 exit, and vice versa.

```mermaid
flowchart LR
    subgraph IN["Same server process"]
        direction TB
        A["Node: vless-tcp-v4<br/>listen 0.0.0.0:443"]
        B["Node: vless-tcp-v6<br/>listen [::]:443"]
        C["Node: hy2-udp-v4<br/>listen 0.0.0.0:8443"]
        D["Node: socks-tcp-v4<br/>listen 0.0.0.0:1080"]
    end
    A & B & C & D --> OUT["Unified outbound module<br/>per each node's own rules/default<br/>assigns NativeV4/V6, WARP or Landing freely"]
```

### 4.1 Module diagram

```mermaid
flowchart LR
    subgraph CORE["Server core"]
        SRV["Server"]
        SRV --> ND["Node{tag, protocol, transport,<br/>listen_family, inbound, rules,<br/>outbound, sniff, landing_policy,<br/>landing_access}"]
        SRV --> OB["Outbound"]
        SRV --> ST["Stats"]
        SRV --> DM["dns::Config"]
        SRV --> RT["runtime contexts<br/>(main / landing)"]
    end
    subgraph PROTO["Protocol inbounds (one instance per node)"]
        direction TB
        V["vless"] & A["anytls"] & S["socks"] & M["mieru"] & H["hy2"] & SS["ss2022"] & WG["wireguard"] & OVPN["openvpn"]
    end
    ND -.->|"Accept::accept → Handoff"| PROTO
    PROTO -->|"Handoff"| SCHED["dispatch"]
    SCHED --> OB
    OB --> NATX["Native TCP/UDP"] & WARPX["WARP tunnel"] & LANDX["Multi-landing registry"]
```

### 4.2 Nodes and rules

- A node carries exactly one "protocol × TCP/UDP × v4/v6" combination (see 4.0). To cover more combinations for the same protocol, create more nodes, each with its own port and credentials.
- Rules belong only to nodes and are matched in order. `geosite:`, `geoip:`, `domain:`, `full:`, `keyword:`, `regexp:`, `geoip:!` and `ext:` use the same syntax as Xray.
- The match target is the hostname/IP; URL paths, ports and sources are not matched.
- No match → the node's default `OutboundChoice`. The built-in private-network rule is applied after user rules.
- FakeDNS addresses are restored before rules are evaluated; sniffing only fills in the hostname and never changes the dial IP.

### 4.3 UDP sessions and exit stickiness

```mermaid
flowchart TB
    U["UDP Handoff (node, user, peer, host, port)"] --> K["Session key"]
    K --> T["udp::Table"]
    T --> FST{"First route selection?"}
    FST -->|"Yes"| SEL["Rules/default pick Exit (+ landing endpoint)<br/>shared with concurrent packets via OnceLock"]
    FST -->|"No"| KEEP["Reuse the session's first selection<br/>reset after 300s idle"]
    SEL & KEEP --> DP["Outbound dials per Exit<br/>Native: shared local socket<br/>Landing: shared association"]
```

### 4.4 Standalone DNS module (`sdk/kerlico/dns`)

- DNS is a standalone module, `libkerlico-dns` (`sdk/kerlico/dns`). Every inbound node calls it by default through `Outbound` (a node can also override the `dns` config individually).
- `queryStrategy`: `UseIP` / `UseIPv4` / `UseIPv6`. Exact `hosts` matches take precedence; on a hit no upstream is queried.
- RFC 1035 wire-format engine (EDNS0, CNAME chain following, validation of backward compression pointers, automatic TCP fallback on UDP `TC=1`, TTL cache).
- Each upstream has its own `OutboundChoice` (including ordered failover via `landing` / `landing:<name>`). It can listen on UDP+TCP to serve DNS externally. With FakeDNS enabled, A/AAAA answers are assigned deterministically from the fake pools (`198.18.0.0/15` / `fc00::/18`) and automatically restored before node rules are matched.
- Landings are not resolved locally: when a rule or node selects `Landing`, no local DNS query is made (the target hostname is passed to the remote as-is, except for the WireGuard landing, which resolves it to an IP with the server's DNS). Route selection and dialing for the same stream reuse a single DNS lookup result.

### 4.5 Management API (gRPC over HTTP/2)

Only three methods: `Users/Add`, `Users/Remove`, `Stats/Get`. Hand-written HTTP/2 + HPACK, no TLS; listening on loopback only is recommended. It cannot modify landings, rules, DNS or nodes.

The API owns the accept thread and one worker per active connection. The server stops the API before releasing the nodes and other state used by its callbacks.

```mermaid
flowchart LR
    Wake["Signal the stop pipe"] --> Accept["Join the accept thread"]
    Accept --> Interrupt["Shut down active client sockets"]
    Interrupt --> Join["Join client workers"]
    Join --> Release["Release callback state"]
```

Joining the accept thread prevents new workers from starting. The API serializes socket shutdown with worker close so a recycled descriptor cannot be interrupted by mistake. Shutdown wakes incomplete requests and waits for callbacks already in progress to return. A response in flight may be lost. Startup failure follows the same cleanup path, allowing a retry on the same port.

### 4.6 MP-BGP overlay routing and RFC 9234 peering roles (`sdk/kerlico/bgp`)

`OverlayRouter` coordinates `BgpEngine`, lock-free `FibSnapshot` / `FibRouter`, `TunDevice` (`MemoryTunDevice` when `bgp.tun.enabled` is `false`, `/dev/net/tun` on Linux, `utun` on macOS), and `KernelRouteSync` (`NETLINK_ROUTE` / `PF_ROUTE`), completely separate from proxy node `OutboundChoice` rules.

#### Parallel routed Internet model, `TUN` roles, and ASN planning

The `bgp` subsystem builds a hierarchical Layer-3 autonomous-system network modeled on the public Internet (`Tier 1` settlement-free peers, `Tier 2` transit providers, and downstream `Customer` ASes), not a flat Layer-2 virtual switch or a full-tunnel client VPN. Each autonomous system originates its own IPv4 and/or IPv6 prefixes (`bgp.networks`, typically allocated from `RFC 1918` `10.0.0.0/8`, `172.16.0.0/12`, or `RFC 4193` `fc00::/7`). Inside this BGP network, each node's assigned overlay IP functions like a public IP on a parallel Internet: any attached host can reach any other host directly by `<overlay-ip>:<port>` across multi-hop inter-AS paths selected by BGP (`LOCAL_PREF`, `AS_PATH`, `RFC 7311` `AIGP`, `MED`, and `bgp.maxPaths` HRW `ECMP`).

```mermaid
flowchart LR
    EXT["External Client<br/>Public Internet"] -->|"host port<br/>(forwards)"| EA["Edge AS 65201<br/>10.1.0.1<br/>tun: true or false"]
    EA -->|"customer to provider"| T1A["Domestic Tier 1<br/>AS 65001<br/>tun.enabled: false"]
    T1A <-->|"RFC 9234 peer"| T1B["Overseas Tier 1<br/>AS 65002<br/>tun.enabled: false"]
    T1B -->|"provider to customer"| EB["Edge + Workload AS 65202<br/>10.99.0.1 (kerlico0)<br/>mieru / ss / apps"]
```

Transit routers forward packets across `PeerLink` hops exclusively in user space, while edge autonomous systems attach `kerlico0` (`bgp.tun.enabled: true`) as a secondary interface alongside the host's primary NIC (`eth0`) so local applications and `kerlico-server` inbound nodes can bind or dial `<overlay-ip>:<port>` directly without touching the host's public default route.

- **Secondary interface (`kerlico0`) vs host underlay (`eth0`)**: enabling `bgp.tun.enabled` never hijacks `0.0.0.0/0` or `::/0`. The host's physical interface continues carrying SSH, normal public Internet traffic, and `PeerLink` underlay connections. `KernelRouteSync` installs kernel routes toward `kerlico0` only for prefixes authorized by `allowInPrefixes` and learned over BGP, while pinning underlay peer, `p2pAssist`, and `mappedEndpoints` host routes to the physical gateway.
- **Node roles and `bgp.tun.enabled` selection**:

| Node role | `bgp.tun.enabled` | Data-plane path and host requirements |
|---|---|---|
| Pure backbone / transit router (`Tier 1` / `Tier 2` transit AS) | `false` | Forwards transit packets solely in user space (`PeerLink` <-> `FibRouter` <-> `PeerLink`). Opens no `/dev/net/tun` descriptor, writes no kernel routes, and bypasses host firewall chains. |
| Port-forward entry router (`forwards` only) | `false` (or `true`) | `PortForwardManager` + `OverlayForwardClientTun` (`UserSpaceStack`) inject and consume tracked TCP/UDP flows directly in `FibRouter` without an OS `TUN` on the entry host (sourcing packets from `bgp.tun.addresses` or `bgp.routerId` inside `bgp.networks`). |
| Overlay host or combined AS + workload server | `true` | Allocates `kerlico0` (`utun` on macOS) with the AS's overlay IP(s). Transit traffic for downstream ASes still stays in user space (`FibRouter` -> `PeerLink`) without crossing `kerlico0`; packets addressed to this host's own overlay IP enter `kerlico0` so local services (including `mieru`, `ss2022`, `vless` inbound `nodes` in the same `kerlico-server` process, SSH, or databases) communicate directly via `<overlay-ip>:<port>`. |

- **Autonomous System Number (`bgp.asn`) allocation**: `kerlico-bgp` implements 4-octet ASNs (`RFC 6793`, `1..4294967295`). Deployments allocate ASNs internally from IETF private ranges — `64512..65534` (2-octet) or `4200000000..4294967294` (4-octet) — without external registry registration.
  - **One private ASN per router or administrative domain (eBGP-first, recommended)**: assigning distinct private ASNs across tiers (for example `65001..65009` or `420001xxxx` for `Tier 1` peers, `65100..65199` or `420002xxxx` for `Tier 2` transit providers, and `65200+` or `420003xxxx` for downstream/workload ASes) activates `AS_PATH` loop detection, hop-count tie-breaking, and `RFC 9234` valley-free role enforcement (`provider`, `customer`, `peer`) out of the box without iBGP split-horizon reflection.
  - **Shared ASN within one domain (iBGP)**: multiple routers belonging to the same operator tier may also share one `bgp.asn`, exchanging routes over iBGP directly or through a route reflector (`routeReflectorClient: true`).

```mermaid
flowchart LR
    UP["Upstream Provider<br/>localRole: customer (LP 50)"] -->|"OPEN Cap 9 +<br/>OTC stamped"| ENG["BgpEngine<br/>RFC 4271 / 4760 / 8950 /<br/>7311 / 4456 / 9234"]
    LAT["Lateral Peer / RS<br/>localRole: peer / rs-client (LP 100)"] <-->|"OPEN Cap 9 +<br/>OTC gated"| ENG
    DOWN["Downstream Customer / RS-Client<br/>localRole: provider / rs (LP 150)"] <-->|"OPEN Cap 9 +<br/>full table downward"| ENG
    ENG -->|"immutable publish"| FIB["FibSnapshot + FibRouter"]
    ENG -->|"owned routes +<br/>underlay bypass"| KRS["KernelRouteSync"]
```

- **Standards and capabilities**: `RFC 4271` (BGP-4), `RFC 4760` (MP-BGP IPv4/IPv6 unicast), `RFC 5492` (Capabilities), `RFC 6793` (4-octet ASNs and `AS4_PATH`), `RFC 8950` + Capability `71` (unnumbered `fe80::aefe:HHHH:LLLL` link-local next hops for both IPv4 and IPv6), `RFC 8654` (64 KiB extended messages), `RFC 7606` (revised `UPDATE` error handling), `RFC 4456` (route reflection), `RFC 7311` (AIGP with smoothed data-plane RTT hysteresis), `RFC 7911` (`ADD-PATH` Capability `69` and 4-octet `Path Identifier` extended NLRIs), `RFC 1997` (`NO_EXPORT`, `NO_ADVERTISE`, `NO_EXPORT_SUBCONFED`), `RFC 3765` (`NOPEER`), `RFC 8092` (12-octet Large Communities), and `RFC 9234` (BGP Roles and `OTC`).
- **Multi-peer HRW ECMP and RFC 7911 ADD-PATH**: `bgp.maxPaths` (`1..64`, default `1`) installs up to `maxPaths` equal-cost distinct `PeerLink` legs per prefix into `FibSnapshot`. `FibRouter` distributes IPv4/IPv6 flows across live (`data_ready`) legs via 64-bit Highest-Random-Weight (Rendezvous) hashing (preferring uncongested `!congested` legs when backpressure occurs, preserving fragment consistency, and skipping failed legs hitlessly), while `strictRpf` accepts return traffic arriving on any active ECMP leg (`RFC 3704 §2.2`). Each neighbor may enable `addPath` (`"none"`, `"receive"`, `"send"`, or `"both"`) and `addPathMax` (`1..64`, default `4`) so Route Reflectors and multi-path speakers advertise multiple ranked paths with locally allocated `Path Identifier`s.
- **Opt-in `5 ms` hitless peer-link reliability (`links.<name>.reliability`)**: peer links may enable `reliability` (`mode`: `"adaptive"` default, `"fec"`, `"duplicate"`, or `"off"`, `windowMs`: `1..50` default `5`, `flushMs`: `1..25` default `2`, `jitterBufferMs`: `0..20` default `0`, `dataShards`: `2..16` default `4`, `parityShards`: `1..4` default `1`, `smallPacketBytes`: `0..1500` default `256`, `stripeLandings`: default `true`). Nitrogen transmits systematic data shards with `0 us` sender hold while computing SIMD `GF(2^8)` Cauchy Reed-Solomon parity shards, duplicates small interactive packets `1+1` across carrier-diverse slots, stripes slots and fails `slot = 0` over across `via` landing policy endpoints, rescues unsent queued packets on slot teardown, and reconstructs stalled or dropped packets inside a bounded `windowMs` (`5 ms`) playout and `65,536`-packet deduplication ring.
- **Programmable `routeMaps` (`importPolicy` and `exportPolicy`)**: `bgp.routeMaps` defines named ordered rule arrays referenced by name (or specified inline) on `importPolicy` and `exportPolicy`. Clauses match `prefixes`, `communities` / `anyCommunities`, `largeCommunities` / `anyLargeCommunities`, `asPathContains`, `firstAs`, `minAsPathLength` / `maxAsPathLength`, `origin`, and `hasOtc`, and apply `permit` / `deny` (with optional `continue: true` multi-stage evaluation and implicit end-of-map `deny`) plus `setLocalPref`, `setMed` / `clearMed` (emitting `MED` on eBGP when explicitly set), `setOrigin`, `prependCount` (`remoteAsn` on import, `localAsn` on export) / `prependAsns`, standard and large community `clear`/`set`/`add`/`remove`, and `addAigpUs`.
- **Built-in TUN-bypassing BGP port forwarding (`forwards`)**:
  - Any BGP router can forward local host ports to a remote device's BGP internal IP across multi-hop BGP via top-level `"forwards"` (`tag`, `listen`, `ports` accepting a single port, an array of ports, or `"start-end"` contiguous ranges up to `16,384` bound sockets, `transport` `"tcp"` / `"udp"` / `"both"`, `target`, optional `targetPort` and `targetPortMode` `"offset"` / `"fixed"`). The remote target device needs no port-forward or special exit configuration — packets arrive at its standard BGP `TUN` interface and host IP stack like any routed BGP packet.
  - `PortForwardManager` raises soft `RLIMIT_NOFILE` automatically, multiplexes all bound TCP and UDP descriptors on one `kqueue` / `epoll` reactor, adopts accepted TCP sockets directly onto `IpStackRelayReactor`, and delivers return UDP datagrams via `TunnelStream::set_datagram_sink` with zero per-session threads. On the entry router, `OverlayRouter` injects and intercepts tracked port-forward 5-tuples (`UserSpaceStack::consume_if_tracked`) directly in `FibRouter`, bypassing `read`/`write` syscalls through `kerlico0` `TUN` while driving `8 MiB` RFC 7323 window scaling (`WS = 7`) and RFC 2018 SACK + `3x DupACK` fast retransmit.
- **Host firewall (`ufw`) coexistence and TUN naming**: when `bgp.tun.enabled` is `false`, transit packets stay entirely inside user space (`FibRouter` <-> `PeerLink`) and do not traverse host `ufw` `INPUT`/`FORWARD` chains. When `bgp.tun.enabled` is `true` on Linux and `bgp.tun.name` is omitted, `create_os_tun` allocates deterministic `kerlico%d` (`kerlico0`) rather than generic `tun%d` so operators can grant overlay private-LAN trust explicitly (`ufw allow in on kerlico0` and, if forwarding host-routed traffic, `ufw route allow in on kerlico0`) without Kerlico mutating host firewall rules.
- **Opt-in upstream-assisted dual-stack IPv6 / NAT1 / DDNS P2P hole punching (`sdk/kerlico/outbound/p2p_assist.*`)**: disabled by default. Public servers may enable top-level `p2pAssist` (`enabled: true`, `listen` including dual-stack `"::"` with `dualStack: true` setting `IPV6_V6ONLY = 0` on one port, `port`, `0600` 32-byte Base64 `secretFile`), running `P2pAssistServer` to authenticate peers with `HMAC-SHA256` + replay window checks, unwrap `::ffff:a.b.c.d` IPv4-mapped peers, observe NAT-mapped external `(IP, port)` endpoints, and pair `dial`/`listen` waiters sharing a 16-byte `rendezvousId` while exchanging up to 8 IPv6/IPv4 endpoints and 4 `mappedEndpoints` `"host:port"` entries. Peers may attach an optional `p2p` block on `links.<name>` (`assistAddress`, `assistPort`, `secretFile`, `rendezvousId` or inherited `settings.linkId`, optional `enableIpv6`, `bindAddress`/`bindPort`, `bindAddressV6`/`bindPortV6`, `mappedEndpoints` for dynamic DDNS hostnames or static port-forwards, `punchTimeoutMs`, `maxFailures`/`cooldownMs`, and `directFallback`). `P2pPunchCoordinator` binds shared local IPv4 and IPv6 TCP ports (`SO_REUSEADDR` + `SO_REUSEPORT`, `IPV6_V6ONLY = 1` on peer sockets), discovers local Global Unicast (`2000::/3`) and ULA (`fc00::/7`) IPv6 + LAN IPv4 addresses via RFC 6724 UDP route-source probing and `getifaddrs()` (excluding `fe80::/10`, FakeDNS pools, and configured `bgp.tun.addresses` so even an IPv4-only `p2pAssist` broker can coordinate native IPv6 stateful-firewall hole punching), resolves peer DDNS `mappedEndpoints` (`AAAA` + `A`) with automatic DNS cache invalidation on failure, races passive `accept()` and simultaneous-open `connect()` probes with a 40ms Happy-Eyeballs IPv6 preference and 22-byte `HMAC-SHA256` tie-breaker greeting, and automatically protects `assistAddress`, `mappedEndpoints`, and the active hole-punched peer underlay IP in `KernelRouteSync`.
- **RFC 9234 peering roles and valley-free enforcement**: each eBGP neighbor (`bgp.neighbors` or `bgp.externalNeighbors`, `remoteAsn != bgp.asn`) may set `localRole` to `"provider"`, `"rs"`, `"rs-client"`, `"customer"`, or `"peer"`, plus optional `strictRole` (default `false`).
  - `OPEN` Capability `9` verifies reciprocal pairs (`provider <-> customer`, `rs <-> rs-client`, `peer <-> peer`), rejecting mismatched or conflicting duplicate roles (and missing peer capabilities when `strictRole` is `true`) with `OPEN Message Error` subcode `11` (`Role Mismatch`).
  - On ingress, routes carrying `OTC` (Attribute `35`) from a `Customer` or `RS-Client` — or from a `Peer` with `OTC != remoteAsn` — are rejected as route leaks; routes arriving without `OTC` from a `Provider`, `Peer`, or `RS` are stamped with `OTC = remoteAsn`. Malformed `OTC` attributes (`length != 4` or invalid flags) trigger `RFC 7606` treat-as-withdraw.
  - On egress, routes carrying `OTC` are never propagated to a `Provider`, `Peer`, or `RS`; routes advertised without `OTC` to a `Customer`, `Peer`, or `RS-Client` are stamped with `OTC = bgp.asn`. `OTC` is preserved unchanged across iBGP and route reflection.
  - When `localPref` is omitted on a role-configured eBGP session, Gao-Rexford defaults apply automatically: `150` from `Customer` / `RS-Client` (`localRole` `"provider"` / `"rs"`), `100` from `Peer` / `RS` (`"peer"` / `"rs-client"`), and `50` from `Provider` (`"customer"`). Explicit `localPref` overrides the default.

## 5. C++ project structure (server only)

The project is one main repository (`github.com/kerlico/kerlico`) plus one repository per protocol. The main repository holds the SDK (`sdk/`), the integration tests (`tests/`) and the docs. Each `protocols/<name>` directory is a git submodule pointing at `github.com/kerlico/<name>`.

```mermaid
flowchart TB
    subgraph MAIN["kerlico/kerlico"]
        subgraph SDK["sdk/"]
            CORE["kerlico/core<br/>kerlico-core"]
            DNS["kerlico/dns<br/>kerlico-dns"]
            OUT["kerlico/outbound<br/>kerlico-outbound"]
            IPS["kerlico/ip_stack<br/>kerlico-ipstack"]
            MOD["kerlico/module<br/>kerlico-module<br/>ProtocolModule + ModuleRegistry"]
            BGP["kerlico/bgp<br/>kerlico-bgp<br/>MP-BGP + FibRouter + TUN"]
            SRV["kerlico/server<br/>kerlico-server<br/>config / gRPC API / Server"]
            APP["kerlico/app/main.cpp"]
            CM["cmake/<br/>Kerlico.cmake / KerlicoSdk.cmake"]
        end
        GEN["generated kerlico-modules<br/>builtin_modules()"]
        BIN["kerlico-server-bin<br/>output: kerlico-server"]
        IT["tests/<br/>server + api + mesh integration"]
    end
    subgraph PROTOS["protocols/* (submodules, one repo each)"]
        P["socks / shadowsocks / anytls / mieru /<br/>hysteria2 / vless / wireguard / openvpn / nitrogen"]
    end
    DNS --> CORE
    OUT --> CORE & DNS
    IPS --> OUT
    MOD --> OUT
    BGP --> MOD & IPS
    SRV --> MOD & BGP
    P -->|"links"| MOD
    P -.->|"kerlico_add_protocol()"| GEN
    GEN --> MOD
    BIN --> SRV & GEN
    BIN --> APP
    IT --> SRV & GEN
```

The executable and the integration tests both link the server library and generated registry. The server reaches protocols through the module contract. No SDK header names a protocol.

### 5.1 The SDK (`sdk/`)

| Path | Target | Contents |
|---|---|---|
| `sdk/kerlico/core` | `kerlico-core` | domain types (`Destination`, `Exit`, `OutboundChoice`, `Settings`), socket tuning, `AlignedRawBuf` / flat containers, `parallel_crypto.hpp` |
| `sdk/kerlico/dns` | `kerlico-dns` | standalone DNS: hosts, RFC 1035 upstreams, TTL cache, FakeDNS, UDP/TCP listeners |
| `sdk/kerlico/outbound` | `kerlico-outbound` | the only dialer: rules, exits, landings + failover, sniffing, stats, opt-in P2P hole-punch broker & coordinator (`p2p_assist.*`) |
| `sdk/kerlico/ip_stack` | `kerlico-ipstack` | user-space IPv4/IPv6 TCP/UDP stack (`8 MiB` `WS=7`, RFC 2018 `SACK` fast retransmit; wireguard, openvpn, BGP `forwards`) |
| `sdk/kerlico/module` | `kerlico-module` | `ProtocolModule`, `InboundSpec`, `LandingSpec`, `LinkSpec` (`dial` / `accept`), `PeerLink`, `BgpByteChannel`, `InboundNode`, `ModuleRegistry`, `modjson::` helpers |
| `sdk/kerlico/bgp` | `kerlico-bgp` | protocol-agnostic MP-BGP speaker (`RFC 4271`, `4760`, `6793`, `8950`, `8654`, `7606`, `4456`, `7311`, `7911`, `8092`, `9234`, `1997`, `3765`, `route-map`), lock-free HRW ECMP `FibSnapshot` / `FibRouter`, `TunDevice` (`MemoryTunDevice`, `/dev/net/tun` `kerlico%d`, `utun`), `KernelRouteSync` |
| `sdk/kerlico/server` | `kerlico-server` | `ServerConfig`, `PortForwardManager`, gRPC API, `Server` (protocol-agnostic) |
| `sdk/kerlico/app/main.cpp` | — | the `main()` every server binary uses |
| `sdk/third_party` | `kerlico-crypto`, `kerlico-ssl`, `kerlico-json`, `kerlico-blake3`, `kerlico-lshpack` | BoringSSL, nlohmann JSON, BLAKE3, ls-hpack |
| `sdk/cmake` | — | `KerlicoDefaults.cmake`, `Kerlico.cmake` (helpers), `KerlicoSdk.cmake` (SDK locator for protocol repos), `BuildBoringSSL.cmake` |

Headers are included root-relative: `#include "kerlico/outbound/outbound.hpp"`.

#### Borrowed IP packets

`ip_stack::trim_and_extract_ips` accepts a read-only span over a decrypted packet. It checks the IPv4 header and total lengths or the IPv6 fixed header and payload length before extracting the addresses. Success shortens the view to the declared packet length. Failure leaves the view and both addresses unchanged. The vector overload uses the same checks and resizes its own storage on success.

The caller owns the bytes and must keep them valid through inspection and delivery. Inbound nodes still check the source address against the authenticated peer before handing the trimmed packet to `UserSpaceStack::receive_ip_packet`.

#### Native tunnel flows

```mermaid
flowchart LR
    In["Validated IP packet"] --> Stack["Per-peer TCP or UDP flow"]
    Stack --> Route["Outbound selects the route and dials"]
    Route -->|"Native socket accepted"| Shard["Shared kqueue or epoll worker"]
    Route -->|"Landing or declined adoption"| Stream["Blocking tunnel stream"]
    Shard -->|"Window-limited TCP or up to 32 UDP replies"| Send["Carrier send callback"]
    Stream --> Send
    Stack -->|"Nonblocking uplink"| Target["Adopted target socket"]
    Target --> Shard
```

All adopted flows on one stack share a worker chosen from up to four lazily created shards. The stack retains the shard until shutdown. The dial worker may return and call `finish_downlink()` immediately after handoff. This call has no effect on an adopted stream. Only target EOF triggers a downlink FIN. An inner FIN defers `SHUT_WR` until every queued byte has been sent. Error and timeout paths abort the flow.

Peer removal and stack shutdown wait for the shard to revoke the descriptors and complete outstanding callbacks. The carrier must remain available until this barrier returns. If a carrier callback calls `close_all()`, the callback retires the flows on its own shard. The owner retains the shard until an external close or stack destruction can join the worker. The stack must outlive its callbacks. A UDP sender observes the initialized descriptor before the adoption flag and pins the descriptor during a nonblocking send. A retiring worker unpublishes the descriptor before waiting for the last sender.

#### Listener lifetime

`kerlico/core/listener.hpp` provides `StopPipe`, `prepare_listener` and `accept_client`. Each owner opens one pipe before starting its waiters. The owner retains the sockets and controls thread creation and cleanup.

```mermaid
sequenceDiagram
    participant Owner
    participant Pipe as StopPipe
    participant Loops as TCP and UDP loops
    participant Clients as TCP workers
    Owner->>Pipe: signal once
    Pipe-->>Loops: Persistent readability wakes every waiter
    Loops-->>Owner: Join acceptors
    Owner->>Clients: Shut down registered client sockets
    Clients-->>Owner: Release sockets and report completion
    Loops-->>Owner: Join remaining loops before releasing sockets
    Owner->>Pipe: Reset after all waiters have exited
```

The signal stays readable because no waiter consumes the byte. A loop can finish work that was already in progress when the signal arrived. Stop accepting before draining clients so a late registration cannot outlive the owner. The DNS listener also waits for synchronous upstream exchanges to return before releasing its resolver.

### 5.2 Protocol repositories (`protocols/<name>`)

| Directory | Repository | Config aliases | Landing | Private third-party |
|---|---|---|---|---|
| `protocols/socks` | `kerlico/socks` | `socks`, `socks5` | yes | — |
| `protocols/shadowsocks` | `kerlico/shadowsocks` | `ss2022`, `ss`, `shadowsocks` | yes | — (uses SDK BLAKE3) |
| `protocols/anytls` | `kerlico/anytls` | `anytls` | yes | — |
| `protocols/mieru` | `kerlico/mieru` | `mieru` | yes | — |
| `protocols/hysteria2` | `kerlico/hysteria2` | `hy2`, `hysteria2` | yes | lsquic |
| `protocols/vless` | `kerlico/vless` | `vless` | yes | — (uses SDK BLAKE3, ls-hpack) |
| `protocols/wireguard` | `kerlico/wireguard` | `wg`, `wireguard` | yes | — (uses `kerlico-ipstack`) |
| `protocols/openvpn` | `kerlico/openvpn` | `openvpn` | no | — (uses `kerlico-ipstack`) |
| `protocols/nitrogen` | `kerlico/nitrogen` | `nitrogen` (`links` only) | no | — |

The [repository standard](standards.md#13-protocol-repositories-only) defines the protocol layout. Each repository supplies its own module, tests, example configuration and design document.

### 5.3 The module contract

```mermaid
sequenceDiagram
    participant M as main()
    participant S as Server
    participant R as ModuleRegistry
    participant P as protocol module.cpp
    participant O as Outbound
    M->>S: run(config_text)
    S->>S: ServerConfig::parse
    S->>R: Check all aliases and required roles
    R-->>S: Reject unsupported roles before any factory runs
    loop every landing endpoint
        S->>R: find(endpoint.protocol)
        R-->>S: ProtocolModule
        S->>P: make_landing(LandingSpec)
        P-->>S: LandFn
        S->>O: add_landing_endpoint
    end
    loop every inbound node
        S->>R: find(node.protocol)
        S->>P: make_inbound(InboundSpec, Outbound, Stats)
        P-->>S: InboundNode (+ UserOps)
    end
```

- `Server::check_config` runs the shared parser, validates `links` (`validate_link`) and `bgp` policies, and checks the registry without calling runtime inbound, landing or link factories. Both `--check` and `Server::run` use it.
- The server uses one entry point per protocol: `const kerlico::ProtocolModule& kerlico::modules::<name>()`. Its `src/module.cpp` turns node, landing or link JSON into the protocol's own objects; nothing else in the repository is called by the server.
- `kerlico_add_protocol(NAME <name> TARGET <target>)` records the module. `kerlico_add_module_registry()` generates `builtin_modules()` over every recorded module, so adding a protocol never edits server code.
- An unknown inbound alias fails startup with `protocol not compiled: <alias>`. An unknown landing alias fails with `landing protocol not compiled: <alias>`. An unknown link alias fails with `link protocol not compiled: <alias>`.

### 5.4 Builds

```mermaid
flowchart LR
    subgraph FULL["main repo build"]
        A1["CMakeLists.txt"] --> A2["add_subdirectory(sdk)"]
        A1 --> A3["add_subdirectory(protocols/*)"]
        A3 --> A4["kerlico_add_module_registry()"]
        A4 --> A5["kerlico-server<br/>enabled modules"]
    end
    subgraph SOLO["protocol repo build"]
        B1["CMakeLists.txt<br/>PROJECT_IS_TOP_LEVEL"] --> B2["cmake/KerlicoSdk.cmake<br/>KERLICO_SDK_DIR or FetchContent"]
        B2 --> B3["add_subdirectory(sdk)"]
        B1 --> B4["kerlico_add_module_registry()"]
        B4 --> B5["kerlico-#lt;name#gt;-server<br/>one module"]
    end
```

The root `CMakeLists.txt` adds the SDK once and visits the enabled submodules in `KERLICO_PROTOCOLS` order. Git records the commit for each `protocols/<name>` path. Run `git submodule update --init --recursive` after switching revisions. An enabled module needs a populated checkout. Disable one with `-DKERLICO_WITH_<NAME>=OFF`. The API integration test needs SOCKS. The server integration test also needs Shadowsocks.

The main project and executable share the version in `sdk/cmake/KerlicoVersion.cmake`. The standalone build may set `KERLICO_SERVER_VERSION` to its own three-part numeric release version. The build helper passes the version only to the executable target.

A standalone build produces `kerlico-<name>-server` using the same entry point and config format. `cmake/KerlicoSdk.cmake` first checks `KERLICO_SDK_DIR` for a local checkout or its `sdk/` directory. Use this option for unmerged SDK changes. Otherwise `FetchContent` shallow-clones `KERLICO_SDK_GIT_URL` (default `https://github.com/kerlico/kerlico.git`) at `KERLICO_SDK_REF` (default `main`) without submodules. The selected branch or tag must contain `sdk/`.

### 5.5 General

- Module boundaries: protocol inbounds never dial, there is one outbound, and landing clients are only used by the server.
- No client: no local SOCKS5/HTTP front end, no TUN entry point, no `kerlico-client` executable. Clients are any external implementation (official mita, Xray, sing-box, …).
- TLS/crypto: BoringSSL (built once per build tree at configure time, imported target); BLAKE2s (WireGuard) is implemented in-house per RFC 7693; lsquic (MIT) is the QUIC/HTTP3 stack for hy2.

## 6. Current implementation status and data-plane optimization

```mermaid
flowchart LR
    P1["Stage 1: core skeleton and standalone DNS<br/>libkerlico-core / libkerlico-dns /<br/>libkerlico-outbound"] --> P2["Stage 2: protocol modules<br/>generated registry and gRPC API"]
    P2 --> P3["Stage 3: multi-host overseas cross-implementation interop<br/>Xray / sing-box / Hysteria2 /<br/>ss-rust / mita / WG / OpenVPN"]
    P3 --> P4["Stage 4: data-plane performance optimization for all protocols<br/>Linux splice zero-copy / zero-allocation AEAD /<br/>recvmmsg batching / ring buffers"]
```

The full build includes the combinations in §1.1, VLESS `CommandMux (0x03 / XUDP)`, standalone DNS with FakeDNS and UDP/TCP listeners, sniffing and the gRPC management API. The [split plan](plans/2026-12-24-protocol-repository-split.md) tracks build verification.

### 6.1 Protocol fidelity and data-plane performance architecture

For every protocol combination, **the wire format, handshake and credential semantics follow the official implementation, while the internal data plane is deeply optimized for high throughput and low CPU/memory usage** (the cross-protocol low-level algorithms, zero-copy pipelines, C++20 micro-architecture techniques and the kernel `io_uring`/GSO/GRO optimization methodology are covered in [`docs/optimization.md`](optimization.md)):

| Protocol | Authoritative wire-format reference | Key data-plane optimizations |
|---|---|---|
| ss2022 / ss | Shadowsocks 2022 (SIP022) and classic AEAD (SIP004) specs / shadowsocks-rust | Four-shard `SsRelayReactor` (`kqueue` on macOS/BSD, `epoll` on Linux) adopting native TCP and UDP descriptors from `Outbound::dial_native` via `try_adopt_native_tcp_fd` / `try_adopt_native_udp_fd` (zero per-stream or per-target relay threads; bounded 24-worker `HandshakeWorkerPool` with `1 MiB` stacks for handshakes and non-adopted dials). Adopted TCP downlink reads directly behind framing gaps (`65,535 B` `::recv` for SIP022, 4-slot `16,383 B` `::readv` for classic AEAD) and seals in place into a single `::send`; adopted TCP uplink opens up to 32 frames in place inside `AlignedRawBuf` and flushes via `::writev` with lazy `256 KiB / 64 KiB` `ContiguousByteRing` backpressure; non-adopted streams coalesce multi-chunk writes into `128 KiB` batches. UDP drains up to `4 x 64` datagrams per poll wakeup (`recvmmsg` on Linux, `MSG_DONTWAIT` loop on BSD) against an epoch-cached `AccountSnapshot` (`FlatHashMap` EIH lookup + 256-slot peer user hint), routes via two-way MRU caches and inline `22 B` wire `SOCKS5_ADDR` keys (`UdpTargetWireKey`), writes uplink inline via nonblocking `::send(target_fd)`, and receives downlink directly behind a pre-encoded `SOCKS5_ADDR` header (`kqueue` `ev.data` suppresses trailing `EAGAIN` `recv` calls) using a lock-free IPv4 `CompactPeerAddr`. Uses BLAKE3 SIMD context templates, register-resident `SHA1_Transform` `HKDF-SHA1` (`PRK` midstate reuse), a thread-private `16 KiB` SIMD ChaCha20 CSPRNG pool, a two-generation keyed flat `SaltReplayFilter` (`9 B/slot`, two-tier `2,048 -> 131,072` growth), a capacity-driven ping-pong `ClassicSaltBloomFilter` for classic TCP, silent drain on classic TCP failure, coalesced first classic landing packet (50ms server-first fallback), 300s bidirectional idle reclaim, and `reply_salt != request_salt` anti-reflection |
| socks5 | RFC 1928 / RFC 1929 | `InboundStream` exposes the underlying fd so Linux uses a kernel `splice()` zero-copy pipe; zero-copy UDP encapsulation with a two-segment `iovec` `sendmsg`, same-source-IP check against the control connection, 15s handshake timeout, 300s bidirectional idle reclaim for UDP ASSOCIATE, and the relay fd is closed only after the receive thread has exited |
| vless | Xray-core (VLESS / XUDP / REALITY / `mlkem768x25519plus` / Vision / XHTTP) | Inline `EVP_AEAD_CTX` TLS 1.3 record engine with zero heap indirection (little-endian `bswap64` nonces; in-place zero-copy encryption/decryption with `EVP_AEAD_CTX_seal_scatter` / `sealv` / `open_gather`; batched sequence-number claiming via `claim_{write,read}_sequences` unlocks lock-free multi-core parallel AEAD on `ParallelCryptoPool`). `VLESS Encryption` (`mlkem768x25519plus`, `src/vless_enc.{hpp,cpp}`) uses raw-context BLAKE3 KDF (`blake3_hasher_init_derive_key_raw` with prototype-cached `"VLESS"` hasher), pre-expanded static ML-KEM-768 / X25519 keys and `AES-256-CTR` relay keys, a 16-shard cache-line-aligned 0-RTT ticket & `nfsKey` replay cache (zero background threads, FIFO `1024/shard`, inline 8-slot replay set spilling to `FlatHashMap` capped at `4096`), inline `EVP_AEAD_CTX` (`AES-256-GCM` / `ChaCha20-Poly1305`, `21 B` overhead, lock-free `*_at_seq` batching), 64 B block-buffered `HeaderCtr` (`xor_5_fast`), and 3-mode Vision `kCommandDirect` (`RawSocket` -> `SOCKHASH`/`splice()`, `XorHeadersOnly` -> stays on reactor with header-only XOR, `KeepOuter` -> retains outer REALITY). Non-zeroing `AlignedRawBuf` send/receive buffers (REALITY grows them on demand from `32 KiB -> 256 KiB` on both sides; when the tail cannot fit a maximum-size record only the partial frame is moved forward, the buffer is never grown just to retain an already-consumed prefix, and the handshake buffer is released as soon as the handshake completes) and single blocking reads with `SO_RCVTIMEO`; after Vision `kCommandEnd` the plaintext view decrypted in place is consumed directly. A threadless `VlessRelayReactor` with `4..16` adaptive shards (macOS `kqueue`; on Linux a zero-dependency true-proactor `io_uring` with `SINGLE_ISSUER\|DEFER_TASKRUN` + Fixed Files + an L2-resident `PBUF_RING` + multishot `IORING_OP_RECV` + cancel-first flushing and `256 KiB/64 KiB` high/low-watermark backpressure hysteresis, with automatic fallback to `epoll`) takes connections over from `Outbound::dial_native` without threads via `try_adopt_native_tcp_fd` / `try_adopt_native_udp_fd`. Vision uses zero-allocation `seal_write_into` and `filter_tls` in `8171B` chunks (a single write of a large ordinary plaintext block switches straight to `kCommandEnd` and destroys/frees the `VisionCodec` on the spot). Once both directions enter `kCommandDirect`, Linux prefers in-kernel zero-wakeup passthrough via zero-dependency native **eBPF `SOCKHASH` (`BPF_SK_SKB_STREAM_VERDICT` + `SO_COOKIE` + atomic byte counters; falls back automatically with `KERLICO_NO_SOCKMAP=1` or without privileges)** (on half-close it falls back losslessly to draining through a 256 KiB pipe with `::splice()`). Steady-state outer TLS 1.3 downlink uses `PBUF_RING` / 8-slot `128 KiB` `::readv` with in-place multi-core parallel `seal_inplace_at_seq` + non-blocking `sendmsg` (each direction is fed only by multishot `RECV`; the writable callback only drains the backlog, and half-close happens only after the send queue is fully flushed); uplink does 16-record in-place multi-core parallel `open_inplace_at_seq` with scatter `::writev` (stops at a short read, no redundant `EAGAIN`). XHTTP HTTP/2 uses `16375B`-aligned fragmentation (`16375+9=16384B` fills a TLS 1.3 record exactly, eliminating the doubling of 9 B fragment records) + multi-core parallel `seal_two_into_at_seq` coalesced into a single `::send`; a strictly enforced `1.5 MiB` H2 receive flow-control window (violations get `GOAWAY(FLOW_CONTROL_ERROR)` and a disconnect); a `FlatHashMap` + single-slot MRU stream table; copy-free frame-view parsing; `DirectDataSink` direct uplink writes and a threadless `VlessXhttpReactorSession` downlink (with `PacketUp` `2 MiB/8 MiB` backpressure caps); batched 26 B two-level `WINDOW_UPDATE`; and a zero-allocation `PacketUp` `AlignedRawBuf` path. `CommandMux (0x03 / XUDP)`: zero-copy `MuxFrameView` decoding, pre-encoded binary reply-header templates, a binary `MuxTargetKey` `FlatHashMap`+MRU, and threadless native socket adoption for both TCP and UDP (eliminating one thread per UDP leg and one `futex` wakeup per packet). Combined with an immutable `UserSnapshot` for lock-free user authentication, a 16-shard zero-false-positive `RealityReplayFilter` `ClientHello` anti-replay fallback filter, and a `CompactWorkerPool` that bounds in-flight handshakes. Fully preserves REALITY's 24 B encrypted fatal alert, startup post-handshake probing of the target site, the 15s request-header timeout, 300s bidirectional idle reclaim and XUDP `GlobalID` FullCone behavior |
| anytls | enfein/anytls, shadow-tls (v1/v2/v3) | `[7B frame header + payload]` written as a single TLS record, non-blocking mux to avoid head-of-line deadlock, `CmdSynAck` deferred until the dial completes, 300s bidirectional idle reclaim (safe for long-lived downlink-only connections) and session-pool reuse for landings; ShadowTLS v3 supports TLS 1.3 `HelloRetryRequest` and untampered fallback on TLS 1.2 downgrade |
| mieru | Official enfein/mieru `docs/protocol.md` | Calls BoringSSL's fused-assembly `chacha20_poly1305_seal/open` directly (no `EVP_AEAD_CTX` init/zeroing overhead) + a 16 KiB SIMD `ChaCha20` batched thread-private CSPRNG pool + 4-way transposed NEON/SSE2 and 8-way transposed AVX2 batched `HChaCha20` and 32B-metadata `ChaCha20-Poly1305` (unrolled 3-block radix-$2^{44}$ 128-bit `Poly1305` MAC + clustering of cross-client multi-port master keys `WindowKeyEntry*` to fill all 8 lanes + 8/4-way SIMD batch sealing at the egress of the Reactor's pending-ACK queue + 1..3 tail-packet mask padding for 100% SIMD coverage with zero scalar fallback) + TCP $2^{64}$ subkey-cached `StreamAead` (with `seal_frame_inplace`, 8/4-way SIMD streaming metadata batch sealing `seal_meta32_stream_batch` + batched nonce reservation for multi-core parallel in-place encryption on `ParallelCryptoPool`, and 16-frame look-ahead header stripping with multi-core parallel in-place decryption) and the UDP `PacketSubkeyAead` that shares one subkey across both segments of a packet (in-place / `open_gather` decryption with no intermediate buffer); `SHA256_TransformBlocks` hardware-midstate batched `UserHintHasher` and register-level pre-keyed PBKDF2; lock-free three-window key snapshots + peer-IP affinity prediction and a function-pointer direct-call SoA user directory; period-32 track + 5-level parallel-prefix SIMD/CPUID BMI2 zero-allocation low-entropy encoding/decoding; two-level open-addressing flat tables + Reactor/Reader thread-private 2-way set-associative lock-free raw-pointer session caches for $O(1)$ dispatch (resistant to multi-port birthday collisions; no `std::shared_ptr` atomic refcount modifications in steady state); a 64-shard 16-way SIMD anti-replay table; power-of-two ring sequence windows / bitmap reassembly windows; `alignas(64)` no-zero-init `AlignedRawBuf` / stack-inline no-default-construction `SmallVec<T, N>` / `ContiguousByteRing` + zero-copy direct writes into a blocked reader thread's buffer (Parked-Reader Direct Copy) + the refcounted zero-copy wire-frame pool `RefWireSlabPool` (page lifetimes shared by the `flights_` retransmit window, the async send pool and Linux `IORING_OP_SENDMSG_ZC` NIC-DMA zero-copy two-phase `F_MORE`/`F_NOTIF`; plaintext is recovered by in-place decryption only on rare packet loss); `alignas(64)` full-duplex lock decoupling; register-direct writing/decoding of 32B metadata and fixed-sum random-split UDP padding (making full-packet fragments equal-length to unlock Linux `UDP_SEGMENT` GSO super-datagram send offload, with automatic fallback to `sendmmsg`; the receiver likewise enables Linux `UDP_GRO` zero-copy super-datagram slicing); a **zero-third-party-dependency dual backend on the native Linux `io_uring` UAPI** (dynamically negotiates `SINGLE_ISSUER \| COOP_TASKRUN` and falls back seamlessly to `epoll`/`sendmmsg` on old kernels or under container `seccomp` blocking: `NativeRelayShard` memory-based submission with zero `epoll_ctl` + batched same-link multi-stream `IORING_OP_READV` with in-place encryption and 16-stream batched UDP `IORING_OP_RECV`; the UDP Reactor's multi-session uplink `IORING_OP_WRITEV` and ACK-reply `IORING_OP_SENDMSG` batched into a single `io_uring_enter`; UDP downlink `>= 16 KiB` GSO super-datagrams sent with `IORING_OP_SENDMSG_ZC` DMA zero-copy); a `4..16` adaptive-shard event-driven threadless native TCP forwarder `NativeRelayReactor` (receives `target_fd` from `Outbound::dial_native` once the dial completes; macOS `kqueue` / Linux `io_uring`+`epoll` with same-link shard affinity + **TCP downlink 8-segment `256 KiB` `::readv` reading directly into `tcp_tx_buf_` with reserved header space, in-place multi-core parallel encryption + multi-stream `tcp_cork` clustering** + **TCP uplink 16-frame look-ahead on `in.buf` with in-place multi-core parallel decryption, slices scattered directly via `::writev` across `MSG_DONTWAIT` boundaries, bypassing `pipe_` with zero user-space copies** + **UDP uplink `1.0 ms / 64 KiB` adaptive streaming micro-aggregation into `::writev` with zero delay for the first interactive packet**; no per-stream forwarding thread and no condition-variable context switches); TCP multi-shard clustering + single-buffer L2-hot Flat-Combining (`thread_local` condition-variable reuse); UDP multi-packet window batch claiming + a 96B compact-slot asynchronous Flat-Combining send pool; 64-bit fixed-point **BBRv3** (`minmax` filter + ACK-aggregation compensation + high-loss `inflight_hi`) + **RFC 8985 RACK-TLP** tail-loss probing + multi-round poll-free draining + Reactor thread-private lock-free adaptive ACK decimation / 1.5ms piggybacked ACKs + `kqueue`/`ppoll` microsecond wakeups and a batched UDP Reactor driven by a 4-ary timer heap (Linux `SO_REUSEPORT` `1..8` shards + `recvmmsg`/`sendmmsg`); zero-allocation binary inner UDP frame templates and a bounded reusable worker pool (fully preserving the graceful-close and bidirectional idle-reclaim semantics of upstream `#332` / `44524e35` / `b99dde99`) |
| hy2 | Official apernet/hysteria protocol docs | `lsquic` user-space **BBRv3** enabled by default (`LSQUIC_CC_BBR3` + `Medium` loss level + pacing; `congestion`/`lossMode` configurable), single-thread `Hy2Poller` (`kqueue` on macOS/BSD, `epoll`/`epoll_pwait2` on Linux) adopting native TCP and UDP descriptors from `Outbound::dial_native` via `try_adopt_native_tcp_fd` / `try_adopt_native_udp_fd` (zero per-stream or per-session relay threads; bounded `CompactWorkerPool` for dials; `QuicTcpBridge` with parked-reader direct copy for non-adopted landings), engine-private `Hy2PackoutPool` (`ea_pmi`) eliminating per-packet `stock_pmi` `malloc`/`free`, flow-control-budgeted TCP downlink (`hy2_lsquic_stream_write_avail`, `32 KiB` per-turn quantum, `kEvRead`/`wantwrite(1)` wakeup invariant) and `128 KiB` direct-send TCP uplink with `ContiguousByteRing` spillover, zero-alloc in-place UDP frame/address views + 2-way MRU target cache + 2-`iovec` `recvmsg` into pooled `DatagramSlab`s + proactive `lsquic_conn_set_min_datagram_size` preventing ACK-tail splits of `<= 1100 B` datagrams, pre-keyed `SalamanderCodec` + `16 KiB` SIMD ChaCha20 CSPRNG pool, lock-free `Hy2UserSnapshot`, BDP-adaptive flow-control auto-tuning (`512 KiB -> 8 MiB` stream, `2 MiB -> 20 MiB` connection), Linux 64-packet `recvmmsg`/`sendmmsg` batching, Salamander `-8B` MTU adjustment and isolation of unknown H3 streams |
| wg | RFC 8436 / WireGuard whitepaper | Shared `libkerlico-ipstack` (RFC 9293 zero-window persist probes, `SND.WL1/WL2`, dispatch after the three-way handshake, RFC 6298 1s initial RTO), `TransportKeys` keeps a resident cached `EVP_AEAD_CTX`, 120s proactive rekey / 180s key expiry / two key slots / Type 3 `CookieReply` and `MAC2` |
| openvpn | OpenVPN 2.x TCP transport and control/data frame formats | Shared `libkerlico-ipstack`, `EVP_AEAD_CTX_seal_scatter` writes reuse the send buffer, seamless renegotiation via hourly `key_id` soft reset with two data-key slots, 8-frame sliding retransmit window on the control channel, anti-spoofing of inner IPv4/IPv6 source addresses |
| nitrogen | `kerlico/nitrogen` v3 low-entropy polymorphic TCP carrier (`docs/design.md`) | Session-keyed `15-to-17` hybrid low-entropy wire encoding (`mean popcount ~ 3.29 < 3.40`, `> 71%` printable ASCII, full 256-byte histogram support across `0x00..0xFF`, 64-bit SWAR + ARM64 NEON `vqtbl4q_u8` / `vbslq_u8`) paired with 1-byte-granularity printable-ASCII outer suffixes (uniform `len % 8` coverage across `0..7`), 1-RTT ephemeral-X25519 PFS handshake (`pskFile` and/or pinned X25519 static keys) with 12-byte printable-ASCII preamble salts, authenticated `36..99` B printable suffixes, 2..3-chunk non-8-aligned initial TCP write segmentation, listener `allowFrom` source-IP/CIDR ACL + Linux `TCP_DEFER_ACCEPT`, two-epoch `4,096`-slot `nonce_i` replay filter, and zero-response active-probe tarpit draining; traffic-suppressed liveness probing (`0` redundant pings during bidirectional traffic, `10..30 s` wide random-walk keepalives during idle silence, `1 s` fast blackhole detection on unanswered TX); `32`-record / `16 KiB` multi-packet batch coalescing (`AES-256-GCM` default or `ChaCha20-Poly1305`, `0 us` single-packet hold), single-connection priority muxing (`streams: 0`, `TCP_NOTSENT_LOWAT = 64 KiB`) or `1 + N` SipHash-2-4 rendezvous flow striping, `64 KiB` continuous `BGP_DATA`/`BGP_ACK` rebind ring preserving `BgpByteChannel` epochs across hitless slot replacement, `5 ms` `GF(2^8)` Cauchy RS FEC + `1+1` small-packet duplication, and lock-free `FibRouter` 16-slot thread-local generation cache |

Guarantees on the core outbound and DNS hot paths:

1. **Byte-level interoperability**: any official external client (`Xray`, `sing-box`, `Hysteria 2`, `shadowsocks-rust`, `mita`, `WireGuard`, `OpenVPN`) can connect directly to the inbounds, and any inbound node can route, per its node rules, to remote landing nodes created by third-party servers.
2. **Zero copy and low memory residency**: on Linux, `Outbound` forwards TCP streams that support passthrough descriptors with 256 KiB pipe `splice()` zero-copy, fully preserving TCP half-close (`close_write` / `SHUT_WR`) downlink-drain semantics on a normal remote `EOF`, while idle timeouts or transport errors use `abort()` to wake both directions immediately for reclaim. All inbound/outbound TCP sockets go through a single `tune_tcp_socket()` that enables `TCP_NODELAY`, TCP keepalive (`45s/15s/4`), `TCP_CONGESTION=bbr` (takes effect on Linux whenever `tcp_bbr` is available, no sysctl changes needed, silently skipped if unsupported) and `TCP_NOTSENT_LOWAT=128 KiB` against bufferbloat; connects are non-blocking with a 10s timeout and forwarding uses 300s bidirectional idle reclaim. Native blocking TCP downlink reads use `SO_RCVTIMEO` to check idleness periodically, keeping `poll` if setting it fails. Sniffing uses a bounded 200ms read (no deadlock for SOCKS5 direct-IP connections or server-speaks-first protocols). Connection/forwarding worker threads all use compact 1 MiB stacks (avoiding Linux's default 8 MiB stack bloat). On Linux the process disables transparent huge pages at startup (`PR_SET_THP_DISABLE`, preventing `khugepaged` 2 MiB `AnonHugePages` residency bloat), configures glibc `M_ARENA_MAX=4` + `M_TRIM_THRESHOLD=256 KiB` + `M_MMAP_THRESHOLD=512 KiB` (bursty blocks `>= 512 KiB` are returned to the OS via `munmap` directly, while regular `64~256 KiB` data-plane blocks stay in the arena for reuse to avoid cross-core TLB shootdowns), and every 30s purges expired DNS cache entries / sticky UDP sessions and triggers `malloc_trim(0)`.
3. **Lock-free hot paths and safety boundaries**: node rules are precompiled at load time into binary CIDRs, precompiled regexes and lowercase domain views (read-shared under `std::shared_mutex`), and the production server enables, by default, a post-rule block on private/loopback IPs to prevent leaks. Traffic statistics bind atomic counters lock-free through a `thread_local` 8-slot MRU cache. DNS uses CSPRNG-random TXIDs, complete EDNS0 `OPT` responses and `SERVFAIL` semantics; FakeDNS follows `hosts`-first precedence, LRU eviction and blocking of unmapped fake addresses.

## 7. Build requirements and verification

Use C++20 and CMake 3.22 or newer on macOS or Linux. The Kerlico entry points declare CMake 3.21. A clean configuration also runs `sdk/cmake/BuildBoringSSL.cmake`, which configures and builds `sdk/third_party/boringssl` with the same CMake executable. BoringSSL requires 3.22 and supplies the imported `kerlico-crypto` and `kerlico-ssl` targets.

Hysteria 2 builds its own lsquic against those targets and zlib. Shared BLAKE3 lives in `sdk/third_party/blake3` (`kerlico-blake3`, used by `shadowsocks` and `vless`). Shared HTTP/2 code uses `sdk/third_party/lshpack`. Tests that need certificates call `kerlico_test_certificate()`, which runs the `openssl` CLI during configuration and writes the test identity under the build directory.

The [README](../README.md#build) gives the full and standalone commands. The [main repository CI workflow](../.github/workflows/ci.yml) runs on pull requests and pushes to `main`. It builds and tests the assembled server on Ubuntu and macOS. A separate Ubuntu job for each pinned protocol initializes just that submodule, builds against the checked-out SDK, runs CTest and parses the protocol's example with `-t -c`.
