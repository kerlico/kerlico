# Kerlico architecture

[English](architecture.md) · [简体中文](zh/architecture.md)

## 1. What the server does

One `kerlico-server` process hosts multiple inbound nodes. Each node has a listener, accounts, rules and a default exit. The server authenticates external clients and can act as a client of an upstream proxy (a *landing*). There is no `kerlico-client` executable.

The optional overlay connects routers at layer 3. `links` carry IP packets and BGP control traffic, `bgp` selects routes, and `forwards` maps local ports to overlay destinations. Proxy routing and overlay routing have separate tables.

### 1.1 Supported protocol combinations

The [protocol matrix](../README.md#protocols) lists all nine repositories and their roles. The [design index](README.md#protocol-designs) links to the wire formats and supported clients. Check the linked modules in this build with `kerlico-server --version`.

| Module | Configuration aliases | Scope |
| --- | --- | --- |
| `socks` | `socks`, `socks5` | CONNECT and UDP ASSOCIATE with password or no authentication |
| `shadowsocks` | `ss2022`, `ss`, `shadowsocks` | SIP022 and classic AEAD over TCP or UDP. `ss2022` rejects classic methods. |
| `vless` | `vless` | TCP with XTLS-Vision and REALITY, XHTTP with REALITY, or `mlkem768x25519plus` over TCP, `h2c` XHTTP or REALITY. Includes CommandMux and XUDP. |
| `anytls` | `anytls` | TLS or ShadowTLS v1/v2/v3 with UoT v1/v2 |
| `mieru` | `mieru` | TCP or UDP carrier |
| `hysteria2` | `hy2`, `hysteria2` | QUIC with HTTP/3 and UDP datagrams |
| `wireguard` | `wg`, `wireguard` | UDP or Fake-TCP (`SOCK_RAW`) tunnel and peer links with a shared user-space IP stack |
| `openvpn` | `openvpn` | Inbound only, TCP with mutual TLS and AEAD. No `tls-crypt` wrapping. |
| `nitrogen` | `nitrogen` | Peer links only, over real TCP directly or through a configured landing (backup transport when UDP/Fake-TCP suffers severe reordering or strict TCP-only middleboxes) |

The first seven modules also provide landing dialers. The registry rejects a configured role when the selected module lacks the corresponding factory.

## 2. Overall architecture

### 2.1 Process and module layout

```mermaid
flowchart LR
    Client["External client"] --> Node["Authenticated inbound"]
    Node -->|"Handoff"| Out["Outbound"]
    Out --> DNS["DNS / FakeDNS"]
    Out --> Stats["Stats"]
    Out --> Native["Native TCP / UDP"]
    Out --> Policy["Landing policy"] --> Proxy["Upstream proxy"]
    API["gRPC API"] --> Node & Stats
    Router["MP-BGP / FIB"] --> Link["PeerLink"]
    Link -->|"TCP"| Out
```

Only `Outbound` dials. Inbounds pass the node, user, destination and stream to `Outbound::dispatch_node`. Link transports use separate direct or landing dial methods. The management API has access to users and counters.

### 2.2 Stream lifecycle

```mermaid
sequenceDiagram
    participant C as Client
    participant I as Inbound
    participant O as Outbound
    participant E as Exit
    C->>I: Authenticate and request a destination
    I->>O: Handoff
    O->>O: Restore FakeDNS names and evaluate node rules
    O->>O: Check the selected route and target
    alt Native exit
        O->>E: Connect in the selected address family
    else Landing
        O->>E: Try authorized endpoints in order
    end
    E-->>O: Connection result
    O-->>I: Report result unless already reported
    O->>E: Relay and count bytes on success
```

For TCP protocols that require a connect reply before sending data, sniffing may need an early success reply. A later failure aborts that stream. Other failures report a negative result before relay starts.

### 2.3 Exit selection

| `outbound` | Runtime behavior |
| --- | --- |
| `default` | Prefer `NativeV4` if an IPv4 address resolves. Use `NativeV6` for IPv6-only results. No usable address means failure. |
| `native-v4`, `native-v6` | Dial the selected address family directly, independently of the listening family. |
| `landing`, `landing:<name>` | Resolve an authorized policy or endpoint as described below. |
| `warp-v4`, `warp-v6` | The parser recognizes both names. Dispatch fails because neither exit has a dialer. |

A failed dial never switches exit types. A WireGuard landing is a configured upstream, independent of the reserved WARP exits. The server rejects metadata destinations and applies its private-address guard after selecting the exit. A rejected landing never silently becomes a native dial.

## 3. Landing policies

### 3.1 Configuration

This example defines two SOCKS5 endpoints and an ordered policy. The inbound may request the policy or the backup endpoint directly. The example addresses are reserved for documentation.

```json
{
  "landings": {
    "primary": { "protocol": "socks", "address": "203.0.113.10", "port": 1080, "settings": {} },
    "backup": { "protocol": "socks", "address": "203.0.113.11", "port": 1080, "settings": {} }
  },
  "landingPolicies": { "pool": { "targets": ["primary", "backup"] } },
  "defaultLandingPolicy": "pool",
  "inbounds": [{
    "tag": "local",
    "protocol": "socks",
    "listen": "127.0.0.1",
    "port": 1080,
    "settings": { "auth": "noauth" },
    "outbound": "default",
    "landingPolicy": "pool",
    "landingAccess": ["pool", "backup"],
    "rules": [
      { "domain": ["full:backup.example.com"], "outbound": "landing:backup" },
      { "domain": ["domain:example.com"], "outbound": "landing" }
    ]
  }]
}
```

A bare `landing` uses the node's `landingPolicy`, then `defaultLandingPolicy`. A bare reference without a policy fails configuration validation. `landing:<name>` selects a policy or an endpoint. Both share one namespace. Global and node policy fields must reference a policy. An explicit default exit such as `landing:backup` only handles unmatched traffic. It does not override the policy used by a bare `landing` rule.

### 3.2 Permissions

```mermaid
flowchart TD
    Ref["Requested name"] --> Known{"Known policy or endpoint?"}
    Known -->|No| Reject["Reject configuration"]
    Known -->|Yes| Access{"landingAccess set?"}
    Access -->|No| Resolve["Resolve ordered endpoints"]
    Access -->|Yes| Allowed{"Name listed?"}
    Allowed -->|Yes| Resolve
    Allowed -->|No| Reject
```

Omitting `landingAccess` allows all names. An empty array forbids any landing. Permission to use a policy does not grant permission to select every member by name. Even when a rule uses a different exit, the configured node policy must itself be allowed. A policy needs a nonempty `targets` array of existing endpoints. Each endpoint needs a compiled landing module, a valid address and a nonzero port.

Administrators select landings through node configuration and rules. Users and protocol settings cannot override them. A landing transport cannot recursively choose another landing. Keep credentials out of logs, management responses and errors.

### 3.3 Ordered failover

```mermaid
stateDiagram-v2
    [*] --> Dial
    Dial --> Dial: Failed, next endpoint available
    Dial --> Relay: Connected
    Dial --> Closed: No endpoints left
    Relay --> Closed: EOF, error or timeout
    Closed --> [*]
```

TCP may try the next endpoint before committing user data. An established stream never replays bytes or switches endpoints. DNS over a landing allows one exchange attempt per endpoint. There are no weights, random choices, round-robin selection or active health probes.

For UDP, bind the bridge or shared association after a successful dial. New dispatches for the same session try the recorded endpoint first. A failed new dial can try the remaining endpoints before committing the datagram. Idle entries expire after 300 seconds by default.

### 3.4 Traffic statistics

`Stats::bind` returns `TrafficCounters` backed by atomic counters. A thread-local cache holds eight recent bindings. Each name below has separate `uplink` and `downlink` counters.

```text
user>>>email>>>traffic>>>uplink
inbound>>>node>>>traffic>>>uplink
outbound>>>exit-name>>>traffic>>>uplink
outbound>>>landing>>>endpoint>>>name>>>traffic>>>uplink
```

## 4. Server component details

### 4.0 Inbound nodes

Each entry in `inbounds` binds one protocol module to a listening address and port. Account changes are local to that node. Distinguish the outer transport from the traffic inside it. A single QUIC listener can carry TCP streams and UDP datagrams. For modules that select one carrier or bind an IPv6-only socket, configure separate nodes for additional carriers or address families.

### 4.1 Service dependencies

```mermaid
flowchart LR
    Server --> Registry["ModuleRegistry"]
    Server --> Node["InboundNode"]
    Server --> API["gRPC"]
    Node --> Outbound
    Outbound --> DNS["DnsResolver"]
    Outbound --> Stats
    API --> Stats
    API --> Users["UserOps"] --> Node
    Server --> Router["OverlayRouter"] --> PeerLink
```

The API borrows node callbacks. During shutdown the server drains the API before removing nodes. It stops port forwards and DNS listeners, releases the nodes and their user operations, then stops the router while links are still alive. Link coordinators, peer links and the assist service stop before the router object is destroyed.

### 4.2 Node rules

- The first matching rule selects an `OutboundChoice`. Otherwise the node default applies. Match the destination hostname or IP. URL paths, source addresses and ports are outside the rule format.
- Each rule needs `outbound` and at least one nonempty string array under `domain`, `geosite`, `ip` or `geoip`. Domain entries support `domain:`, `full:`, `keyword:` and `regexp:`. IP entries support addresses and CIDRs. Compile domains, regular expressions and binary prefixes when installing the route.
- Restore FakeDNS names before matching. For TCP destinations given as IP literals, optional sniffing reads up to 200 ms of initial data to identify TLS SNI or HTTP Host. This changes the rule hostname only. Preserve the dial address and forward the bytes already read.

### 4.3 UDP sessions

```mermaid
flowchart LR
    Key["Node, user, destination host and port"] --> Cache{"Live entry?"}
    Cache -->|Yes| Reuse["Reuse exit and prefer previous endpoint"]
    Cache -->|No| Select["Apply node rules"]
    Select & Reuse --> Dial["Dial and record success"]
```

`make_udp_session_key` identifies the routing decision by node, user and destination. The protocol's association may track client source addresses separately. The table lock protects lookup and updates, while network I/O runs outside the lock. Failures evict stale selections.

### 4.4 DNS and FakeDNS

`kerlico-dns` supplies the default resolver and optional UDP and TCP listeners. Nodes can override `dns`. Exact `hosts` matches take precedence over FakeDNS and upstream servers. `queryStrategy` accepts `UseIP` (A and AAAA), `UseIPv4` (A) or `UseIPv6` (AAAA).

The RFC 1035 engine validates backward compression pointers, follows CNAME chains, supports EDNS0 and caches answers by TTL. The cache limits positive answers to 5–300 seconds and retains empty answers for 10 seconds. Hits return the remaining whole seconds of the cache lifetime. An exception from the upstream callback yields `SERVFAIL` on UDP and closes the affected TCP connection. A truncated UDP reply (`TC=1`) triggers a TCP retry. Each upstream has its own exit. A landing policy selects endpoints in order.

FakeDNS allocates addresses from `198.18.0.0/15` and `fc00::/18`. Unmapped fake addresses cannot be dialed. Rule evaluation and dialing reuse the same resolution result. A landing normally receives the destination name unchanged. A WireGuard landing needs an IP address and uses the server resolver.

### 4.5 Management API

The gRPC service exposes `Users/Add`, `Users/Remove`, `Stats/Get`, `Status/Get` and `Config/Reload` over HTTP/2 with HPACK. Because the service has no TLS, `api.listen` is restricted to loopback or private addresses (default `127.0.0.1`), excludes virtual overlay subnets (`bgp.tun.addresses` and `bgp.networks`) unless explicitly authorized via `api.allowCidrs`, and rejects wildcard and public addresses. When `api.allowCidrs` is set, only loopback and matching client source addresses are accepted. Authentication is off by default; optional Bearer authentication (`api.tokenFile` with `0600` permissions or `api.token`) is verified in constant time when configured. `Status/Get` returns a credential-free JSON snapshot of runtime nodes, peer links, BGP neighbors, Loc-RIB routes, kernel route sync failures, forwards and traffic counters. `Config/Reload` and `SIGHUP` validate the new configuration and apply incremental diffs to `Outbound` (DNS, landings, policies and node routes), inbound users and nodes, `forwards`, `links` and MP-BGP (`networks`, route maps, neighbor policies and memberships) without interrupting untouched connections, `PeerLink` tunnels or `Established` BGP sessions. Changes to immutable identity fields (`api`, `p2pAssist`, `bgp.asn`, `bgp.routerId`, `bgp.tun`, `bgp.listen`) are rejected with `requiresRestart: true` while leaving the running server intact. A handler exception returns gRPC status `13` (internal error) for that request and omits the exception text. The `kerlico-server` binary also provides `check --json`, `keygen`, `status --json` and `reload --json` subcommands.

```mermaid
flowchart TB
    Wake["Signal stop pipe"] --> Accept["Join accept thread"]
    Accept --> Interrupt["Shut down client sockets"]
    Interrupt --> Join["Join workers"] --> Release["Release callbacks"]
```

The accept thread starts one worker per connection. Joining it prevents late registrations. Workers serialize descriptor close with shutdown to avoid interrupting a reused descriptor. Incomplete reads wake up and active callbacks finish, although a pending response may be lost. Startup failure runs the same cleanup so the port can be reused.

### 4.6 MP-BGP and peer links

`OverlayRouter` coordinates `BgpEngine`, `FibRouter`, `TunDevice` and `KernelRouteSync`. Each AS announces IPv4 or IPv6 prefixes in `bgp.networks`. Typical private ranges include `10.0.0.0/8`, `172.16.0.0/12` and `fc00::/7`. Each router chooses paths independently of proxy rules.

```mermaid
flowchart TB
    Client["External client"] -->|"forwards"| A["Edge AS 65201"]
    A -->|"customer"| B["Transit AS 65001"]
    B <-->|"peer"| C["Transit AS 65002"]
    C -->|"provider"| D["Workload AS 65202"]
    D --> TUN["kerlico0 / utun"]
```

Transit traffic moves between `PeerLink` instances through the user-space FIB. A workload host uses a secondary TUN interface for packets addressed to its own overlay IP. Its physical interface still carries SSH, Internet traffic and the underlying links.

#### Host attachment and port forwarding

| Role | `bgp.tun.enabled` | Behavior |
| --- | --- | --- |
| Transit | `false` | `MemoryTunDevice`, no host TUN or kernel routes. Transit packets stay outside host forwarding chains. |
| Forwarding ingress | Either | `PortForwardManager` injects tracked TCP and UDP flows through `OverlayForwardClientTun` directly into `FibRouter`. |
| Workload or edge | `true` | Linux uses `/dev/net/tun` with default name `kerlico%d`. macOS uses `utun`. Host applications can listen on the overlay IP. |

`KernelRouteSync` uses `NETLINK_ROUTE` or `PF_ROUTE` for authorized learned prefixes (`allowInPrefixes`). On Linux, `bgp.tun.initcwnd` and `bgp.tun.initrwnd` (`0..1000`) attach `RTA_METRICS` (`RTAX_INITCWND` / `RTAX_INITRWND`) to overlay TUN routes while leaving underlay bypass routes untouched. It preserves the host default routes `0.0.0.0/0` and `::/0` and keeps peer, assist and mapped endpoint routes on the physical gateway. Route removal failures appear in `last_failures()`. The router retains the affected keys for a retry and keeps underlay reservations until covering routes are withdrawn. Before closing the TUN, the router retries each failed deletion once. It retains any errors for inspection and makes no further attempts after releasing the interface. Kerlico leaves host firewall rules to the administrator.

`FibRouter` clamps TCP `SYN` and `SYN|ACK` MSS options in place (`Kind 2, Len 4`, incremental RFC 1624 checksum update) to the egress link MTU so mixed-MTU paths (such as `1408 B` Fake-TCP WireGuard and `4000 B` Nitrogen TCP) negotiate the bottleneck MSS during the handshake without PMTUD blackholes.

Optional `bgp.transitTcpPep` (`enabled`, `onlyOnTransportMismatch`, `minCombinedRttMs` in `0..10000`, `prefixes`, `excludePorts` defaulting to `[179]`, `maxSessions` in `1..2048`, `idleTimeoutSec` in `10..3600`) enables transparent Split-TCP acceleration for peer-to-peer transit TCP flows at an intermediate BGP router. When `onlyOnTransportMismatch` is `true`, `TransitTcpPep` intercepts flows crossing a datagram-to-stream or stream-to-datagram link boundary (such as WireGuard UDP/Fake-TCP <-> Nitrogen TCP); setting `minCombinedRttMs` additionally engages `TransitTcpPep` on same-transport hops whose combined ingress and egress `PeerLink::fast_rtt_us()` meets or exceeds the threshold while leaving low-RTT same-transport hops on direct L3 forwarding. `TransitTcpPep` preserves the original source and destination 4-tuple on both halves, defers `SYN-ACK` to the client until the real destination accepts (propagating `RST` on closed ports), bridges both `16 MiB` (`WS = 8`, SACK, BBR-style pacing, delayed ACK coalescing) halves without per-connection threads, and supports hot reload without resetting BGP sessions. On Linux, the overlay `TUN` device negotiates `IFF_VNET_HDR` (`TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6`) for 64 KiB TX GSO segmentation and per-wave user-space TCP GRO coalescing (falling back to plain `IFF_NO_PI` when unavailable), and `FibRouter` pins both `FibSnapshot` and device bindings (`TunDevice`, `HostGatewaySinkFn`, `TransitTcpPep`) via lock-free thread-local generation caches.

A top-level `forwards` entry specifies `tag`, `listen`, `ports` (single port, array or `start-end` range), `transport` (`tcp`, `udp` or `both`), `target` and optional `targetPort` and `targetPortMode` (`offset` or `fixed`). The limit is 16,384 socket bindings. The source comes from `bgp.tun.addresses` or a `bgp.routerId` within `bgp.networks`. The remote host receives routed packets through its usual interface.

The manager can raise the soft `RLIMIT_NOFILE` limit. One `kqueue` or `epoll` reactor monitors listeners. `IpStackRelayReactor` adopts accepted TCP sockets. `TunnelStream::set_datagram_sink` delivers UDP replies without a thread per session. `UserSpaceStack::consume_if_tracked` identifies return traffic by five-tuple. During the two-second port reuse delay the stack also consumes late TCP resets that match a retired client tuple. The history holds at most 2,048 entries. Other untracked traffic still reaches the host.

Each rule caches successful lookups for 30 seconds. After 24 seconds UDP can serve a cached address while a worker refreshes it. A failed initial lookup drops queued datagrams and permits a retry after one second. A failed background refresh retains the address and delays the next refresh by one second. Exceptions from DNS callbacks follow the same cleanup path as empty answers. A TCP worker closes its client socket unless the tunnel accepts ownership.

#### Neighbors, roles and routing policy

`bgp.asn` supports four-octet ASNs (`1..4294967295`). Allocate private ASNs from `64512..65534` or `4200000000..4294967294`. Use distinct ASNs for eBGP across administrative domains. Routers sharing an ASN use iBGP directly or through a route reflector (`routeReflectorClient`). Path selection considers `LOCAL_PREF`, `AS_PATH`, AIGP and MED.

| Local `localRole` | Remote role | Default `localPref` |
| --- | --- | --- |
| `provider`, `rs` | `customer`, `rs-client` | 150 |
| `peer`, `rs-client` | `peer`, `rs` | 100 |
| `customer` | `provider` | 50 |

- For eBGP neighbors under `bgp.neighbors` or `bgp.externalNeighbors`, the roles in each row pair in order. An explicit preference overrides the default. OPEN capability 9 rejects conflicting roles with subcode 11. `strictRole` also rejects a missing capability and defaults to `false`.
- On import, reject `OTC` from customers and route-server clients, and reject peer routes whose `OTC` differs from `remoteAsn`. Stamp missing values from providers, peers and route servers with `remoteAsn`. Malformed attribute 35 flags or a length other than four cause treat-as-withdraw.
- On export, suppress routes carrying `OTC` toward providers, peers and route servers. Stamp missing values toward customers, peers and route-server clients with `bgp.asn`. Preserve `OTC` across iBGP and route reflection.
- `bgp.routeMaps` defines ordered policies. `importPolicy` and `exportPolicy` accept names or inline rules. Match `prefixes`, `communities` / `anyCommunities`, `largeCommunities` / `anyLargeCommunities`, `asPathContains`, `firstAs`, `minAsPathLength` / `maxAsPathLength`, `origin` and `hasOtc`. Use `permit` or `deny`, optionally continuing with `continue: true`. Unmatched routes are denied.
- Actions include `setLocalPref`, `setMed` / `clearMed`, `setOrigin`, `prependCount` (remote ASN on import, local on export), `prependAsns` and `addAigpUs`. Standard and large communities support clearing, setting, adding and removing values. An explicitly set MED is advertised over eBGP.

#### Path distribution and link transport

`bgp.maxPaths` accepts `1..64` and defaults to `1`. The engine publishes immutable `FibSnapshot` instances. `FibRouter` uses 64-bit rendezvous hashing over ready, equal-cost `PeerLink` instances, preferring uncongested paths and keeping fragments together. `strictRpf` accepts any active equal-cost path. Per-neighbor `addPath` accepts `none`, `receive`, `send` or `both`. `addPathMax` allows `1..64` paths and defaults to `4`. Each advertised path has a locally allocated four-byte identifier.

The implementation covers BGP-4 and MP-BGP (RFC 4271, 4760), capabilities and extended messages (5492, 8654), four-byte ASNs (6793), IPv6 next hops for both families (8950), UPDATE errors (7606), route reflection (4456), AIGP (7311), ADD-PATH (7911), communities (1997, 3765, 8092) and roles (9234).

`links.<name>` supports three connection modes: `"both"`, `"dial"`, and `"listen"`. When `mode` is omitted on a non-P2P link, supplying both `listen` and `address` selects `"both"`, supplying only `address` selects `"dial"`, and supplying only `listen` selects `"listen"`. In `"both"` mode, each peer listens on `listen` and `listenPort` (defaulting to `port`) while dialing `address` and `port`, allowing optional `allowFrom` on inbound connections and optional `via` on outbound dials; simultaneous `OPEN` handshakes resolve deterministically to one full-duplex session. Explicit `"dial"` and `"listen"` keep a single chosen initiator for active keepalive and reconnection. P2P links require explicit `"dial"` or `"listen"`.

`links.<name>.reliability` is optional. It supports `adaptive`, `fec`, `duplicate` and `off`. The default recovery window is 5 ms. Neither `flushMs` nor `jitterBufferMs` may exceed `windowMs`. See the [Nitrogen design](https://github.com/kerlico/nitrogen/blob/main/docs/design.md) for shard counts, duplication thresholds, ordering and carrier selection.

The optional `p2pAssist` service pairs authenticated peers by a 16-byte `rendezvousId`. When enabled, configure `listen`, `port` and `secretFile` (a Base64-encoded 32-byte secret in a file with mode `0600`). `dualStack` allows an IPv6 wildcard listener to accept IPv4-mapped addresses. Keep the service disabled when unused.

Link-level `p2p` settings name the assist server (`assistAddress` and `assistPort`), `secretFile` and the rendezvous ID, which can inherit `settings.linkId`. `enableIpv6`, `bindAddress`, `bindPort`, `bindAddressV6`, `bindPortV6` and `mappedEndpoints` describe available addresses. `punchTimeoutMs`, `maxFailures`, `cooldownMs` and `directFallback` control retries. The coordinator excludes link-local, FakeDNS and configured overlay addresses from candidate selection.

## 5. C++ project structure

```mermaid
flowchart TB
    BIN["kerlico-server"] --> SRV["kerlico-server library"] & GEN["kerlico-modules"]
    IT["tests/"] --> SRV & GEN
    GEN --> P["protocols/*"]
    P --> MOD["kerlico-module"]
    SRV --> MOD & BGP["kerlico-bgp"]
    BGP --> MOD & IPS["kerlico-ipstack"]
    MOD & IPS --> OUT["kerlico-outbound"]
    OUT --> DNS["kerlico-dns"] & CORE["kerlico-core"]
    DNS --> CORE
```

The executable and integration tests link the server library and the generated registry. The SDK uses module interfaces throughout. Concrete protocols appear only at assembly time.

### 5.1 The SDK

| Path | Responsibility |
| --- | --- |
| `sdk/kerlico/core` | `Destination`, `Exit`, `OutboundChoice`, `Settings`, listener utilities, socket tuning, containers and parallel crypto helpers |
| `sdk/kerlico/dns` | DNS messages, lookup, cache, FakeDNS and listeners |
| `sdk/kerlico/outbound` | Node rules, dialing, landing failover, relay, statistics and peer connection coordination |
| `sdk/kerlico/ip_stack` | User-space IPv4 and IPv6 stack for tunnels, forwarded flows, and transit Split-TCP PEP. TCP uses a 16 MiB window, scale 8 and RFC 2018 SACK. |
| `sdk/kerlico/module` | `ProtocolModule`, `ModuleRegistry`, `InboundSpec`, `LandingSpec`, `LinkSpec`, `PeerLink`, `BgpByteChannel` and JSON helpers |
| `sdk/kerlico/bgp` | BGP speaker, forwarding table, TUN and host route synchronization |
| `sdk/kerlico/server` | `ServerConfig`, `PortForwardManager`, management API and `Server` lifecycle |
| `sdk/kerlico/app/main.cpp` | Common executable entry point |
| `sdk/third_party` | BoringSSL, nlohmann JSON, BLAKE3 and ls-hpack |
| `sdk/cmake` | Compiler defaults, SDK discovery, module registration and dependency builds |

#### Where to make changes

| Responsibility | Implementation under `sdk/kerlico/` |
| --- | --- |
| Configuration | `server/config.cpp` coordinates validation. `server/config/` separates addresses and bind conflicts, proxy nodes and policies, links, BGP and port forwards. |
| Management API | `server/api.cpp` owns the listener and workers. In `server/api/`, `http2.cpp` handles frame I/O, `connection.cpp` tracks streams and windows, and `rpc.cpp` parses and dispatches requests. |
| Port forwarding | `server/port_forward.cpp` owns binding and shutdown. In `server/forward/`, `reactor.cpp` handles readiness, `targets.cpp` maintains the DNS cache, `workers.cpp` owns workers and TCP admission, and `udp.cpp` manages datagram sessions. |
| DNS | `dns/dns.cpp` owns the resolver, cache and FakeDNS. `wire.cpp` handles DNS messages, `io.cpp` handles upstream exchanges and `listener.cpp` owns client sockets. |
| Proxy traffic | `outbound/routing.cpp` selects routes. `destination.cpp` checks addresses, `sniff.cpp` inspects the first bytes, `stats.cpp` binds counters and `outbound.cpp` manages dialing and relay. |
| Peer connection setup | In `outbound/`, `p2p_assist.cpp` parses settings, `p2p_wire.cpp` handles frames, `p2p_server.cpp` owns the broker and `p2p_coordinator.cpp` manages peer connections. |
| IP stack | In `ip_stack/`, `address.cpp` and `packet.cpp` handle addresses and packets. `tcp.cpp` and `tcp_receive.cpp` implement TCP state and receive processing. `udp.cpp` handles datagram flows. `ip_stack.cpp` owns dispatch and lifetime. |
| BGP | In `bgp/`, `router_config.cpp` validates router settings, `wire.cpp` handles messages, `policy.cpp` evaluates route maps, `bgp.cpp` drives sessions and `rib.cpp` selects and exports routes. `overlay.cpp` coordinates the FIB, TUN and route backend. |

The route table publishes each node's settings and compiled matchers together. A dispatch retains one route and resolver snapshot while it runs. Changing a node does not invalidate a flow already using the previous snapshot. An outbound instance owns its routing state. Each `Stats` instance owns its own counters, and a flow's bound handles keep those counters alive through teardown.

#### Borrowed IP packets

`ip_stack::trim_and_extract_ips` validates the IPv4 header and total lengths or the IPv6 fixed header and payload length. Success shortens a read-only span to the declared packet length. Failure leaves the span and both addresses unchanged. The vector overload resizes its storage only on success.

The caller owns the bytes through inspection and delivery. Before calling `UserSpaceStack::receive_ip_packet`, the inbound verifies that the authenticated peer may use the source address.

#### Native tunnel flows

```mermaid
flowchart TB
    Packet["Validated packet"] --> Flow["TCP or UDP flow"] --> Route["Outbound"]
    Route -->|"Native socket adopted"| Shard["Shared epoll or kqueue worker"]
    Route -->|"Landing or declined adoption"| Stream["Blocking tunnel stream"]
    Shard & Stream --> Send["Carrier callback"]
```

A stack selects one worker from up to four lazily created shards and retains that shard through shutdown. After adoption the dial worker can return. Its `finish_downlink()` call has no effect. Only target EOF triggers a downlink FIN. An inner FIN defers `SHUT_WR` until queued bytes drain. Errors and timeouts abort the flow. The worker respects TCP windows and processes at most 32 UDP replies per batch.

Peer removal and stack shutdown wait for descriptor revocation and outstanding callbacks. Keep the carrier and stack alive through this barrier. If a callback calls `close_all()`, it retires flows on its shard. An external close or stack destruction joins that worker. For UDP, publish the initialized descriptor before the adoption flag. A sender pins the descriptor during nonblocking sends. The worker unpublishes it before waiting for the last sender.

#### Listener lifetime

`kerlico/core/listener.hpp` provides `StopPipe`, `prepare_listener` and `accept_client`. Each owner opens one pipe before starting its waiters and retains ownership of sockets and threads.

```mermaid
sequenceDiagram
    participant Owner as Owner
    participant Pipe as StopPipe
    participant Loops as TCP and UDP loops
    participant Clients as Client workers
    Owner->>Pipe: Signal once
    Pipe-->>Loops: Persistent readability wakes waiters
    Loops-->>Owner: Join acceptors
    Owner->>Clients: Shut down client sockets
    Clients-->>Owner: Release sockets and finish
    Loops-->>Owner: Join remaining loops
    Owner->>Pipe: Reset after all waiters exit
```

No waiter consumes the byte. An event loop may finish work already in progress. Stop accepting before draining clients so a late registration cannot outlive its owner. The DNS listener also waits for synchronous upstream exchanges before releasing its resolver.

### 5.2 Protocol repositories

Each `protocols/<name>` points to a separate repository with its own tests, `examples/config.json` and `docs/design.md`. Use the [repository standard](standards.md) for cross-repository changes. Hysteria 2 keeps `lsquic` private. Shadowsocks and VLESS share BLAKE3. VLESS and the management API share ls-hpack. WireGuard and OpenVPN share the IP stack.

### 5.3 Module registration and startup

```mermaid
sequenceDiagram
    participant S as Server
    participant R as ModuleRegistry
    participant P as ProtocolModule
    S->>S: ServerConfig::parse
    S->>R: Check every alias and required role
    S->>P: validate_link
    alt Check only
        S-->>S: Return validated configuration
    else Start services
        S->>P: make_landing
        P-->>S: LandFn
        S->>P: make_link
        P-->>S: PeerLink
        S->>P: make_inbound
        P-->>S: InboundNode / UserOps
    end
```

`Server::check_config` parses shared settings, checks aliases and roles, validates link specifications and BGP policies, and never calls runtime factories. Both `--check` and `Server::run` use this validation. Protocol settings, files and bind availability can still fail at startup.

`src/module.cpp` defines the sole entry point `kerlico::modules::<name>()` and interprets the module's JSON. `kerlico_add_protocol(NAME <name> TARGET <target>)` records the module. `kerlico_add_module_registry()` generates `builtin_modules()` from the selected set. Missing roles produce `protocol not compiled: <alias>`, `landing protocol not compiled: <alias>` or `link protocol not compiled: <alias>`.

### 5.4 Build variants

The root `CMakeLists.txt` adds the SDK once and visits enabled submodules in `KERLICO_PROTOCOLS` order. Run `git submodule update --init --recursive` after changing revisions. Disable a module with `-DKERLICO_WITH_<NAME>=OFF`. The API test requires SOCKS5. The server test also requires Shadowsocks. The mesh test requires Nitrogen and VLESS.

A standalone `kerlico-<name>-server` uses the same entry point and configuration format. `cmake/KerlicoSdk.cmake` checks `KERLICO_SDK_DIR` first. Otherwise `FetchContent` retrieves `KERLICO_SDK_GIT_URL` at `KERLICO_SDK_REF` without submodules. Defaults are `https://github.com/kerlico/kerlico.git` and `main`. The ref must contain `sdk/`. Only a standalone build can override the SDK version from `sdk/cmake/KerlicoVersion.cmake` with `KERLICO_SERVER_VERSION` for its executable.

Set `-DKERLICO_BUILD_MODULE_SERVERS=ON` in the main checkout to build the full server and one server per enabled protocol. They share the SDK and protocol libraries. Each executable links its own registry. The single-protocol binaries default to the SDK version. Override one with `-DKERLICO_<NAME>_VERSION=MAJOR.MINOR.PATCH`.

## 6. Data-plane behavior

Use the [optimization guide](optimization.md) for implementation techniques, trade-offs, measured baselines and protocol-specific pitfalls. The [protocol designs](README.md) document wire compatibility and test coverage. The following constraints span protocols.

- Preserve TCP half-close on normal EOF. Drain the opposite direction before closing. Abort both directions on errors or idle expiry. Supported Linux descriptors can relay through `splice()` with a 256 KiB pipe.
- Native connects have a 10-second timeout. Relays reclaim flows after 300 seconds of bidirectional inactivity. Blocking reads use `SO_RCVTIMEO` where available and fall back to `poll`.
- `tune_tcp_socket` requests `TCP_NODELAY`, keepalive (45 seconds idle, 15-second interval, four probes), Linux BBR where available and `TCP_NOTSENT_LOWAT` at 128 KiB. Compact workers use 1 MiB stacks.
- The Linux process requests `PR_SET_THP_DISABLE`. On glibc it sets `M_ARENA_MAX` to 4, `M_TRIM_THRESHOLD` to 256 KiB and `M_MMAP_THRESHOLD` to 512 KiB. Maintenance purges expired DNS and UDP entries about every 30 seconds and calls `malloc_trim(0)` on glibc.

## 7. Build requirements and verification

Build with C++20 and CMake 3.22 or newer on macOS or Linux. `sdk/cmake/BuildBoringSSL.cmake` builds BoringSSL and imports `kerlico-crypto` and `kerlico-ssl`. Hysteria 2 builds lsquic against these targets and zlib. `kerlico_test_certificate()` invokes the `openssl` CLI during configuration and writes test identities under the build directory.

The [README](../README.md) provides commands. On pull requests and pushes to `main`, [CI](../.github/workflows/ci.yml) builds the server on Ubuntu and checks the module list. Each pinned protocol also builds independently against the checked-out SDK, runs CTest and checks its example with `-t -c`.

After publication, the [release workflow](../.github/workflows/release-smoke.yml) resolves protocol tags from the pinned commits. It downloads and checksums each binary on Linux x86-64 and ARM64, verifies the version and module list, and checks each example configuration.
