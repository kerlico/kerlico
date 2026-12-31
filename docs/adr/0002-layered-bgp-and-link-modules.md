# 0002. Protocol-agnostic MP-BGP router in the SDK and authenticated peer-link modules

- Status: accepted
- Date: 2026-12-30

## Context

Proxy inbounds and landings in `kerlico` hand off Layer-4 TCP streams and UDP associations (`InboundStream` and `Handoff`), terminating inner connections and resolving per-node rules to an `OutboundChoice`. Connecting Kerlico servers as multi-hop IPv4 and IPv6 routers requires preserving client source addresses, decrementing hop counts, returning ICMP errors, exchanging dynamic prefixes with Multiprotocol BGP, and optionally attaching one host `TUN` interface — while running over either enterprise IPsec-over-TCP (`RFC 9329` / `GM/T 0022-2023`) on domestic links or an existing censorship-resistant `Landing` on cross-border links.

## Decision

```mermaid
flowchart LR
    BGP["sdk/kerlico/bgp<br/>BgpEngine + FibRouter +<br/>TunDevice + KernelRouteSync"] --> MOD["sdk/kerlico/module<br/>PeerLink + BgpByteChannel +<br/>validate_link / make_link"]
    MOD --> OUT["sdk/kerlico/outbound<br/>dial_direct_tcp_stream +<br/>dial_landing_stream"]
    N2["kerlico/nitrogen<br/>noise / ipsec-tcp / gm-ipsec-tcp"] -->|"implements"| MOD
```

- Extend `ProtocolModule` (`sdk/kerlico/module/module.hpp`) with optional `validate_link` and `make_link` callbacks returning a `PeerLink` (`send_ip_packet`, `set_packet_sink`, `bgp_channel`, `metrics`, `stop`). Existing inbound and landing modules compile without source changes.
- Place the MP-BGP speaker (`RFC 4271`, `RFC 4760`, `RFC 6793`, `RFC 8950`, `RFC 7606`, `RFC 7311`, `RFC 4456`), immutable lock-free longest-prefix-match `FibSnapshot` / `FibRouter`, `TunDevice` (`MemoryTunDevice`, Linux `/dev/net/tun`, macOS `utun`), and `KernelRouteSync` (`NETLINK_ROUTE`, `PF_ROUTE`) in `sdk/kerlico/bgp` (`kerlico-bgp`). `sdk/kerlico/bgp` names zero specific protocols.
- Keep proxy node routing (`NodeRoute` and `OutboundChoice`) completely separate from the overlay FIB. A server without `links` or `bgp` creates no router threads, TUN devices or routing sockets.
- Add `Outbound::dial_direct_tcp_stream` and `Outbound::dial_landing_stream` so an administrator's explicit link `via` can address a remote listener bound to `127.0.0.1` or a private address through a `Landing` while preserving `bypass_private_ip` on all proxy node flows and pinning one landing endpoint across all streams of an active link session.
- Implement the link transport in its own protocol repository `kerlico/nitrogen` (`protocols/nitrogen`), owning native `noise`, `ipsec-tcp` (`RFC 9329` IKEv2 + direct tunnel-mode ESP), and `gm-ipsec-tcp` (`GM/T 0022-2023` with a privately vendored, hidden-visibility pure-C99 ShangMi subset of GmSSL 3 under `third_party/gmssl` that shares zero global symbols with BoringSSL).

## Alternatives considered

- **Coupling BGP directly inside `kerlico/nitrogen`.** This duplicates or locks routing state inside one transport repository and prevents future link transports from sharing the FIB, `TunDevice` and `KernelRouteSync`.
- **Kernel `WireGuard` / `XFRM` interfaces paired with external `FRR` or `BIRD`.** Kernel UDP and `ESP` tunnels cannot dial outbound-only through a Kerlico `Landing`, cannot run unprivileged user-space transit (`tun.enabled = false`), and require one kernel interface per unnumbered dynamic peer.
- **TLCP `1.1` (`GM/T 0024` / `GB/T 38636` `0x0101`) for direct domestic links.** TLCP `1.1` transmits server and client `Certificate` payloads in cleartext prior to `ChangeCipherSpec`, exposing X.509 certificate fields to passive DPI, whereas IKEv2 (`RFC 9329` and `GM/T 0022-2023`) encrypts all peer identities and certificates inside `IKE_AUTH` `SK` / `SKF` payloads.

## Consequences

- `Server::check_config` validates `links`, `bgp` policies and `ProtocolModule::validate_link` before binding sockets or opening TUN devices.
- `Server::stop` withdraws BGP exports, removes strictly owned host routes and releases the TUN before stopping `PeerLink` workers.
- `kerlico/nitrogen` builds and tests standalone via `cmake/KerlicoSdk.cmake` and as `protocols/nitrogen` (`KERLICO_WITH_NITROGEN`) in the main repository.
