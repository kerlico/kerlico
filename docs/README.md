# Kerlico documentation

[English](README.md) · [简体中文](zh/README.md)

Start with the [build and protocol matrix](../README.md). The main server links a specific revision of each protocol. For behavior at a particular release, read the design in that release's `protocols/<name>/docs/design.md`.

| Task | Reference |
| --- | --- |
| Trace a connection, choose an exit or configure a landing | [Architecture](architecture.md) |
| Connect routers, configure DNS or inspect the management API | [Server components](architecture.md#4-server-component-details) |
| Evaluate a hot path or compare measured baselines | [Optimization guide](optimization.md) |
| Change a module, a diagram or a release | [Repository standard](standards.md) |
| Understand a past decision | [Protocol repositories](adr/0001-one-repository-per-protocol.md) · [MP-BGP and peer links](adr/0002-layered-bgp-and-link-modules.md) · [Bilingual documentation](adr/0003-bilingual-documentation.md) |
| Track work in progress | [Plans](plans/README.md) |

Accepted decision records describe the design at the time of the decision. Use the architecture and module designs for current behavior. In particular, the SDK provides BLAKE3, and Nitrogen implements the current TCP peer link.

## Protocol designs

- Proxy inbounds and landings — [SOCKS5](https://github.com/kerlico/socks/blob/main/docs/design.md), [Shadowsocks](https://github.com/kerlico/shadowsocks/blob/main/docs/design.md), [VLESS](https://github.com/kerlico/vless/blob/main/docs/design.md), [AnyTLS](https://github.com/kerlico/anytls/blob/main/docs/design.md), [mieru](https://github.com/kerlico/mieru/blob/main/docs/design.md) and [Hysteria 2](https://github.com/kerlico/hysteria2/blob/main/docs/design.md).
- IP tunnels — [WireGuard](https://github.com/kerlico/wireguard/blob/main/docs/design.md) supports both roles. [OpenVPN](https://github.com/kerlico/openvpn/blob/main/docs/design.md) accepts inbound connections only.
- Router links — [Nitrogen](https://github.com/kerlico/nitrogen/blob/main/docs/design.md) carries IP packets and BGP messages between Kerlico servers.
