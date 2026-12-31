# Built-In TUN-Bypassing BGP Port Forwarding

- Status: done
- Owner: kerlico maintainers
- Repositories: kerlico/kerlico

## Goal

Allow an entry BGP router to forward single ports, discrete port lists, or contiguous `"start-end"` port ranges (`TCP`, `UDP`, or `both`) to a remote BGP device's internal IP across multi-hop BGP without third-party port-forwarding binaries, without modifying the remote device's standard BGP `TUN` setup, and without paying the entry router's `/dev/net/tun` user-kernel-user round-trip syscall cost.

## Context

In a multi-hop MP-BGP cluster (`docs/architecture.md §4.6`), forwarding a host port on router `A` to a service on router `B`'s BGP internal IP previously required running an external forwarder (`socat`, `realm`, `gost`, or `iptables` DNAT) on `A` that routed packets through `A`'s kernel `kerlico0` `TUN` interface (~90,000 `read`/`write` syscalls/s per `1 Gbit/s` at `1360 B` MTU). In addition, `sdk/kerlico/ip_stack` (`UserSpaceStack::TcpConn`) used a `256 KiB` window cap without selective acknowledgments, limiting high-BDP cross-border TCP streams.

## Design

```mermaid
flowchart LR
    C["External Client"] -->|"TCP / UDP local port"| PF["Node A: PortForwardManager<br/>1 kqueue/epoll reactor"]
    PF -->|"IpStackRelayReactor /<br/>set_datagram_sink"| US["Node A: UserSpaceStack<br/>8 MiB WS=7 + RFC 2018 SACK"]
    US <-->|"raw IPv4/IPv6 packets<br/>consume_if_tracked"| FIB_A["Node A: FibRouter"]
    FIB_A <-->|"PeerLink"| R["Transit Routers<br/>L3 user-space forwarding"]
    R <-->|"PeerLink"| B["Device B: FibRouter + BGP TUN<br/>10.30.0.1 / fd30::1"]
```

Entry router `A` parses top-level `"forwards"`, binds up to `16,384` TCP and UDP sockets on one `kqueue`/`epoll` reactor (`PortForwardManager`), adopts TCP client sockets directly onto `IpStackRelayReactor`, and delivers UDP return datagrams via `TunnelStream::set_datagram_sink`. `OverlayRouter` injects raw IPv4/IPv6 packets directly into `FibRouter` and intercepts tracked return 5-tuples via `UserSpaceStack::consume_if_tracked` before `A`'s OS `TUN`. Target device `B` runs its standard BGP `TUN` configuration with no extra setup.

## Steps

- [x] Upgrade `UserSpaceStack` with `8 MiB` `WS = 7`, RFC 2018 `SACK`, `3x DupACK` fast retransmit, `set_datagram_sink`, and `consume_if_tracked` — `kerlico/kerlico` — verified by `ip_stack`
- [x] Add `OverlayRouter` forward client stack (`OverlayForwardClientTun`) — `kerlico/kerlico` — verified by `bgp_and_fib` and `bgp_nitrogen_mesh`
- [x] Add `forwards` config schema and single-reactor `PortForwardManager` — `kerlico/kerlico` — verified by `link_config` and `bgp_nitrogen_mesh`
- [x] Document `forwards` and `8 MiB` SACK TCP in `docs/architecture.md` and `docs/optimization.md` — `kerlico/kerlico` — verified by review

## Verification

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j8
ctest --test-dir build --output-on-failure
```

Expected: `48/48` tests pass, including `ip_stack`, `link_config`, and `bgp_nitrogen_mesh`.

## Outcome

Landed in `sdk/kerlico/ip_stack/ip_stack.{hpp,cpp}`, `sdk/kerlico/bgp/{bgp_config.hpp,bgp.hpp,bgp.cpp}`, `sdk/kerlico/server/{config.hpp,config.cpp,port_forward.hpp,port_forward.cpp,server.cpp}`, `tests/bgp_nitrogen_mesh.cpp`, `docs/architecture.md`, and `docs/optimization.md`. WAN exit NAT (`bgp.egress` and `"outbound": "overlay"`) was intentionally excluded so BGP routing remains purely internal L3 reachability across the cluster.
