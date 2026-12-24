# Kerlico

A multi-protocol proxy **server**, written in C++20. It builds one executable, `kerlico-server`. Clients are any standard external implementation (Xray, sing-box, Hysteria 2, shadowsocks-rust, mita / mihomo, WireGuard, OpenVPN, …).

This is the main repository. It holds the SDK every protocol builds against and the integration tests. Each protocol lives in its own repository and is included here as a git submodule.

```mermaid
flowchart LR
    subgraph MAIN["kerlico/kerlico"]
        SDK["sdk/<br/>core · dns · outbound · ip_stack<br/>module contract · server"]
        BIN["kerlico-server"]
    end
    subgraph P["protocol repositories (protocols/*)"]
        socks & shadowsocks & anytls & mieru & hysteria2 & vless & wireguard & openvpn
    end
    P -->|"build against"| SDK
    BIN --> SDK
    BIN -->|"links every module"| P
```

## Protocols

| Repository | Server inbound | Landing |
|---|---|---|
| [`socks`](https://github.com/kerlico/socks) | SOCKS5 `noauth` / `password`, CONNECT + UDP ASSOCIATE | yes |
| [`shadowsocks`](https://github.com/kerlico/shadowsocks) | `ss2022` (SIP022 2022-blake3-*) and classic AEAD `ss`, TCP + UDP | yes |
| [`vless`](https://github.com/kerlico/vless) | `vless + tcp + XTLS-Vision + REALITY`, `vless + xhttp + REALITY`, CommandMux / XUDP | yes |
| [`anytls`](https://github.com/kerlico/anytls) | `AnyTLS + TLS`, `AnyTLS + ShadowTLS v1/v2/v3`, UoT v1/v2 | yes |
| [`mieru`](https://github.com/kerlico/mieru) | mieru over TCP / UDP, interoperable with official `mita` | yes |
| [`hysteria2`](https://github.com/kerlico/hysteria2) | Hysteria 2 (QUIC/HTTP3, UDP datagrams, Salamander) | yes |
| [`wireguard`](https://github.com/kerlico/wireguard) | WireGuard Noise_IKpsk2 + user-space IPv4/IPv6 stack | yes |
| [`openvpn`](https://github.com/kerlico/openvpn) | `openvpn + tcp` (TLS-Crypt, AEAD data channel) | no |

Landings are named endpoints with ordered failover policies (`landingPolicies`), plus node-level `landingAccess` isolation.

## Build

```bash
git clone --recurse-submodules https://github.com/kerlico/kerlico.git
cd kerlico
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j8
ctest --test-dir build --output-on-failure
./build/kerlico-server -c config.json      # -t checks a config, -v prints version and modules
```

In an existing clone, run `git submodule update --init` first. Leave a protocol out with `-DKERLICO_WITH_<NAME>=OFF`, for example `-DKERLICO_WITH_OPENVPN=OFF`.

Each protocol repository also builds on its own into a single-protocol `kerlico-<name>-server`; see that repository's README.

## Documentation

- [docs/architecture.md](docs/architecture.md): the overall design, covering nodes, exits, multi-landing, DNS, the API, and repository layout.
- [docs/optimization.md](docs/optimization.md): data-plane techniques, pitfalls and measured baselines.
- [docs/standards.md](docs/standards.md): repository layout and documentation rules for every Kerlico repository.
- [docs/plans/](docs/plans/) and [docs/adr/](docs/adr/): work plans and architecture decisions.

## Branches

- `main`: the C++20 server.
- `archive/rust`: the old Rust implementation (frozen).
- `archive/unsupported-combinations`: earlier history from before the protocol set was trimmed (frozen).

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
