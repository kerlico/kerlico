# Kerlico

A multi-protocol proxy **server**, written in C++20. It builds one executable, `kerlico-server`. Clients are any standard external implementation (Xray, sing-box, Hysteria 2, shadowsocks-rust, mita / mihomo, WireGuard, OpenVPN, …), and Kerlico servers can interconnect as multi-AS (Tier 1 / Tier 2 / downstream) Layer-3 autonomous systems routed over MP-BGP.

This is the main repository. It holds the SDK every protocol builds against and the integration tests. Each protocol lives in its own repository and is included here as a git submodule.

```mermaid
flowchart LR
    subgraph MAIN["kerlico/kerlico"]
        SDK["sdk/<br/>core · dns · outbound · ip_stack<br/>module contract · bgp · server"]
        BIN["kerlico-server"]
    end
    subgraph P["protocol repositories (protocols/*)"]
        socks & shadowsocks & anytls & mieru & hysteria2 & vless & wireguard & openvpn & nitrogen
    end
    P -->|"build against"| SDK
    BIN --> SDK
    BIN -->|"links every module"| P
```

## Protocols

| Repository | Server inbound | Landing | Peer link |
|---|---|---|---|
| [`socks`](https://github.com/kerlico/socks) | SOCKS5 `noauth` / `password`, CONNECT + UDP ASSOCIATE | yes | no |
| [`shadowsocks`](https://github.com/kerlico/shadowsocks) | `ss2022` (SIP022 2022-blake3-*) and classic AEAD `ss`, TCP + UDP | yes | no |
| [`vless`](https://github.com/kerlico/vless) | `vless + tcp + XTLS-Vision + REALITY`, `vless + xhttp + REALITY`, `VLESS Encryption` (`mlkem768x25519plus`, raw TCP / `h2c` XHTTP / layered REALITY), CommandMux / XUDP | yes | no |
| [`anytls`](https://github.com/kerlico/anytls) | `AnyTLS + TLS`, `AnyTLS + ShadowTLS v1/v2/v3`, UoT v1/v2 | yes | no |
| [`mieru`](https://github.com/kerlico/mieru) | mieru over TCP / UDP, interoperable with official `mita` | yes | no |
| [`hysteria2`](https://github.com/kerlico/hysteria2) | Hysteria 2 (QUIC/HTTP3, UDP datagrams, Salamander) | yes | no |
| [`wireguard`](https://github.com/kerlico/wireguard) | WireGuard Noise_IKpsk2 + user-space IPv4/IPv6 stack | yes | no |
| [`openvpn`](https://github.com/kerlico/openvpn) | `openvpn + tcp` (TLS-Crypt, AEAD data channel) | no | no |
| [`nitrogen`](https://github.com/kerlico/nitrogen) | no (top-level `links` TCP responder) | no (top-level `links` dialer, direct or `via` landing) | yes (low-entropy polymorphic TCP carrier) |

Landings are named endpoints with ordered failover policies (`landingPolicies`), plus node-level `landingAccess` isolation. Peer links (`links`) carry L3 IPv4/IPv6 packets and multiplexed control channels for the SDK's protocol-agnostic MP-BGP router (`bgp`).

## Build

Use CMake 3.22 or newer, a C compiler, a C++20 compiler, Git, zlib development files and the `openssl` CLI. The SDK builds the vendored BoringSSL during configuration. Its CMake requirement sets the minimum for clean builds.

```bash
git clone --recurse-submodules https://github.com/kerlico/kerlico.git
cd kerlico
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j8
ctest --test-dir build --output-on-failure
./build/kerlico-server -v
./build/kerlico-server -t -c protocols/socks/examples/config.json
./build/kerlico-server -c config.json      # supply your deployment config
```

After switching revisions in an existing clone, run `git submodule update --init --recursive` to check out the protocol commits pinned by that revision. Pass `-DKERLICO_WITH_OPENVPN=OFF` at configure time to omit OpenVPN, for example. Use `-v` to list the linked modules. The `-t` check parses the shared configuration and verifies that every inbound, landing, and peer link alias supports its configured role in this binary. It opens no listeners and makes no outbound connections. Protocol settings, certificate files and bind availability still require startup checks.

## Build one protocol

From the main repository root, build a single-protocol server against the SDK in the same checkout. Use this form to test SDK changes before they reach `main`.

```bash
git submodule update --init --recursive -- protocols/socks
cmake -S protocols/socks -B build-socks -DKERLICO_SDK_DIR="$PWD"
cmake --build build-socks -j8
ctest --test-dir build-socks --output-on-failure
./build-socks/kerlico-socks-server -v
```

Standalone binaries report the SDK version by default. For a protocol release, add `-DKERLICO_SERVER_VERSION=1.2.3` to the standalone configure command, using the protocol's numeric version without the tag's `v` prefix. The full server always reports the SDK version.

In a separate protocol checkout, set `KERLICO_SDK_DIR` to the absolute path of a Kerlico checkout or its `sdk/` directory. If unset, CMake fetches `kerlico/kerlico` without protocol submodules. The default ref is `main`. Select a branch or tag containing the SDK with `-DKERLICO_SDK_REF=<ref>`. Use a fresh build directory when switching SDK sources.

## Documentation

- [docs/architecture.md](docs/architecture.md): the overall design, covering nodes, exits, multi-landing, peer links, MP-BGP routing, DNS, the API, and repository layout.
- [docs/optimization.md](docs/optimization.md): data-plane techniques, pitfalls and measured baselines.
- [docs/standards.md](docs/standards.md): repository layout and documentation rules for every Kerlico repository.
- [docs/plans/](docs/plans/) and [docs/adr/](docs/adr/): work plans and architecture decisions.

## Branches

- `main`: the C++20 server.
- `archive/rust`: the old Rust implementation (frozen).
- `archive/unsupported-combinations`: earlier history from before the protocol set was trimmed (frozen).

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
