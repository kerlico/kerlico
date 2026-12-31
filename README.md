# Kerlico

[English](README.md) · [简体中文](README.zh-CN.md)

Kerlico is a C++20 proxy server. A single `kerlico-server` process can run multiple inbound nodes with independent credentials, routes and default exits. It works with external clients including Xray, sing-box, Hysteria 2, shadowsocks-rust, mita, mihomo, WireGuard and OpenVPN. Servers can also exchange IPv4 and IPv6 routes over MP-BGP across autonomous systems.

## Protocols

| Repository | Supported transport and features | Inbound | Landing | Peer link |
| --- | --- | --- | --- | --- |
| [SOCKS5](https://github.com/kerlico/socks) | `noauth` or `password`, CONNECT and UDP ASSOCIATE | Yes | Yes | No |
| [Shadowsocks](https://github.com/kerlico/shadowsocks) | SIP022 `2022-blake3-*` and classic AEAD over TCP and UDP | Yes | Yes | No |
| [VLESS](https://github.com/kerlico/vless) | TCP with XTLS-Vision and REALITY, XHTTP with REALITY, VLESS Encryption (`mlkem768x25519plus` over raw TCP, `h2c` XHTTP or inside REALITY), CommandMux and XUDP | Yes | Yes | No |
| [AnyTLS](https://github.com/kerlico/anytls) | TLS, ShadowTLS v1/v2/v3 and UoT v1/v2 | Yes | Yes | No |
| [mieru](https://github.com/kerlico/mieru) | TCP and UDP, interoperable with `mita` | Yes | Yes | No |
| [Hysteria 2](https://github.com/kerlico/hysteria2) | QUIC, HTTP/3, UDP datagrams and Salamander | Yes | Yes | No |
| [WireGuard](https://github.com/kerlico/wireguard) | `Noise_IKpsk2` and a user-space IPv4/IPv6 stack | Yes | Yes | No |
| [OpenVPN](https://github.com/kerlico/openvpn) | OpenVPN 2.x over TCP with mutual TLS and an AEAD data channel | Yes | No | No |
| [Nitrogen](https://github.com/kerlico/nitrogen) | Authenticated TCP links, direct or through a landing selected with `via` | No | No | Yes |

A landing is a named upstream proxy. A node's `landingAccess` limits which endpoints it can use. Each `landingPolicies` entry specifies an ordered failover sequence. Peer links (`links`) carry IP packets and control channels for the SDK's MP-BGP router (`bgp`).

## Build and check the server

Install Git, CMake 3.22 or newer, C and C++20 compilers, zlib development files and the `openssl` CLI. CMake builds the bundled BoringSSL during configuration.

```bash
git clone --recurse-submodules https://github.com/kerlico/kerlico.git
cd kerlico
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-server --version
./build/kerlico-server -t -c protocols/socks/examples/config.json
```

After switching revisions, run `git submodule update --init --recursive`. To omit a protocol, set its CMake option at configuration time, for example `-DKERLICO_WITH_OPENVPN=OFF`. Check `--version` for the list of registered modules.

`-t` validates the shared configuration and checks the roles of the configured aliases. It opens no listeners or outbound connections. Startup still checks protocol settings, certificate files and address availability. Supply your own configuration to start the server.

```bash
./build/kerlico-server -c config.json
```

## Build one protocol

```mermaid
flowchart LR
    Full["kerlico-server"] --> Modules["Pinned modules in protocols/"]
    Single["kerlico-socks-server"] --> Socks["SOCKS5 module"]
    Modules --> SDK["Shared SDK"]
    Socks --> SDK
```

The main repository owns the SDK and integration tests. Each protocol has its own repository and builds against the same SDK. To test a local SDK change with SOCKS5, run these commands from the main checkout.

```bash
git submodule update --init --recursive -- protocols/socks
cmake -S protocols/socks -B build-socks -DKERLICO_SDK_DIR="$PWD"
cmake --build build-socks -j8
ctest --test-dir build-socks --output-on-failure --no-tests=error
./build-socks/kerlico-socks-server --version
```

In a standalone checkout, set `KERLICO_SDK_DIR` to the absolute path of the main checkout or its `sdk/` directory. Otherwise CMake fetches the SDK from `kerlico/kerlico` without protocol submodules. Use `-DKERLICO_SDK_REF=<ref>` for a branch or tag (default `main`). Use a fresh build directory when changing SDK sources.

Both binaries report the SDK version by default. For a standalone protocol release, pass `-DKERLICO_SERVER_VERSION=1.2.3` without the tag's `v` prefix. The full server always reports the SDK version.

## Documentation

See the [documentation index](docs/README.md) for [architecture](docs/architecture.md), [optimization](docs/optimization.md), [repository standards](docs/standards.md), protocol designs, plans and decisions.

Development targets `main`. The Rust implementation in `archive/rust` and earlier protocol combinations in `archive/unsupported-combinations` are frozen.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
