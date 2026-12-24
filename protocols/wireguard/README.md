# kerlico/wireguard

WireGuard server inbound and landing dialer for [Kerlico](https://github.com/kerlico/kerlico), interoperable with official WireGuard clients (RFC 7764 / wireguard-go):

- **Noise_IKpsk2 handshake** with an in-house BLAKE2s (RFC 7693), TAI64N replay protection and a per-peer replay window.
- **Built-in user-space IPv4/IPv6 TCP/UDP stack** (shared with openvpn, from the SDK): inner flows become ordinary outbound handoffs; ICMPv4 Echo is answered inline.
- **Landing dialer** with WARP `reserved` byte support.

Server inbound aliases: `wg`, `wireguard`. Landing role: yes.

## Build and test

```bash
cmake -S . -B build -DKERLICO_SDK_DIR=<path to a kerlico checkout>   # omit to fetch kerlico/kerlico
cmake --build build -j8
ctest --test-dir build --output-on-failure
./build/kerlico-wireguard-server -t -c examples/config.json   # check a config
./build/kerlico-wireguard-server -c examples/config.json
```

## Documentation

- [docs/design.md](docs/design.md): wire format, lifecycle, configuration.
- [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md): overall design.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
