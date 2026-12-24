# kerlico/openvpn

OpenVPN 2.x server inbound for [Kerlico](https://github.com/kerlico/kerlico), interoperable with official OpenVPN 2.x clients — **inbound only, no landing role**:

- **`openvpn + tcp` carrier** with mutual TLS (X.509 Common Name as the user identity).
- **`key_method 2`** key derivation: RFC 5705 `EXPORTER-OpenVPN-datakeys` tls-ekm and the classic `openvpn_PRF`; AES-256-GCM and CHACHA20-POLY1305 data channels.
- **Built-in user-space IPv4/IPv6 stack** (shared with wireguard, from the SDK): inner TCP / UDP / ICMPv4 flows relay through `kerlico-outbound`.

Server inbound alias: `openvpn`. Landing role: none.

## Build and test

```bash
cmake -S . -B build -DKERLICO_SDK_DIR=<path to a kerlico checkout>   # omit to fetch kerlico/kerlico
cmake --build build -j8
ctest --test-dir build --output-on-failure
./build/kerlico-openvpn-server -t -c examples/config.json   # check a config
./build/kerlico-openvpn-server -c examples/config.json
```

The example config expects `ca.pem` / `cert.pem` / `key.pem` next to it; replace them with your own PKI.

## Documentation

- [docs/design.md](docs/design.md): wire format, lifecycle, configuration.
- [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md): overall design.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
