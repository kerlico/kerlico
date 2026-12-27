# VLESS Post-Quantum Encryption (`mlkem768x25519plus`)

- Status: done
- Owner: Kerlico maintainers
- Repositories: kerlico/kerlico, kerlico/shadowsocks, kerlico/vless

## Goal

Implement byte-level Xray-core v25/v26 compatible VLESS Encryption (`decryption` on inbound, `encryption` on landing; `mlkem768x25519plus.<native|xorpub|random>.<ttl|1rtt|0rtt>.[<padding>.]<keys...>`) in `kerlico/vless` with full zero-copy reactor, parallel AEAD, and 3-mode `xtls-rprx-vision` `kCommandDirect` integration, while promoting `kerlico-blake3` from `kerlico/shadowsocks` into `sdk/third_party/blake3`.

## Context

`kerlico/vless` previously required `REALITY` on every inbound and landing (`security: "none"` was rejected), and `kerlico-blake3` lived privately inside `kerlico/shadowsocks/third_party/blake3`. Per [`docs/standards.md` §1.3](../standards.md#13-protocol-repositories-only), a dependency used by two protocol repositories belongs in `sdk/third_party/`.

## Design

```mermaid
flowchart LR
    SDK["sdk/third_party/blake3<br/>kerlico-blake3"] --> SS["kerlico/shadowsocks"]
    SDK --> VL["kerlico/vless<br/>src/vless_enc.{hpp,cpp}"]
    VL -->|"native / xorpub (raw TCP)"| RAW["DirectMode::RawSocket<br/>eBPF SOCKHASH / splice()"]
    VL -->|"random (raw TCP)"| XOR["DirectMode::XorHeadersOnly<br/>HeaderXorFilter in place"]
    VL -->|"nested in REALITY"| OUT["DirectMode::KeepOuter<br/>outer TLS 1.3 retained"]
```

Pre-expanded static ML-KEM-768 / X25519 keys and static `AES-256-CTR` relay keys eliminate per-handshake key-schedule overhead. A 16-shard cache-line-aligned `ShardedTicketCache` serves 0-RTT ticket resumption and `nfsKey` replay protection with zero background threads. Steady-state records share `VlessTcpReactorSession` (`io_uring` `PBUF_RING` / `epoll` / `kqueue`) and `ParallelCryptoPool` batch AEAD.

## Steps

- [x] Promote `kerlico-blake3` into `sdk/third_party/blake3` — kerlico/kerlico — clean copy + `CMakeLists.txt` wiring
- [x] Switch `kerlico/shadowsocks` to SDK `kerlico-blake3` — kerlico/shadowsocks — merged in `d7e83f4` (`#4`), standalone `ctest` passes (`5/5`)
- [x] Implement `src/vless_enc.{hpp,cpp}` and unit tests `tests/vless_enc.cpp` — kerlico/vless — parser, crypto, relay chain, 1-RTT/0-RTT tests pass
- [x] Integrate into `inbound.{hpp,cpp}`, `module.cpp`, `examples/config.json`, and `tests/e2e.cpp` — kerlico/vless — merged in `2eab0a7` (`#5`), all 6 standalone gates pass
- [x] Verify bidirectional interop and `2x ABBA` benchmark vs official `Xray-core v26.12.22` — kerlico/vless — `13/13` 2-hop interop green and metrics recorded
- [x] Update docs, bump submodules (`c0a1ca2`, `4335cdf`), bump SDK to `2.9.0`, and verify assembled server — kerlico/kerlico — `Release`, `ASan+UBSan`, `TSan`, standalone, and Linux cross-builds verified

## Verification

- Standalone `kerlico/shadowsocks` (`d7e83f4`, `-DKERLICO_SDK_DIR=<path-to-kerlico>`): `5/5` `ctest`.
- Standalone `kerlico/vless` (`2eab0a7`, `-DKERLICO_SDK_DIR=<path-to-kerlico>`): `Release` `9/9` + `-t -c`, `/usr/bin/leaks` `0 leaks`, `ASan+UBSan` `9/9`, `TSan` `9/9`, Linux `x86_64` and `aarch64` Zig cross-builds.
- Official `Xray-core v26.12.22` bidirectional 2-hop wire interop (`13/13` passed) + `nice -n 15` `2x ABBA` benchmark (`1,000 Mbit/s`, 4 streams, macOS arm64): `1.65x–3.14x` lower total CPU (`user` CPU up to `9.8x` lower on Vision `innerTLS`), `2.8x–4.7x` fewer syscalls/MiB, `3.1x–4.8x` fewer context switches, and `3.81x–5.10x` lower physical memory (`3.08–3.87 MiB` vs `14.66–15.71 MiB`).
- Assembled `kerlico/kerlico` (`2.9.0`): `Release` `41/41` (`64.13 s`) + `-v` (`2.9.0`) + `-t -c protocols/vless/examples/config.json` (`config ok`) + `/usr/bin/leaks` (`server` & `api` `0 leaks`), `ASan+UBSan` `41/41`, `TSan` `41/41`, standalone `shadowsocks` `5/5` / `vless` `9/9` / `socks` `6/6`, Linux `x86_64` Zig cross-build (exit 0).

## Outcome

Implemented `VLESS Encryption` (`mlkem768x25519plus`) in `kerlico/vless` (`2eab0a7`) and promoted shared `kerlico-blake3` into `sdk/third_party/blake3` (`kerlico/shadowsocks` `d7e83f4`). Submodules bumped separately as `c0a1ca2` (`shadowsocks`) and `4335cdf` (`vless`); SDK version bumped to `2.9.0`.
