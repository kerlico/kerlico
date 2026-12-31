# Unified Low-Entropy Polymorphic TCP Carrier for Nitrogen

- Status: done
- Owner: kerlico maintainers
- Repositories: kerlico/nitrogen, kerlico/kerlico

## Goal

Replace Nitrogen's three previous wire profiles (`noise`, `ipsec-tcp`, and `gm-ipsec-tcp` along with `third_party/gmssl`) with a single original TCP peer-link protocol for domestic and hybrid inter-node routing that emits low-entropy, signature-free wire bytes (`mean popcount < 3.40`, `> 70%` printable ASCII, all `256` byte values populated, uniform `len % 8` frame lengths, zero TLS/SNI/HTTP/IKETCP headers), resists active probing and replay with zero response bytes, erases inner `1,360` B MTU packet-length spikes via `16 KiB` batch coalescing, and runs at multi-gigabit hardware `AES-256-GCM` + SIMD speed.

## Context

`RFC 9329` (`ipsec-tcp` / `gm-ipsec-tcp`) sends a cleartext `"IKETCP"` prefix and cleartext IKEv2 header on TCP while lacking mainstream adoption on domestic enterprise networks, and unencoded `noise` sends uniform 8-bit random ciphertext (`popcount = 4.0`, `< 38%` printable ASCII) with fixed `98` B / `50` B handshake sizes. Domestic servers without ICP domain filings also cannot expose TLS SNI or HTTP `Host:` headers without triggering cloud/ISP unfiled-domain interception. Pure fixed-alphabet `7-to-8` encoding alone would also leave 128 byte values absent from the 256-byte stream histogram and align every frame to an `8`-byte multiple.

## Design

```mermaid
flowchart LR
    Q["Slot TX Queue<br/>1..32 IP / FEC / BGP records"] --> B["16 KiB Batch Packer +<br/>0x00 Inner Jitter Padding"]
    B --> A["AES-256-GCM / ChaCha20-Poly1305<br/>+ ChaCha20 Masked 24-bit Header AD"]
    A --> L["Keyed 15-to-17 Hybrid Codec +<br/>1B-Granular Printable Outer Suffix"]
    L --> T["TCP Stream<br/>popcount ~3.29, 256/256 bytes, uniform mod-8"]
```

- **Handshake (`M1 -> M2`, 1-RTT PFS)**: pre-authenticates under `K_root = HKDF(linkId, X25519_static || psk)` using a sanitized 12-byte printable-ASCII preamble salt to derive a fresh one-time handshake `LowEntropyTable`, ephemeral X25519 key exchange (`ee`), authenticated `36..99` B printable-ASCII outer suffixes, 2..3-chunk non-8-aligned back-to-back TCP write segmentation, `±300 s` timestamp + two-epoch `4,096`-nonce anti-replay cache, and zero-response tarpit draining on any invalid or replayed probe.
- **Data plane**: coalesces up to `32` ready records (`<= 16,432` B) per AEAD frame (`0 us` hold on single packets), aligns `(plain_len + 19)` to `15` bytes inside the AEAD boundary, encodes `15 -> 17` bytes (`14` bytes via ChaCha20-permuted 128-symbol SWAR + NEON `vqtbl4q_u8` + `1` raw ciphertext byte spliced at a frame-sequence-mixed ChaCha20 lane `0..16`), and appends `0..31` B of printable-ASCII outer suffix.

## Steps

- [x] Implement hybrid `15-to-17` `LowEntropyTable` (`src/low_entropy.{hpp,cpp}`) and 1-RTT sandwich `CarrierSession` (`src/carrier.{hpp,cpp}`) — `kerlico/nitrogen` — verified by `nitrogen_carrier_and_session`
- [x] Unify `NitrogenPeerLink` (`src/session.{hpp,cpp}`) with `32`-record TX coalescing and remove `noise.*`, `ipsec.*`, `gm_crypto.*`, and `third_party/gmssl` — `kerlico/nitrogen` — verified by `nitrogen_link_e2e` and `nitrogen_reliability`
- [x] Mirror into `kerlico/protocols/nitrogen` and update `tests/bgp_nitrogen_mesh.cpp` and docs — `kerlico/kerlico` — verified by full CTest

## Verification

```bash
cmake -S nitrogen -B nitrogen/build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/kerlico/sdk"
cmake --build nitrogen/build -j8
ctest --test-dir nitrogen/build --output-on-failure
./nitrogen/build/kerlico-nitrogen-server -t -c nitrogen/examples/config.json

cmake -S kerlico -B kerlico/build -DCMAKE_BUILD_TYPE=Release
cmake --build kerlico/build -j8
ctest --test-dir kerlico/build --output-on-failure
```

## Outcome

Landed in `kerlico/nitrogen` (`src/low_entropy.{hpp,cpp}`, `src/carrier.{hpp,cpp}`, `src/session.{hpp,cpp}`, `tests/carrier_and_session.cpp`, `tests/link_e2e.cpp`, `tests/reliability.cpp`, `examples/config.json`, `docs/design.md`) and `kerlico/kerlico` (`tests/bgp_nitrogen_mesh.cpp`, `README.md`, `docs/architecture.md`, `docs/optimization.md`).
