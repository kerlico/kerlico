# Listener shutdown and data paths in six protocols

- Status: done
- Owner: Kerlico maintainers
- Repositories: kerlico/kerlico, kerlico/socks, kerlico/shadowsocks, kerlico/anytls, kerlico/hysteria2, kerlico/wireguard, kerlico/openvpn, kerlico/mieru

## Goal

Remove the listener shutdown races and reduce measured per-request work in six protocols and the SDK. Preserve wire compatibility, routing, resolver behavior, timeout handling and TCP half-close semantics.

## Context

The [sanitizer investigation](2026-12-24-sanitizers-and-linux-io.md) identified descriptor races in the shared DNS service and several inbounds. The [optimization guide](../optimization.md#7-migration-checklist-for-other-protocols-pitfalls-and-measured-baselines) lists candidate techniques. Each repository needs evidence from its own data path. Results from one carrier or direction do not establish gains for another.

## Design

```mermaid
flowchart LR
    Shared["SDK listener lifetime and DNS cache"] --> Pins["Test existing protocol pins"]
    Pins --> Standalone["Test each candidate with the local SDK"]
    Baseline["Same-host baseline"] --> Compare["Compare matched workloads"]
    Standalone --> Compare
    Compare --> Review["Review changes in each owning repository"]
    Review --> Update["Pin merged protocol commits separately"]
    Update --> Full["Repeat assembled tests and record results"]
```

Verify the SDK against the existing pins first. Then test candidate protocols independently against the same SDK. Keep socket ownership with each node and use the [shared stop signal](../architecture.md#listener-lifetime) for blocking listener loops. Leave the user-space IP stack's packet ownership contract unchanged.

## Steps

- [x] Add interruptible listener waits and drain active DNS clients in the SDK. Exercise concurrent waiters, incomplete TCP requests, repeated stops and restart.
- [x] Compare DNS cache allocations for short and long names. Check both address families, the name length boundary and upstream query counts.
- [x] Share [borrowed packet inspection](../architecture.md#borrowed-ip-packets) in the SDK. Compare the original vector and span interfaces on valid, padded and malformed IPv4 and IPv6 packets.
- [x] Verify the assembled server and all eight pinned protocols against the SDK, including the two unchanged protocols.
- [x] SOCKS — check accept shutdown, UDP association retirement and relay copies. Test both authentication modes and TCP half-close.
- [x] Shadowsocks — check simultaneous large first writes, short reads from authenticated buffers and bounded UDP delivery. Test classic and 2022 framing separately.
- [x] AnyTLS — compare bounded frame reads and batching of ready writes. Test ordinary TLS, ShadowTLS and UDP encapsulation independently.
- [x] Hysteria 2 — check QUIC fragment accounting and callback buffer lifetimes under short writes, backpressure and FIN.
- [x] WireGuard — measure packet allocation and transfer between the IP stack and the existing wire buffer. Check peer isolation and packet delivery.
- [x] OpenVPN — check TCP accept shutdown, session cleanup and reuse of the wire buffer across writes. Exercise partial records and reconnects.
- [x] Retest the SDK and six protocols alongside the mieru descriptor fixes and unchanged VLESS in an assembled candidate build.
- [x] Merge reviewed changes in their owning repositories, update the main repository's pins in separate commits and rerun the assembled tests.

## Verification

From the main checkout with initialized submodules, run the following against the original and updated pins. Expect every build to succeed and each test suite to pass.

```bash
set -e
cmake -S . -B build
cmake --build build -j2
ctest --test-dir build --output-on-failure --no-tests=error
for p in socks shadowsocks anytls mieru hysteria2 vless wireguard openvpn; do
  cmake -S "protocols/$p" -B "build-$p" -DKERLICO_SDK_DIR="$PWD"
  cmake --build "build-$p" -j2
  ctest --test-dir "build-$p" --output-on-failure --no-tests=error
done
```

For a candidate, point the standalone configure command at its independent checkout and use a fresh build directory. Repeat [the separate sanitizer runs](2026-12-24-sanitizers-and-linux-io.md#verification) and the [load and leak checks](../optimization.md#73-verification-discipline-and-the-measured-mieru-gains-as-a-yardstick). Record the revision, host platform, client, transport, direction, stream count, duration, achieved rate, user and system CPU, maximum RSS and errors. Report unsupported scenarios and noisy results separately.

## Outcome

### Original protocol pins

On macOS arm64, the assembled build passed 31/31 tests with the protocol pins from `6b9a82a`. The eight standalone builds passed 21/21 tests in total. They reused the same vendored BoringSSL archives as the full build. The standalone QUIC build also reused its vendored lsquic archive.

The `listener`, `dns` and `ip_stack` executables passed separate TSan and ASan + UBSan runs. The macOS `leaks` tool reported zero leaked bytes for each. The four pinned tunnel tests passed ASan + UBSan. Under TSan, `wg`, `wg_inbound` and `openvpn` passed. The `openvpn_inbound` test reproduced the known listener race between `stop` and `accept_loop` at pin `99ac528`.

On the same platform with AppleClang and `-O3`, a local microbenchmark counted calls to `operator new` in 200,000 warm `DnsResolver::resolve` calls per run. An in-process exchange hook supplied one A and one AAAA answer on warm-up for each name. In five paired runs, each name required only those two upstream calls per run. At 40 bytes per normalized name the count fell from three to two allocations per lookup. At 10 bytes it stayed at two. The two result vectors still allocate. This measurement excludes network I/O.

### Candidate build

The three assembled builds used SDK sources identical to `d38b510`. Each merged protocol commit has the previous pin as its first parent, the tested revision as its second parent and the same source tree as the tested revision. VLESS stayed at its original pin. Each standalone Release build used the same SDK sources and registered just its own module.

| Module | Tested revision | Final pin | Standalone tests passed |
|---|---|---|---:|
| SOCKS | `b5e6a02` | `3cab9dd` | 5/5 |
| Shadowsocks | `918d7b4` | `4a33878` | 4/4 |
| AnyTLS | `3bae71f` | `c1194ca` | 1/1 |
| Hysteria 2 | `ae88e8d` | `65ce4af` | 1/1 |
| WireGuard | `6cb2615` | `6b7e6a4` | 2/2 |
| OpenVPN | `8b1d7f6` | `89c38a4` | 2/2 |
| mieru | `1f9e360` | `00c4a27` | 3/3 |
| VLESS | `aec22d9` | `aec22d9` | 5/5 |

On macOS arm64 with assertions enabled, Release passed 23/23 standalone tests and 34/34 assembled tests (48.88 s assembled). All eight examples passed configuration checks in both layouts. The assembled server registered all eight modules. The [sanitizer runs](2026-12-24-sanitizers-and-linux-io.md#outcome) also passed, including `openvpn_inbound`.

### Final pins

A fresh default build from the checked-out submodules rebuilt BoringSSL and lsquic and passed 34/34 tests in 50.45 s on macOS arm64. The server registered all eight modules and accepted all eight example configurations.

The [local measurements](../optimization.md#76-local-protocol-measurements) cover six protocols on macOS and SOCKS UDP on Linux. They include earlier development revisions where indicated. Linux sanitizer runs and direct verification of the VLESS and mieru backends remain in the [separate plan](2026-12-24-sanitizers-and-linux-io.md).
