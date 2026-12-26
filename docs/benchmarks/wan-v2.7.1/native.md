# European client comparison

## Summary

The EU-C plan uses the same Windows client against two server implementations in Japan. The [case map](native-cases.csv) lists 49 candidates for paired measurements, two SOCKS5 TCP references for the Kerlico server only and 26 cases without a matching client. These are eligibility counts. The [primary report](README.md) only includes measured windows. The [earlier European pilot](eu-pilot.md) has a separate ledger.

## Client selection

| Workloads | Count | Windows client | Scope |
|---|---:|---|---|
| Shadowsocks | 16 | Stock sslocal release | Both servers |
| VLESS | 13 | Stock Xray release | Both servers |
| VLESS CommandUdp | 4 | Xray public library adapter | Both servers |
| Hysteria 2 | 4 | Upstream core and obfuscation libraries, fixed loopback binding | Both servers, different congestion control |
| AnyTLS over TLS | 4 | Upstream session library and explicit UDP framing adapters | Both servers |
| WireGuard | 4 | Upstream Go device and user-space network stack | Both servers |
| Mieru | 4 | Upstream client API | Both servers |
| SOCKS5 TCP | 2 | Fixed reference client | Kerlico server only |

The [public revisions](projects.csv) identify the protocol implementations. For a matched case the same client program and measurement build run against both servers. The logical destination and WireGuard source selection depend on the server's fixed verification endpoint. The SOCKS5 reference makes no claim to be an official implementation. The [Japanese client choices](upstream.md) apply to JP-C only.

The four CommandUdp cases use a separate adapter linked to the Xray public library. The stock client selects XUDP at the test destination. The adapter calls the upstream packet codec and transport APIs directly. Both servers use the same client adapter. The upstream server runs the stock Xray program. The original OpenVPN client depends on a Unix tunnel helper. The additional common-client checks below have a separate scope. Twelve AnyTLS cases have no matching integrated ShadowTLS implementation. Two SOCKS5 UDP cases require a TCP control path and a UDP data path. Both passed a [local paired test](controls.md#socks5-udp-setup) on macOS. The Windows field series has no corresponding measurements. These differences establish limits of this fixture. They do not establish a failure of the protocol.

## Timing and accounting

Each rate level starts a fresh connection. Level zero uses four probes only. Higher levels request twelve probes, both warm-ups and all rates through the requested level. Thus a later attempt can repeat earlier targets. The [selection rules](method.md) retain the first eligible observation and each subsequent attempt. Direct comparison requires matched schedules and compatible framing. A measured difference includes both the protocol and the fixture.

The portable client uses Go connection deadlines. It retains the EU drain limits and complete-frame accounting. Its Windows CPU counters cover the measurement process, peak memory is the working set in KiB, and unavailable context-switch counters remain null. The Linux server and client binaries use different clocks and process accounting. No conversion factor normalizes one platform to another. The local bridge byte totals exclude connection proofs, network headers and retransmissions. A path setup adds one 16-byte proof in each direction. Resource counters for the measurement, client, server and bridge represent different processes.

## Local validation

The [local client records](local-native.jsonl) use the portable driver compiled for macOS. The `checks` series contains 90 initial four-probe successes. The `integrated` series repeats those 45 pairs with the final server wrapper and adds two reference checks. All 92 integrated attempts passed with one path setup and 32 proof bytes each. For these 47 cases the integrated series supplies the local statuses in the case map. The other four use the CommandUdp records below. The earlier series remains available for inspection. These runs do not validate the Windows runtime or the WAN path.

The [portable driver controls](local-portable.jsonl) retain 15 separate loopback attempts. Ten exercise TCP and UDP at levels zero through four, two exercise inner TLS, and two use the original client for comparison. One deliberate authentication mismatch produced exit code 2 on both sides. Its `ok` status means the negative test behaved as expected.

The [supplemental CommandUdp records](local-commandudp.jsonl) cover four modes on each server at two levels. All 16 local attempts passed. Level one yielded 32 confirmed window pairs including warm-ups. The client used the upstream decoder on the exact header before sending it. Each header carried command 2 and an empty flow. This observation came from the client only. The Windows build was cross-compiled. All these controls ran on macOS and remain separate from WAN results.

## Linux prerequisites

Both [Linux upstream checks](local-linux-upstream.jsonl) ran WireGuard on one system. Only the client reports preflight exchanges at level zero. Neither attempt measured throughput.

| Attempt | Client probe result | Server events | Child exits | Outer carrier per side |
|---|---|---|---|---|
| 1 | No event, failure cause unknown | None | Unavailable | Unavailable |
| 2 | Four probes passed | None expected | Both measurement and protocol programs exited with zero | One join and 32 proof bytes |

## Additional OpenVPN controls

The [OpenVPN records](local-openvpn.jsonl) cover 12 cases on macOS loopback. The same Go test client ran against Kerlico and OpenVPN Community. It implements key method 2 and checks the negotiated data cipher and key derivation. This is a custom client. The earlier Unix helper constraint applies to the original client. All 24 four-probe checks passed. Four further sessions used AES-256-GCM with the TLS exporter over inner TCP or ChaCha20-Poly1305 with PRF over inner UDP, each with both servers. Both warm-ups and both 35 Mbit/s windows passed in all four sessions. The offered rate does not guarantee that all planned bytes were submitted.

## Additional AnyTLS and ShadowTLS controls

The [ShadowTLS records](local-shadow.jsonl) cover 12 Kerlico self-tests with a separate client combining the AnyTLS session library and sing-shadowtls. There is no official comparison arm. All 12 four-probe checks and 12 follow-up sessions passed on macOS loopback, including 48 paired windows with warm-ups. These records contain the validated series. An earlier development series encountered a shutdown error with no established cause.

Both client projects also produced Windows builds. The local results establish interoperability on the test platform only. Neither series changes the EU-C plan or supplies a WAN rate.
