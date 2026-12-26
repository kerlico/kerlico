# European coverage by protocol

Of the 77 planned cases, **47 have a recorded attempt**, **15 have a primary rate** and **7 have a complete four-rate session** on at least one server. The two-server totals are 3 under strict criteria, 0 with a common client and 1 with alternate settings. The [case ledger](coverage-cases.csv) lists the individual workloads, original scope, interruptions and level counts. Each workload counts once per column regardless of retries.

## Measured cases

| Protocol | Plan | Attempted | Primary rate | Separate rate | Complete | Strict | Common | Alternate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| AnyTLS | 16 | 10 | 0 | 2 | 0 | 0 | 0 | 0 |
| Hysteria 2 | 4 | 3 | 2 | 0 | 1 | 0 | 0 | 1 |
| Mieru | 4 | 2 | 0 | 1 | 0 | 0 | 0 | 0 |
| OpenVPN | 12 | 12 | 0 | 0 | 0 | 0 | 0 | 0 |
| Shadowsocks | 16 | 10 | 7 | 2 | 5 | 3 | 0 | 0 |
| SOCKS | 4 | 2 | 2 | 0 | 1 | 0 | 0 | 0 |
| VLESS | 17 | 5 | 3 | 0 | 0 | 0 | 0 | 0 |
| WireGuard | 4 | 3 | 1 | 0 | 0 | 0 | 0 | 0 |
| Total | 77 | 47 | 15 | 5 | 7 | 3 | 0 | 1 |

An attempt includes a skip before probes. A primary rate requires a selected steady window in the [primary ledger](paired.csv), which retains eligible flagged windows. A separate rate requires a successful [separate test](#separate-field-rate-coverage) with a confirmed steady window in each direction at the same target. These columns can overlap. Separate results add no primary positions. Complete requires a successful primary R4 with twelve probes, two warm-ups, eight confirmed windows and clean exits. A shutdown failure can leave eight observed rates without a complete session.

The final three columns require [complete sessions on both servers](full-comparisons.md) with matching measurement series. Strict uses the dual implementation group. Common uses a shared test client. Hysteria 2 uses different server congestion controls, BBRv3 medium on Kerlico and standard BBR upstream. Its alternate observations cannot establish a ranking.

## Remaining work by stage

These five stages partition each protocol’s plan. No primary rate includes probe-only cases and cases with results only in separate tests. Partial has primary rates without a complete R4. Unpaired has a complete R4 on at least one server without a matching pair. Paired includes alternate configurations.

| Protocol | Untried | No primary rate | Partial | Unpaired | Paired |
| --- | ---: | ---: | ---: | ---: | ---: |
| AnyTLS | 6 | 10 | 0 | 0 | 0 |
| Hysteria 2 | 1 | 1 | 1 | 0 | 1 |
| Mieru | 2 | 2 | 0 | 0 | 0 |
| OpenVPN | 0 | 12 | 0 | 0 | 0 |
| Shadowsocks | 6 | 3 | 2 | 2 | 3 |
| SOCKS | 2 | 0 | 1 | 1 | 0 |
| VLESS | 12 | 2 | 3 | 0 | 0 |
| WireGuard | 1 | 2 | 1 | 0 | 0 |
| Total | 30 | 32 | 8 | 3 | 4 |

## Levels requested and passed

Each cell gives cases passed / requested / untried on either server across all field series, including separate tests. Each level is an independent session. R0 checks four probes. R1 through R4 request the first one through four rates in order, 35, 105, 525 and 955 Mbit/s. A higher level does not imply a lower one ran.

| Protocol | Plan | R0 | R1 | R2 | R3 | R4 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| AnyTLS | 16 | 10 / 10 / 6 | 2 / 6 / 10 | 0 / 0 / 16 | 0 / 0 / 16 | 1 / 1 / 15 |
| Hysteria 2 | 4 | 2 / 2 / 2 | 2 / 2 / 2 | 0 / 0 / 4 | 0 / 0 / 4 | 1 / 2 / 2 |
| Mieru | 4 | 1 / 2 / 2 | 1 / 1 / 3 | 0 / 0 / 4 | 0 / 0 / 4 | 0 / 0 / 4 |
| OpenVPN | 12 | 12 / 12 / 0 | 0 / 1 / 11 | 0 / 0 / 12 | 0 / 0 / 12 | 0 / 0 / 12 |
| Shadowsocks | 16 | 5 / 5 / 11 | 8 / 9 / 7 | 0 / 0 / 16 | 0 / 0 / 16 | 5 / 7 / 9 |
| SOCKS | 4 | 1 / 1 / 3 | 1 / 2 / 2 | 0 / 0 / 4 | 0 / 0 / 4 | 1 / 1 / 3 |
| VLESS | 17 | 1 / 3 / 14 | 0 / 3 / 14 | 0 / 0 / 17 | 0 / 0 / 17 | 0 / 0 / 17 |
| WireGuard | 4 | 2 / 3 / 1 | 1 / 2 / 2 | 0 / 0 / 4 | 0 / 0 / 4 | 0 / 1 / 3 |
| Total | 77 | 34 / 38 / 39 | 15 / 26 / 51 | 0 / 0 / 77 | 0 / 0 / 77 | 8 / 12 / 65 |

## Primary positions and complete cases by server

Each case has eight positions across four targets and two directions. The first four measurement columns count positions. Matched counts same-schedule primary comparisons. Alternate counts positions with both rates under different settings. The last two columns count cases with a complete R4 on that server.

| Protocol | Positions | Kerlico | Upstream | Matched | Alternate | Kerlico R4 | Upstream R4 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| AnyTLS | 128 | 0 | 0 | 0 | 0 | 0 | 0 |
| Hysteria 2 | 32 | 16 | 10 | 0 | 10 | 1 | 1 |
| Mieru | 32 | 0 | 0 | 0 | 0 | 0 | 0 |
| OpenVPN | 96 | 0 | 0 | 0 | 0 | 0 | 0 |
| Shadowsocks | 128 | 53 | 35 | 26 | 0 | 5 | 3 |
| SOCKS | 32 | 10 | 0 | 0 | 0 | 1 | 0 |
| VLESS | 136 | 6 | 0 | 0 | 0 | 0 | 0 |
| WireGuard | 32 | 1 | 2 | 0 | 0 | 0 | 0 |
| Total | 616 | 86 | 47 | 26 | 10 | 7 | 4 |

## Scope and interruptions

The [original Windows mapping](native.md) identified two-server candidates and Kerlico references. The remaining cases needed a platform helper, required a separate association or used an unsupported composition. This describes the original mapping even when a separate test later ran.

| Protocol | Candidates | Reference | Helper missing | Separate association | Unsupported composition |
| --- | ---: | ---: | ---: | ---: | ---: |
| AnyTLS | 4 | 0 | 0 | 0 | 12 |
| Hysteria 2 | 4 | 0 | 0 | 0 | 0 |
| Mieru | 4 | 0 | 0 | 0 | 0 |
| OpenVPN | 0 | 0 | 12 | 0 | 0 |
| Shadowsocks | 16 | 0 | 0 | 0 | 0 |
| SOCKS | 0 | 2 | 0 | 2 | 0 |
| VLESS | 17 | 0 | 0 | 0 | 0 |
| WireGuard | 4 | 0 | 0 | 0 | 0 |
| Total | 49 | 2 | 12 | 2 | 12 |

The case ledger retains distinct stop reasons across retries, including earlier failures on cases that later passed. A resource stop describes conditions during a test. It cannot establish protocol support or a throughput limit. See the [primary records](european-field.jsonl) and [separate tests](separate-tests.md) for endpoint evidence.

In Shadowsocks AES-128-GCM UDP, Kerlico attempt 6 stopped at the UDP gap limit during the 525 Mbit/s upload (step 6). Both endpoints reported status 13. The sender submitted 51,543 frames. The receiver recorded 23,623, leaving 27,920 missing. A further 3,773,400 planned bytes were never submitted. The 525 Mbit/s download and both 955 Mbit/s windows never started. The [window ledger](european-windows.csv) retains the partial result.

[Separate transport records](field-evidence.md) count toward attempts and requested levels only within their own build. They add no primary windows.

## Separate field rate coverage

K means Kerlico and U means upstream. Each target column counts successful sessions with twelve probes and confirmed upload and download steady windows at that target in Mbit/s. Each pair needs matching receipts, zero status on both endpoints and clean exits. A session can cover several targets. Qualified counts it once. Each build stays separate from the primary ledger.

Earlier drafts counted individual confirmed windows even when a session failed. The separate rate column above now uses the stricter session rule. Warnings count sessions with timing status 14 and can overlap failures. Failed counts unsuccessful sessions except skips. Failed-session windows counts confirmed individual steady windows retained from those attempts. Probe traffic and warm-ups never count as rates. The last column explains missing rates within each group.

| Protocol | Build | Server | 35 | 105 | 525 | 955 | Qualified | Warnings | Failed | Skipped | Failed-session windows | No rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| AnyTLS | win-eu-gated-native-b16c9793 | K | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | warmup UDP gaps |
| AnyTLS | win-eu-gated-native-b16c9793 | U | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | warmup UDP gaps |
| AnyTLS | win-eu-gated-shadow-2d24a32a | K | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 1 | 0 | memory pressure, warmup UDP gaps |
| OpenVPN | win-eu-drain-v1 | K | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 1 | 0 | endpoint exit, memory pressure |
| AnyTLS | win-eu-fin-arms-03647b77 | K | 2 | 1 | 1 | 1 | 2 | 0 | 0 | 0 | 0 | — |
| AnyTLS | win-eu-fin-arms-03647b77 | U | 0 | 0 | 0 | 0 | 0 | 1 | 1 | 0 | 2 | validation |
| Mieru | win-eu-fin-arms-03647b77 | K | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | background CPU |
| Mieru | win-eu-fin-arms-03647b77 | U | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | — |
| AnyTLS | win-eu-fin-shadow-5f121f50 | K | 1 | 0 | 0 | 0 | 1 | 1 | 1 | 1 | 2 | paging, validation |
| AnyTLS | win-eu-fin-v1 | K | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 1 | 0 | stream end, validation |
| Mieru | win-eu-fin-v1 | K | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | background CPU |
| OpenVPN | win-eu-ovpn-6c6a3b20e175 | K | 0 | 0 | 0 | 0 | 0 | 1 | 1 | 1 | 0 | endpoint exit, memory pressure |
| OpenVPN | win-eu-ovpn-6c6a3b20e175 | U | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | R0 only |
| OpenVPN | win-eu-ovpn-7f89e5f4e9b6 | K | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | R0 only |
| OpenVPN | win-eu-ovpn-7f89e5f4e9b6 | U | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | memory pressure |
| Shadowsocks | win-eu-udp-classic-2f3a992b | K | 2 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 | — |
| Shadowsocks | win-eu-udp-classic-2f3a992b | U | 2 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 | — |
| Hysteria 2 | win-eu-udp-ten-7594f914 | K | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | R0 only |
| Hysteria 2 | win-eu-udp-ten-7594f914 | U | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | network |
| WireGuard | win-eu-udp-ten-7594f914 | K | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | stream end |
| VLESS | win-eu-command-62f45c3f | K | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | endpoint exit |
| VLESS | win-eu-xudp-4873a367 | K | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | memory pressure |

## Separate steady windows

Each row gives one confirmed direction. The on-time rate uses receiver bytes in the scheduled second. Unsubmitted bytes never entered the connection. Late bytes arrived after the window. Rows marked no retain the measured values for inspection and contribute nothing to rate coverage. The [field records](field-evidence.md) preserve both endpoints and any missing readings.

| Case | Build | Server | Attempt | Level | Session | Qualified | Target Mbit/s | Direction | On-time Mbit/s | Unsubmitted B | Late B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| anytls.shadowtls-v1.tcp | win-eu-fin-shadow-5f121f50 | kerlico | 2 | R1 | ok | yes | 35 | down | 35.000000 | 0 | 0 |
| anytls.shadowtls-v1.tcp | win-eu-fin-shadow-5f121f50 | kerlico | 2 | R1 | ok | yes | 35 | up | 18.087936 | 1753560 | 360448 |
| anytls.shadowtls-v3.tcp | win-eu-fin-shadow-5f121f50 | kerlico | 2 | R1 | failed | no | 35 | down | 35.000000 | 0 | 0 |
| anytls.shadowtls-v3.tcp | win-eu-fin-shadow-5f121f50 | kerlico | 2 | R1 | failed | no | 35 | up | 22.020096 | 1556952 | 65536 |
| anytls.tls.tcp | win-eu-fin-arms-03647b77 | kerlico | 7 | R1 | ok | yes | 35 | down | 35.000000 | 0 | 0 |
| anytls.tls.tcp | win-eu-fin-arms-03647b77 | kerlico | 7 | R1 | ok | yes | 35 | up | 19.136512 | 1655256 | 327680 |
| anytls.tls.tcp | win-eu-fin-arms-03647b77 | kerlico | 8 | R4 | ok | yes | 35 | down | 35.000000 | 0 | 0 |
| anytls.tls.tcp | win-eu-fin-arms-03647b77 | kerlico | 8 | R4 | ok | yes | 35 | up | 16.777216 | 1393112 | 884736 |
| anytls.tls.tcp | win-eu-fin-arms-03647b77 | kerlico | 8 | R4 | ok | yes | 105 | down | 105.000000 | 0 | 0 |
| anytls.tls.tcp | win-eu-fin-arms-03647b77 | kerlico | 8 | R4 | ok | yes | 105 | up | 84.410368 | 1787272 | 786432 |
| anytls.tls.tcp | win-eu-fin-arms-03647b77 | kerlico | 8 | R4 | ok | yes | 525 | down | 435.683328 | 7330728 | 3833856 |
| anytls.tls.tcp | win-eu-fin-arms-03647b77 | kerlico | 8 | R4 | ok | yes | 525 | up | 317.194240 | 22207400 | 3768320 |
| anytls.tls.tcp | win-eu-fin-arms-03647b77 | kerlico | 8 | R4 | ok | yes | 955 | down | 561.512448 | 43779224 | 5406720 |
| anytls.tls.tcp | win-eu-fin-arms-03647b77 | kerlico | 8 | R4 | ok | yes | 955 | up | 388.235264 | 64750744 | 6094848 |
| anytls.tls.tcp | win-eu-fin-arms-03647b77 | upstream | 2 | R1 | failed | no | 35 | down | 35.000000 | 0 | 0 |
| anytls.tls.tcp | win-eu-fin-arms-03647b77 | upstream | 2 | R1 | failed | no | 35 | up | 20.447232 | 1556952 | 262144 |
| mieru.v3-tcp.tcp | win-eu-fin-arms-03647b77 | upstream | 2 | R1 | ok | yes | 35 | down | 35.000000 | 0 | 0 |
| mieru.v3-tcp.tcp | win-eu-fin-arms-03647b77 | upstream | 2 | R1 | ok | yes | 35 | up | 23.330816 | 1294808 | 163840 |
| shadowsocks.aes-256-gcm.udp | win-eu-udp-classic-2f3a992b | kerlico | 2 | R1 | ok | yes | 35 | down | 35.000000 | 0 | 0 |
| shadowsocks.aes-256-gcm.udp | win-eu-udp-classic-2f3a992b | kerlico | 2 | R1 | ok | yes | 35 | up | 35.000000 | 0 | 0 |
| shadowsocks.aes-256-gcm.udp | win-eu-udp-classic-2f3a992b | upstream | 2 | R1 | ok | yes | 35 | down | 35.000000 | 0 | 0 |
| shadowsocks.aes-256-gcm.udp | win-eu-udp-classic-2f3a992b | upstream | 2 | R1 | ok | yes | 35 | up | 35.000000 | 0 | 0 |
| shadowsocks.chacha20-ietf-poly1305.udp | win-eu-udp-classic-2f3a992b | kerlico | 2 | R1 | ok | yes | 35 | down | 35.000000 | 0 | 0 |
| shadowsocks.chacha20-ietf-poly1305.udp | win-eu-udp-classic-2f3a992b | kerlico | 2 | R1 | ok | yes | 35 | up | 35.000000 | 0 | 0 |
| shadowsocks.chacha20-ietf-poly1305.udp | win-eu-udp-classic-2f3a992b | upstream | 2 | R1 | ok | yes | 35 | down | 35.000000 | 0 | 0 |
| shadowsocks.chacha20-ietf-poly1305.udp | win-eu-udp-classic-2f3a992b | upstream | 2 | R1 | ok | yes | 35 | up | 34.992000 | 1000 | 0 |
