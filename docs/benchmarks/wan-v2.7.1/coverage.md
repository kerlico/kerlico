# European coverage by protocol

Of the 77 planned cases, **31 have a recorded attempt**, **13 have a primary rate** and **5 have a complete four-rate session** on at least one server. The two-server totals are 3 under strict criteria, 0 with a common client and 1 with alternate settings. The [case ledger](coverage-cases.csv) lists the individual workloads, original scope, interruptions and level counts. Each workload counts once per column regardless of retries.

## Measured cases

| Protocol | Plan | Attempted | Primary rate | Separate rate | Complete | Strict | Common | Alternate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| AnyTLS | 16 | 10 | 0 | 2 | 0 | 0 | 0 | 0 |
| Hysteria 2 | 4 | 2 | 2 | 0 | 1 | 0 | 0 | 1 |
| Mieru | 4 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| OpenVPN | 12 | 6 | 0 | 0 | 0 | 0 | 0 | 0 |
| Shadowsocks | 16 | 5 | 5 | 0 | 3 | 3 | 0 | 0 |
| SOCKS | 4 | 2 | 2 | 0 | 1 | 0 | 0 | 0 |
| VLESS | 17 | 4 | 3 | 0 | 0 | 0 | 0 | 0 |
| WireGuard | 4 | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| Total | 77 | 31 | 13 | 2 | 5 | 3 | 0 | 1 |

An attempt includes a skip before probes. A primary rate requires a selected steady window in the [primary ledger](paired.csv), which retains eligible flagged windows. A separate rate requires a steady window with zero status and matching receipts after twelve probes in the [separate tests](separate-tests.md). These columns can overlap. Separate results add no primary positions. Complete requires a successful primary R4 with twelve probes, two warm-ups, eight confirmed windows and clean exits. A shutdown failure can leave eight observed rates without a complete session.

The final three columns require [complete sessions on both servers](full-comparisons.md) with matching measurement series. Strict uses the dual implementation group. Common uses a shared test client. Hysteria 2 uses different server congestion controls, BBRv3 medium on Kerlico and standard BBR upstream. Its alternate observations cannot establish a ranking.

## Remaining work by stage

These five stages partition each protocol’s plan. No primary rate includes probe-only cases and cases with results only in separate tests. Partial has primary rates without a complete R4. Unpaired has a complete R4 on at least one server without a matching pair. Paired includes alternate configurations.

| Protocol | Untried | No primary rate | Partial | Unpaired | Paired |
| --- | ---: | ---: | ---: | ---: | ---: |
| AnyTLS | 6 | 10 | 0 | 0 | 0 |
| Hysteria 2 | 2 | 0 | 1 | 0 | 1 |
| Mieru | 3 | 1 | 0 | 0 | 0 |
| OpenVPN | 6 | 6 | 0 | 0 | 0 |
| Shadowsocks | 11 | 0 | 2 | 0 | 3 |
| SOCKS | 2 | 0 | 1 | 1 | 0 |
| VLESS | 13 | 1 | 3 | 0 | 0 |
| WireGuard | 3 | 0 | 1 | 0 | 0 |
| Total | 46 | 18 | 8 | 1 | 4 |

## Levels requested and passed

Each cell gives cases passed / requested / untried on either server across all field series, including separate tests. Each level is an independent session. R0 checks four probes. R1 through R4 request the first one through four rates in order, 35, 105, 525 and 955 Mbit/s. A higher level does not imply a lower one ran.

| Protocol | Plan | R0 | R1 | R2 | R3 | R4 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| AnyTLS | 16 | 10 / 10 / 6 | 2 / 5 / 11 | 0 / 0 / 16 | 0 / 0 / 16 | 0 / 0 / 16 |
| Hysteria 2 | 4 | 1 / 1 / 3 | 2 / 2 / 2 | 0 / 0 / 4 | 0 / 0 / 4 | 1 / 2 / 2 |
| Mieru | 4 | 1 / 1 / 3 | 0 / 1 / 3 | 0 / 0 / 4 | 0 / 0 / 4 | 0 / 0 / 4 |
| OpenVPN | 12 | 6 / 6 / 6 | 0 / 1 / 11 | 0 / 0 / 12 | 0 / 0 / 12 | 0 / 0 / 12 |
| Shadowsocks | 16 | 3 / 3 / 13 | 5 / 5 / 11 | 0 / 0 / 16 | 0 / 0 / 16 | 3 / 4 / 12 |
| SOCKS | 4 | 1 / 1 / 3 | 1 / 2 / 2 | 0 / 0 / 4 | 0 / 0 / 4 | 1 / 1 / 3 |
| VLESS | 17 | 1 / 2 / 15 | 0 / 3 / 14 | 0 / 0 / 17 | 0 / 0 / 17 | 0 / 0 / 17 |
| WireGuard | 4 | 1 / 1 / 3 | 1 / 1 / 3 | 0 / 0 / 4 | 0 / 0 / 4 | 0 / 1 / 3 |
| Total | 77 | 24 / 25 / 52 | 11 / 20 / 57 | 0 / 0 / 77 | 0 / 0 / 77 | 5 / 8 / 69 |

## Primary positions and complete cases by server

Each case has eight positions across four targets and two directions. The first four measurement columns count positions. Matched counts same-schedule primary comparisons. Alternate counts positions with both rates under different settings. The last two columns count cases with a complete R4 on that server.

| Protocol | Positions | Kerlico | Upstream | Matched | Alternate | Kerlico R4 | Upstream R4 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| AnyTLS | 128 | 0 | 0 | 0 | 0 | 0 | 0 |
| Hysteria 2 | 32 | 16 | 10 | 0 | 10 | 1 | 1 |
| Mieru | 32 | 0 | 0 | 0 | 0 | 0 | 0 |
| OpenVPN | 96 | 0 | 0 | 0 | 0 | 0 | 0 |
| Shadowsocks | 128 | 31 | 28 | 26 | 0 | 3 | 3 |
| SOCKS | 32 | 10 | 0 | 0 | 0 | 1 | 0 |
| VLESS | 136 | 6 | 0 | 0 | 0 | 0 | 0 |
| WireGuard | 32 | 1 | 2 | 0 | 0 | 0 | 0 |
| Total | 616 | 64 | 40 | 26 | 10 | 5 | 4 |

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

[Separate UDP records](field-evidence.md) count toward attempts and requested levels only within their own build. They add no primary windows.

## Separate steady windows

The session result includes warm-ups and shutdown. A timing warning during warm-up can leave two confirmed steady windows in a failed session. Each row retains one confirmed window and the session outcome. The rates measure bytes received within the scheduled second. Unsubmitted bytes never entered the connection. Late bytes arrived after the window. No value in this table contributes to the primary ledger.

| Case | Client | Server | Level | Session | Target Mbit/s | Direction | On-time Mbit/s | Unsubmitted B | Late B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| anytls.shadowtls-v1.tcp | reference | kerlico | R1 | ok | 35 | down | 35.000000 | 0 | 0 |
| anytls.shadowtls-v1.tcp | reference | kerlico | R1 | ok | 35 | up | 18.087936 | 1753560 | 360448 |
| anytls.tls.tcp | bilateral | kerlico | R1 | ok | 35 | down | 35.000000 | 0 | 0 |
| anytls.tls.tcp | bilateral | kerlico | R1 | ok | 35 | up | 19.136512 | 1655256 | 327680 |
| anytls.tls.tcp | bilateral | upstream | R1 | failed | 35 | down | 35.000000 | 0 | 0 |
| anytls.tls.tcp | bilateral | upstream | R1 | failed | 35 | up | 20.447232 | 1556952 | 262144 |
