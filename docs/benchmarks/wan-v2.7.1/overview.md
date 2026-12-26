# Coverage on both routes

Both routes end in Japan. JP-C starts in Japan and EU-C starts in Europe. Kerlico supplied **586 of 1,232 planned windows**. Upstream servers supplied **71 of 880 eligible windows**, including tests with a common client or different congestion control. The [route ledger](route-cases.csv) lists every case on each route. The [European report](coverage.md) also counts separate client tests. The [session evidence](field-evidence.md) gives the original outcomes and relative measurements.

[Upstream scope](#upstream-scope) · [Comparisons](#comparisons) · [Progress by case](#progress-by-case) · [Protocols](#protocols) · [Transports](#transports)

## Sessions and windows

| Route | Server | Attempts | Passed | R0 passed | Selected | Unflagged | In passed sessions | Planned | Missing |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| JP-C | Kerlico | 105 | 47 | 0 | 500 | 487 | 365 | 616 | 116 |
| JP-C | Upstream | 26 | 7 | 2 | 24 | 24 | 20 | 488 | 464 |
| EU-C | Kerlico | 46 | 23 | 8 | 86 | 84 | 60 | 616 | 530 |
| EU-C | Upstream | 27 | 18 | 6 | 47 | 47 | 40 | 392 | 345 |
| Total | Kerlico | 151 | 70 | 8 | 586 | 571 | 425 | 1232 | 646 |
| Total | Upstream | 53 | 25 | 8 | 71 | 71 | 60 | 880 | 809 |

Each attempt counts once, including retries and skips. The [Kerlico coverage file](coverage.csv) counts skips under records and omits them from its attempts column. The [transfer ledger](attempts.csv) omits EU-C probe-only attempts. Its success count therefore excludes the Kerlico R0 passes shown here. Passed counts sessions recorded as successful. R0 checks connectivity and supplies no rate. A selected window is the first eligible steady measurement for one case, target and direction. Unflagged counts selected windows with paired receipts and zero step status. A later failure can leave an unflagged measurement in a failed session. The next column counts selected windows whose entire session passed. The [primary ledger](paired.csv) preserves both statuses. These counts exclude pilots, local tests and separate clients.

## Upstream scope

Each route has 77 Kerlico cases with eight windows per case. The [Japanese fixtures](upstream.md) permit 61 upstream cases and the [European client map](native.md) permits 49. A dash excludes the case from the upstream denominator. A failed preflight leaves eligible positions missing.

| Route | Comparison class | Cases | Planned | Attempts | Passed | Selected | Missing |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| JP-C | Dual, matching settings | 41 | 328 | 21 | 6 | 20 | 308 |
| JP-C | Common client | 16 | 128 | 0 | 0 | 0 | 128 |
| JP-C | Different congestion control | 4 | 32 | 5 | 1 | 4 | 28 |
| JP-C | No matching composition | 12 | 0 | 0 | 0 | — | — |
| JP-C | No unique official implementation | 4 | 0 | 0 | 0 | — | — |
| EU-C | Dual, matching settings | 45 | 360 | 22 | 14 | 37 | 323 |
| EU-C | Different congestion control | 4 | 32 | 5 | 4 | 10 | 22 |
| EU-C | No matching composition | 12 | 0 | 0 | 0 | — | — |
| EU-C | No unique official implementation | 2 | 0 | 0 | 0 | — | — |
| EU-C | SOCKS UDP reference unavailable | 2 | 0 | 0 | 0 | — | — |
| EU-C | Platform helper unavailable | 12 | 0 | 0 | 0 | — | — |

Across both routes, the comparison classes have different denominators. The 352 positions without an upstream arm are outside these totals.

| Comparison class | Eligible | Upstream rates | Missing | Same schedule | R4 strict | R4 common | R4 alternate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Dual, matching settings | 688 | 57 | 631 | 40 | 40 | 0 | 0 |
| Common client | 128 | 0 | 128 | 0 | 0 | 0 | 0 |
| Different congestion control | 64 | 14 | 50 | 0 | 0 | 0 | 8 |

Dual cases use upstream implementations at both endpoints in the upstream arm, including library adapters. These cases can support strict comparisons if their settings and schedules match. The common client keeps the Kerlico test client while changing servers. Hysteria 2 has different server congestion control. The original plan has no matching integrated AnyTLS and ShadowTLS pair. SOCKS has no unique official implementation. Two European SOCKS UDP cases also require a separate association path. The Windows OpenVPN plan lacks a platform helper. [Separate clients](separate-tests.md) keep their own denominators.

## Comparisons

| Route | Both rates | Same schedule | Alternate | Inconclusive | R4 strict | R4 common | R4 alternate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| JP-C | 24 | 14 | 4 | 6 | 16 | 0 | 0 |
| EU-C | 46 | 26 | 10 | 10 | 24 | 0 | 8 |
| Total | 70 | 40 | 14 | 16 | 40 | 0 | 8 |

Same schedule, alternate and inconclusive partition positions with both primary rates. Same schedule requires the same requested level and successful completion on both sides. The Japanese primary comparison also requires the full schedule. The [whole-session comparison](full-comparisons.md) independently selects each side’s first complete R4. For Japanese Shadowsocks AES-128-GCM TCP, the primary 35 Mbit/s measurements use different session lengths. A later complete pair supplies both 35 Mbit/s directions in the R4 view. Conversely, the two European Shadowsocks AES-128-GCM UDP positions match at level one without a complete R4 pair. Neither count is a subset of the other. Each R4 pair supplies eight windows.

## Progress by case

| Route | Server | Outside | Untried | Before probes | Probe stopped | Probe only | Transfer | Measured | Complete |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| JP-C | Kerlico | 0 | 0 | 2 | 0 | 0 | 5 | 24 | 46 |
| JP-C | Upstream | 16 | 48 | 7 | 0 | 0 | 0 | 4 | 2 |
| EU-C | Kerlico | 0 | 57 | 1 | 2 | 0 | 2 | 8 | 7 |
| EU-C | Upstream | 28 | 38 | 1 | 0 | 1 | 0 | 5 | 4 |
| Total | Kerlico | 0 | 57 | 3 | 2 | 0 | 7 | 32 | 53 |
| Total | Upstream | 44 | 86 | 8 | 0 | 1 | 0 | 9 | 6 |

Each route and server row partitions 77 cases by the furthest observed stage. Outside covers cases without a primary upstream arm. Before probes means attempts exist without a recorded probe event. Probe stopped includes probe evidence without a passed R0 or a transfer event. Probe only includes a successful R0 without a transfer. Transfer means warm-up or steady events without a selected rate. Measured includes any selected window without a complete R4. Complete requires a confirmed R4 on that server. A preparation stop or interrupted probe cannot establish protocol support or capacity.

## Protocols

| Route | Protocol | Cases | Kerlico / plan | Upstream / eligible | Both | Same schedule | R4 strict | R4 alternate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| JP-C | AnyTLS | 16 | 118 / 128 | 0 / 32 | 0 | 0 | 0 | 0 |
| JP-C | Hysteria 2 | 4 | 26 / 32 | 4 / 32 | 4 | 0 | 0 | 0 |
| JP-C | Mieru | 4 | 0 / 32 | 0 / 32 | 0 | 0 | 0 | 0 |
| JP-C | OpenVPN | 12 | 91 / 96 | 0 / 96 | 0 | 0 | 0 | 0 |
| JP-C | Shadowsocks | 16 | 111 / 128 | 18 / 128 | 18 | 14 | 16 | 0 |
| JP-C | SOCKS | 4 | 28 / 32 | — | 0 | 0 | 0 | 0 |
| JP-C | VLESS | 17 | 106 / 136 | 0 / 136 | 0 | 0 | 0 | 0 |
| JP-C | WireGuard | 4 | 20 / 32 | 2 / 32 | 2 | 0 | 0 | 0 |
| EU-C | AnyTLS | 16 | 0 / 128 | 0 / 32 | 0 | 0 | 0 | 0 |
| EU-C | Hysteria 2 | 4 | 16 / 32 | 10 / 32 | 10 | 0 | 0 | 8 |
| EU-C | Mieru | 4 | 0 / 32 | 0 / 32 | 0 | 0 | 0 | 0 |
| EU-C | OpenVPN | 12 | 0 / 96 | — | 0 | 0 | 0 | 0 |
| EU-C | Shadowsocks | 16 | 53 / 128 | 35 / 128 | 35 | 26 | 24 | 0 |
| EU-C | SOCKS | 4 | 10 / 32 | — | 0 | 0 | 0 | 0 |
| EU-C | VLESS | 17 | 6 / 136 | 0 / 136 | 0 | 0 | 0 | 0 |
| EU-C | WireGuard | 4 | 1 / 32 | 2 / 32 | 1 | 0 | 0 | 0 |

## Transports

| Route | Application | Outer | Cases | Kerlico | Plan | Upstream | Eligible |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| JP-C | TCP | TCP | 29 | 214 | 232 | 16 | 192 |
| JP-C | TCP | UDP | 5 | 22 | 40 | 6 | 40 |
| JP-C | UDP | TCP | 28 | 181 | 224 | 0 | 152 |
| JP-C | UDP | UDP | 15 | 83 | 120 | 2 | 104 |
| EU-C | TCP | TCP | 29 | 64 | 232 | 33 | 144 |
| EU-C | TCP | UDP | 5 | 17 | 40 | 12 | 40 |
| EU-C | UDP | TCP | 28 | 0 | 224 | 0 | 104 |
| EU-C | UDP | UDP | 15 | 5 | 120 | 2 | 104 |

Application describes the measured flow. Outer describes the protocol transport in the [catalog](catalog.csv). For example, Hysteria 2 carries TCP or UDP over QUIC on UDP. OpenVPN uses an outer TCP connection for both workloads here. An application direction refers to the client’s upload or download. The carrier used by the test fixture is separate from the application and protocol layers.
