# Upstream implementations and local checks

## Summary

The [Japanese upstream ledger](upstream-attempts.csv) records 4 attempts. Probe-only checks account for 1 and secondary tests for 0. The primary series supplies 2 observed steady windows by case, target and direction. Both arms have measurements at 2 positions. These counts do not establish equivalent timing or fixture costs. Local four-probe exchanges passed for the 61 primary case and client choices for JP-C. The [EU-C fixtures](native.md) use a different client selection. They establish that the local test endpoints exchanged application data. They cannot predict rates on the [Kerlico routes](README.md).

[Matching rules](#matching-rules) · [Fixtures](#fixtures) · [Local controls](#local-controls) · [Carrier calibration](#carrier-calibration)

## Japanese upstream field series

Each attempt starts a new connection. Level zero checks four authenticated probes. Only the client reports the probe event. Higher levels run 12 probes, both warm-ups and all rates through the chosen level on that connection. A position uses the first eligible steady pair in acquisition order within the primary series. A secondary attempt cannot supply a missing primary result. Join records by case, client region, arm, series, attempt and level (`rung`). Compare the target and step number within that connection. A row with no rate remains unmeasured even if a probe succeeded.

The [paired ledger](paired.csv) preserves rates even when the selected sessions have different lengths. For the Japanese cohort, `schedule_match` requires the complete four-rate schedule on each side. The `matched_schedule` label also requires successful session and step outcomes, with no known protocol mismatch. An incomplete or shorter run remains inconclusive. This label cannot isolate the effect of implementation, operating system or test adapter.

The first level-one WireGuard TCP attempt without a preshared key recorded `failed` with reason `verify`. The controller applied the level-zero requirement of four probes. The client actually reported the correct twelve probes. Both programs exited with zero, both resource checks passed and all four steps had matching peer records. The ledger keeps the controller outcome and marks the validation error separately. The two measured windows remain eligible under the same selection rule as other interrupted sessions.

The third WireGuard attempt requested all four rates. The client reported status 14 during the 525 Mbit/s upload. Both controllers recorded `role_exit`. The collector retained eight client events and no server events. Its seven one-sided transfer steps remain in the window table for diagnosis. None contributes to a paired rate, including the earlier steps with a zero client status. The session's null `rate_mbps` denotes a full schedule, not an absent target.

The first Shadowsocks AES-128-GCM TCP attempt stopped during server setup. Neither peer reported an application event. This leaves the case without an upstream rate.

The `guards` samples on each side report elapsed milliseconds, system idle percentage, aggregate traffic in Mbit/s, available MiB, outer process resident KiB, memory pressure percentage when available, paging and out-of-memory increments and estimated background CPU percentage when available. The `stats` records separate the measurement process from the protocol program. Carrier counters cover the inner and outer relay on each side. Their byte counts can refer to the same payload and must not be added together as WAN traffic.

## Observed Japanese upstream windows

Each row shows on-time Mbit/s for the selected step. A blank comparison cannot establish a difference. The [attempts](upstream-attempts.csv) preserve later retries and validation failures.

| Case | Direction | Target | Kerlico | Upstream | Level | Upstream session | Comparison |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| wireguard.ikpsk2.tcp | up | 35 | 35.000 | 35.000 | 1 | failed | inconclusive |
| wireguard.ikpsk2.tcp | down | 35 | 34.603 | 35.000 | 1 | failed | inconclusive |

The [raw upstream sessions](upstream-sessions.jsonl) retain each attempt and both resource series. The [upstream windows](upstream-windows.csv) include warm-ups and partial observations.

## Matching rules

Use the [fixture table](fixtures.csv) to look up the selected client and server for each [case](catalog.csv). The [source table](projects.csv) lists public release tags and commits. These identify the source revisions. They do not attest to a release signature. A case has one primary choice per region across all rates. The following choices describe JP-C. The [paired ledger](paired.csv) joins the Kerlico status to the corresponding upstream or reference status by case, client region, direction and target. The `alternate` classification describes a design difference. It does not establish that a measurement exists. A blank metric means no result. No missing window is filled from an alternate implementation or a local check.

- **Dual** uses upstream code at both ends for 45 cases. The fixture table distinguishes stock programs, linked libraries and custom application handlers.
- **Common** retains the Kerlico test client and changes the server for 16 cases. These comparisons measure the effect of a server and fixture change. They provide no throughput evidence for the upstream client.
- **Unsupported** identifies 12 AnyTLS cases with an integrated ShadowTLS carrier. The selected AnyTLS endpoints require ordinary TLS. Wrapping those endpoints in a separate ShadowTLS connection adds a TLS layer. The current ShadowTLS client also lacks version 1. No matching pair was available under these conditions.
- **Reference** covers four SOCKS5 cases. RFC 1928 and RFC 1929 define the protocol without a unique official implementation. The local reference uses the sing library. The UDP association needs both TCP control and UDP payload traffic. The single-transport test carrier cannot supply that pair of paths.

Direct comparison requires a matching inner workload, transport, credentials mode, cipher, framing, multiplexing, optional keys, direction, route, rate, schedule and completion policy. A different congestion controller, negotiation or framing makes the result an alternate comparison. Missing evidence is inconclusive. An interrupted setup or runtime guard cannot establish lack of protocol support. Apply the [measurement rules](method.md) to each arm independently before pairing. Retain the first eligible step, the driver flags and each later attempt. Keep the raw window, attempt and resource records for the two arms separate.

## Fixtures

| Family | Primary choice | Evidence and differences |
|---|---|---|
| Shadowsocks | 16 dual | Stock shadowsocks-rust client and server in fixed tunnel mode. The catalog separates SIP004, SIP022 and the single-identity EIH cases. |
| VLESS | 13 dual and 4 common | Stock Xray with a fixed HTTP/2 TLS target for REALITY. The upstream client selects XUDP at this destination. A common client retains CommandUdp in the direct Vision UDP case and the three non-multiplexed XHTTP UDP cases. Framing follows configuration and source inspection. No independent packet decoder confirmed it. |
| AnyTLS | 4 dual | The upstream session library uses a fixed callback over ordinary TLS. TCP and UoT v2 non-connect follow the example modes. Explicit UoT v2 connect and legacy UoT v1 use sing adapters. The stock server expects v2. The v1 result covers only the adapted library. |
| Mieru | 4 dual | Embedded client and server APIs with a one-flow callback. Both TCP and UDP underlays carry both inner workloads. The test uses library calls only. |
| Hysteria 2 | 4 dual | Stock upstream Hysteria with standard BBR differs from Kerlico BBR3 at medium loss. The two UDP cases use the actual local sink as the inner destination. Treat the comparison as an alternate. |
| WireGuard | 4 dual | The upstream Go device and gVisor network stack use a fixed single-peer UDP binding. The comparison covers user-space peers with and without a preshared key. It excludes kernel interfaces. |
| OpenVPN | 12 common | A Community source build uses a user-space TCP/IP helper with kernel offload and compression disabled. The Kerlico test client holds the cipher and TLS exporter or PRF choice fixed. Six additional dual-endpoint TLS exporter trials negotiate AEAD epoch framing. Those trials are secondary. The upstream client advertises the exporter and cannot represent the PRF rows here. |

## Local controls

The [macOS loopback data](local-upstream.jsonl) record 120 attempts. In the 38 Xray and Hysteria checks, 17 dual attempts and 20 of 21 common attempts passed. The common-client Vision empty-flow XUDP check completed zero probes. Its successful dual check stays separate. All 74 checks for the remaining five upstream families and all eight SOCKS5 reference checks exchanged four probes. The `profile` field selects driver timing on one machine. It does not indicate a WAN path.

Each attempt retains its source series, `case` or `case_id`, common-client flag and events. In the remaining-family records, `stats` contains separate role accounting. OpenVPN reports the negotiated cipher check, exporter and epoch flags in `negotiation` either on the role record or under `children`. The twelve common checks also contain the client cipher and derivation event. The six dual checks confirm epoch framing on both sides. Child counters give exit code, user and system CPU microseconds and peak resident memory in KiB. An absent counter has no implied value.

## Carrier calibration

The Kerlico baseline runs the client or server adapter in the driver process. The upstream fixture uses separate measurement and protocol endpoints. The server hands the application flow to a fixed verification sink. An additional carrier moves the encapsulated protocol stream or datagrams between isolated roles. The carrier sends a 16-byte proof in each direction when establishing a path. It adds one setup round trip. Stream segmentation, queues, path MTU behavior and copy costs can change. Application rates exclude the proof and protocol wrapping. The measurement process counters exclude separate protocol, helper and carrier processes.

The [local carrier records](local-carrier.jsonl) cover 68 runs and partial captures. Identify a record by revision, series and record number. The `ab1` and `ab4` series compare direct loopback with the carrier at one and four rate levels. The `retry4` series contains partial follow-ups. The `run37` and `live0` series use probes only. The `live4` series attempts all four levels. For role-indexed events, read both arrays and join by step and role. Carrier records give bytes, input and output frame counts, path joins, proof bytes and resource counters when collected. Controller times are milliseconds. Failure categories retain early closure or end of input and any reported numeric code. A sender-only record cannot establish the receive rate.

The initial carrier used a Python handoff per payload. The second revision reused buffers and batched up to 32 queued datagrams without waiting to fill a batch. Both later revisions requested a 2 MiB UDP receive buffer subject to system limits. The third revision used connected pipes to remove both Python data handoffs.

For Xray Vision TCP at a 955 Mbit/s target, the initial direct run delivered 953.825 Mbit/s of on-time body in each direction. With the initial carrier, the corresponding upload and download were 953.825 and 844.382 Mbit/s. With the third revision they were 953.825 and 944.399 Mbit/s. These figures exclude 40 bytes per frame. They are single local observations. The third revision's Hysteria UDP run terminated at 955 Mbit/s upload with status 13 and 33,147 missing frames reported by the sender. The missing receiver record prevents a paired rate. Carrier interference is material at high rates. Do not apply a correction factor or attribute the loss to the upstream program alone.
