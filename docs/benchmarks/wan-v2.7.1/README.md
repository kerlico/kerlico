# Kerlico 2.7.1 WAN measurements (ongoing draft)

## Version scope

All WAN results here refer to the Kerlico 2.7.1 source and the original Linux cross-build toolchain. They cannot be used as 2.7.2 measurements. [VLESS #4](https://github.com/kerlico/vless/pull/4) later fixed a plain TCP upload stall. Separately, local tests reproduced a [glibc condition variable initialization issue](https://sourceware.org/pipermail/glibc-cvs/2025q2/088187.html) with the default headers bundled with Zig 0.14.0. Earlier Linux builds may be affected. Neither issue has been tied to a specific WAN observation. Later build checks are separate from this dataset.

## Summary

[Both routes and upstream eligibility](overview.md) · [All cases by route](route-cases.csv) · [European stages](coverage.md) · [Full sessions](full-comparisons.md)

The [first complete four-rate comparisons](full-comparisons.md) select whole sessions independently of the [first eligible window ledger](paired.csv).

The IPv4 study has **586 Kerlico measurements for 1,232 planned positions** across 70 of 77 cases. The server stays in Japan. The primary clients are JP-C in Japan and EU-C in Europe. The [previous European client](eu-pilot.md) is excluded from every primary table. The count of flagged measurements is 15. The four target rates are 35, 105, 525 and 955 Mbit/s in each direction. The [per-case table](rates.md) lists on-time receive rates. Each one-second window describes one connection and route. It cannot establish sustainable capacity.

At the 955 Mbit/s target on the Japan route, median on-time TCP delivery was 941.49 Mbit/s (28/34) up and 923.66 Mbit/s (28/34) down. UDP delivery was 597.79 Mbit/s (21/43) up and 848.23 Mbit/s (21/43) down. The fractions count observed cases out of those planned. Earlier stops can exclude slower cases at this target.

This is an interim snapshot. The [upstream comparison](upstream.md) covers 26 Japanese WAN attempts. Both implementations have measurements at 24 positions in Japan. The [EU-C case map](native.md) identifies the 49 Windows comparison candidates. The [European field ledger](#european-field-attempts) separates probe checks from measured transfers.

The [supplemental Mieru analysis](alternate.md) keeps alternative backend checks separate from every primary count.

[Separate client tests and raw observations](separate-tests.md) include additional European attempts and local checks. The cutoff table and primary matrix exclude these records.

## Table of contents

[Cutoffs](#data-included-in-this-draft) · [Coverage](#coverage) · [Throughput and delivery](#throughput-and-delivery) · [Latency](#latency) · [Missing Japanese windows](#missing-japanese-windows) · [Attempts and gaps](#attempts-and-gaps) · [Method](method.md) · [Controls](controls.md)

## Data included in this draft

Collection is ongoing. The cutoffs below refer to the last included record in each separate series. A missed, skipped or interrupted attempt still counts as a record. Only confirmed peer measurements contribute rates.

| Client | Server | Records | Last included case | Attempt | Level |
|---|---|---:|---|---:|---:|
| JP-C | Kerlico | 105 | mieru.v3-udp.udp | 6 | all |
| JP-C | Upstream | 26 | shadowsocks.aes-128-gcm.udp | 3 | 4 |
| EU-C | Kerlico | 46 | mieru.v3-udp.tcp | 1 | 0 |
| EU-C | Upstream | 27 | wireguard.ikpsk2-psk.tcp | 2 | 1 |
| EU-PILOT | Kerlico | 7 | shadowsocks.aes-128-gcm.tcp | 1 | all |

The [prior European series](eu-pilot.md) is excluded from the primary measurements. A requested level or full schedule does not imply completion.

## Coverage

[European coverage by protocol and stage](coverage.md) tracks all 77 cases, including separate client tests.

[European session evidence](field-evidence.md) includes endpoint results, elapsed times and resource samples.

Each case fixes the module, outer transport, inner service and security or framing options. Each client region contributes eight planned cells per case. Upload goes from client to server. Download goes from server to client. The Japanese client and server are separate machines.

| Client | Attempted | Complete | Partial | No measurement | Skipped only | Unscheduled | Eight cells | Measured cells | Flagged |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| JP | 75 | 46 | 24 | 5 | 2 | 0 | 49 | 500 | 13 |
| EU | 17 | 7 | 8 | 2 | 0 | 60 | 9 | 86 | 2 |

The [case ledger](coverage.csv) gives each case one state per region. Attempted cases comprise complete, partial and no measurement. A complete case has a successful full sweep. A partial case has at least one measured pair but no successful full sweep. A case with no measurement started without any usable steady pair. Skipped and unscheduled cases never started. “Eight cells” counts cases with a measurement at every target and direction across any number of attempts, including flagged observations. The last two columns count individual target and direction pairs.

| Module | TCP cases | UDP cases | Japan measured | Europe measured |
| --- | ---: | ---: | ---: | ---: |
| shadowsocks | 8 | 8 | 111/128 | 53/128 |
| socks | 2 | 2 | 28/32 | 10/32 |
| vless | 8 | 9 | 106/136 | 6/136 |
| anytls | 4 | 12 | 118/128 | 0/128 |
| mieru | 2 | 2 | 0/32 | 0/32 |
| hysteria2 | 2 | 2 | 26/32 | 16/32 |
| wireguard | 2 | 2 | 20/32 | 1/32 |
| openvpn | 6 | 6 | 91/96 | 0/96 |

The [catalog](catalog.csv) expands 11 architecture families into 34 inner TCP cases and 43 inner UDP cases. Aliases, optional congestion tuning, IPv6 and simultaneous bidirectional load are outside this comparison. [Direct and local tests](controls.md) contribute no protocol measurements.

## Throughput and delivery

The [first complete sweeps](sweeps.md) keep the eight measured steps together for each of 53 case and region combinations. The main table uses the earliest measured pair at each target and can combine several attempts.

The [grouped results](groups.csv) use one observation per eligible case. Each row reports median submitted and on-time receive rates in decimal Mbit/s, the fifth and 95th percentiles of on-time receive rates, and the median percentage of submitted bytes that arrived including late data. The denominator after the slash counts planned cases. The spread describes different cases. It does not estimate variability across repeated runs of a single case.

| Client | Inner | Direction | Target | n / plan | Flagged | Submitted | On time | p05 | p95 | Delivered % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| JP | TCP | up | 35 | 31/34 | 0 | 35.00 | 35.00 | 34.87 | 35.00 | 100.00 |
| JP | TCP | up | 105 | 30/34 | 0 | 104.73 | 104.60 | 103.55 | 105.00 | 100.00 |
| JP | TCP | up | 525 | 30/34 | 0 | 520.49 | 520.49 | 265.55 | 525.00 | 100.00 |
| JP | TCP | up | 955 | 28/34 | 0 | 941.49 | 941.49 | 409.21 | 954.99 | 100.00 |
| JP | TCP | down | 35 | 30/34 | 0 | 35.00 | 35.00 | 34.60 | 35.00 | 100.00 |
| JP | TCP | down | 105 | 30/34 | 0 | 105.00 | 105.00 | 104.86 | 105.00 | 100.00 |
| JP | TCP | down | 525 | 29/34 | 0 | 524.29 | 524.29 | 347.08 | 525.00 | 100.00 |
| JP | TCP | down | 955 | 28/34 | 0 | 938.08 | 923.66 | 327.68 | 947.65 | 100.00 |
| JP | UDP | up | 35 | 39/43 | 0 | 34.89 | 34.89 | 34.28 | 35.00 | 100.00 |
| JP | UDP | up | 105 | 38/43 | 0 | 104.68 | 104.68 | 102.29 | 105.00 | 100.00 |
| JP | UDP | up | 525 | 38/43 | 2 | 520.86 | 516.56 | 394.70 | 524.42 | 100.00 |
| JP | UDP | up | 955 | 21/43 | 0 | 607.60 | 597.79 | 532.41 | 851.06 | 100.00 |
| JP | UDP | down | 35 | 38/43 | 0 | 34.94 | 34.94 | 34.69 | 35.00 | 100.00 |
| JP | UDP | down | 105 | 38/43 | 0 | 104.84 | 104.81 | 104.28 | 105.00 | 100.00 |
| JP | UDP | down | 525 | 31/43 | 10 | 523.24 | 499.48 | 346.46 | 522.99 | 100.00 |
| JP | UDP | down | 955 | 21/43 | 1 | 896.81 | 848.23 | 601.12 | 922.41 | 100.00 |
| EU | TCP | up | 35 | 14/34 | 1 | 20.84 | 19.01 | 8.13 | 21.50 | 100.00 |
| EU | TCP | up | 105 | 9/34 | 0 | 89.13 | 85.98 | 9.96 | 99.35 | 100.00 |
| EU | TCP | up | 525 | 9/34 | 0 | 392.69 | 373.29 | 9.70 | 471.60 | 100.00 |
| EU | TCP | up | 955 | 9/34 | 0 | 887.62 | 856.69 | 9.96 | 887.36 | 100.00 |
| EU | TCP | down | 35 | 13/34 | 0 | 35.00 | 35.00 | 35.00 | 35.00 | 100.00 |
| EU | TCP | down | 105 | 9/34 | 0 | 105.00 | 105.00 | 63.96 | 105.00 | 100.00 |
| EU | TCP | down | 525 | 9/34 | 0 | 465.31 | 448.79 | 212.34 | 483.92 | 100.00 |
| EU | TCP | down | 955 | 9/34 | 0 | 625.48 | 576.72 | 217.58 | 597.95 | 100.00 |
| EU | UDP | up | 35 | 1/43 | 0 | 35.00 | 35.00 | 35.00 | 35.00 | 100.00 |
| EU | UDP | up | 105 | 1/43 | 0 | 105.00 | 105.00 | 105.00 | 105.00 | 100.00 |
| EU | UDP | up | 525 | 1/43 | 1 | 494.81 | 218.53 | 218.53 | 218.53 | 45.83 |
| EU | UDP | up | 955 | 0/43 | 0 | — | — | — | — | — |
| EU | UDP | down | 35 | 1/43 | 0 | 35.00 | 35.00 | 35.00 | 35.00 | 100.00 |
| EU | UDP | down | 105 | 1/43 | 0 | 89.10 | 89.10 | 89.10 | 89.10 | 100.00 |
| EU | UDP | down | 525 | 0/43 | 0 | — | — | — | — | — |
| EU | UDP | down | 955 | 0/43 | 0 | — | — | — | — | — |

The receiver starts its own clock when it verifies the first complete frame. A sender can submit less than its target. A receiver can verify all submitted data after its timed window. Inspect [both peers](windows.csv) before attributing a shortfall to packet loss. Flagged observations remain in the distributions, even if they stopped the session. Delivery percentage is undefined if the sender submitted zero bytes. The group table gives the denominator for each statistic. Later targets can exclude cases that stopped early.

## Latency

The client measured 12 sequential 64-byte round trips before each full sweep. Preflight probes include scheduling and protocol processing. The sixth ordered sample is p50. Both p95 and p99 equal the sample maximum. The table summarizes [session statistics](attempts.csv), including sessions that stopped later. Individual probe times are unavailable for this driver, so pooled probe percentiles cannot be recovered.

| Client | Sessions | Probes | Median p50 ms | Median maximum ms | Largest maximum ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| JP | 78 | 936 | 2.112 | 7.370 | 208.592 |
| EU | 25 | 300 | 240.994 | 722.040 | 1,432.274 |

## Missing Japanese windows

The primary [matrix](matrix.csv) and [transport totals](groups.csv) agree on 116 missing windows. At 955 Mbit/s, 28 uploads and 28 downloads are missing. The [missing positions](missing.csv) retain the matrix reason and identify the last recorded [attempt](attempts.csv) for each case. A stop at an earlier step can account for several missing positions. These categories describe that last outcome and do not assign a cause to the protocol.

| Mbit/s | Direction | Observed | Missing | Resource stop | Late warm-up | UDP gap limit | I/O exit |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 35 | up | 70 | 7 | 5 | 2 | 0 | 0 |
| 35 | down | 68 | 9 | 6 | 2 | 0 | 1 |
| 105 | up | 68 | 9 | 6 | 2 | 0 | 1 |
| 105 | down | 68 | 9 | 6 | 2 | 0 | 1 |
| 525 | up | 68 | 9 | 6 | 2 | 0 | 1 |
| 525 | down | 60 | 17 | 11 | 2 | 2 | 2 |
| 955 | up | 49 | 28 | 11 | 2 | 12 | 3 |
| 955 | down | 49 | 28 | 11 | 2 | 12 | 3 |
| Total | Both | 500 | 116 | 62 | 16 | 26 | 12 |

Resource stops include readiness checks. Late warm-up and UDP gap limit correspond to paired exits 14 and 13 respectively. The I/O column covers exits 4 and 8 in either order. An interruption does not establish whether the test software, transport or endpoint caused it.

### Japanese upstream coverage

The [upstream attempts](upstream-attempts.csv) have separate coverage. Observed includes eligible pairs with a failed session check or a different congestion controller. See the [comparison labels](paired.csv) before interpreting any rate. Unsupported covers compositions without an upstream match. Reference covers cases without a unique upstream implementation. For other missing positions the last request covering that level determines the category. Unrequested means no primary attempt requested that rate, including cases tested only at lower levels.

| Mbit/s | Direction | Observed | Unsupported | Reference | Setup stop | Collection gap | Resource stop | Other stop | Unrequested |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 35 | up | 6 | 12 | 4 | 7 | 0 | 0 | 0 | 48 |
| 35 | down | 6 | 12 | 4 | 7 | 0 | 0 | 0 | 48 |
| 105 | up | 2 | 12 | 4 | 5 | 2 | 0 | 0 | 52 |
| 105 | down | 2 | 12 | 4 | 5 | 2 | 0 | 0 | 52 |
| 525 | up | 2 | 12 | 4 | 5 | 2 | 0 | 0 | 52 |
| 525 | down | 2 | 12 | 4 | 5 | 2 | 0 | 0 | 52 |
| 955 | up | 2 | 12 | 4 | 5 | 2 | 0 | 0 | 52 |
| 955 | down | 2 | 12 | 4 | 5 | 2 | 0 | 0 | 52 |

## Attempts and gaps

The [attempt ledger](attempts.csv) contains 134 records, including 40 additional records for previously listed case and region pairs. The number of successful sessions was 53 for full sweeps, 9 for limited sweeps and 0 for single-step retries. Checked outcomes were 42 `failed`, 62 `ok`, 30 `skipped`. Earlier valid steps remain eligible when a later step fails. The [selection table](matrix.csv) uses the lowest eligible attempt number. Every recorded retry, warm-up and partial step remains in the [raw sessions](sessions.jsonl).

| Client | Status | Controller reason | Records |
| --- | ---: | ---: | ---: |
| EU | failed | guard | 1 |
| EU | failed | validation | 10 |
| EU | ok | none | 15 |
| EU | skipped | guard | 2 |
| EU | skipped | setup | 1 |
| JP | failed | background_cpu | 3 |
| JP | failed | background_surge | 2 |
| JP | failed | child | 14 |
| JP | failed | competition | 4 |
| JP | failed | cpu | 1 |
| JP | failed | measure | 2 |
| JP | failed | pressure | 1 |
| JP | failed | start | 1 |
| JP | failed | validation | 3 |
| JP | ok | none | 47 |
| JP | skipped | background_cpu | 1 |
| JP | skipped | eof | 1 |
| JP | skipped | network | 9 |
| JP | skipped | prearm | 7 |
| JP | skipped | pressure | 2 |
| JP | skipped | ready_unstable | 1 |
| JP | skipped | swap_out | 1 |
| JP | skipped | validation | 5 |

Missing cells by reason were 522 `not_attempted`, 6 `one_peer`, 97 `session_no_window`, 16 `skipped`, 5 `unsettled`. A blank CSV field indicates an unavailable or inapplicable value. A recorded zero remains zero. The [method](method.md) defines the clocks, resource counters, selection rules and calculations. The data exclude machine identifiers, addresses, absolute times and private system details.

## European field attempts

The [WireGuard TCP breakdown](european-wireguard.md) separates on-time reception, tail bytes and unsubmitted bytes.

The [EU-C field records](european-field.jsonl) keep the two server implementations separate. Level zero checks connectivity and never supplies a rate. Only higher levels on the Kerlico arm enter the primary matrix. The earlier European client has a separate archive. The checks_passed flag records the final environment check only. The checks_confirmed flag aggregates all available prerequisite checks on later attempts. Neither flag establishes transfer success. Windows history samples list elapsed milliseconds, received and sent bytes, free and peak process-group memory in bytes and background CPU percentage. CPU times use microseconds.

| Case | Server | Attempt | Level | Outcome | Reason | Client events | Server events |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| wireguard.ikpsk2.tcp | kerlico | 1 | 0 | failed | setup | 0 | 0 |
| wireguard.ikpsk2.tcp | kerlico | 2 | 0 | ok | — | 1 | 0 |
| wireguard.ikpsk2.tcp | upstream | 1 | 0 | ok | — | 1 | 0 |
| wireguard.ikpsk2.tcp | kerlico | 3 | 1 | failed | validation | 5 | 4 |
| wireguard.ikpsk2.tcp | upstream | 2 | 1 | ok | — | 5 | 4 |
| shadowsocks.aes-128-gcm.tcp | kerlico | 1 | 0 | skipped | setup | 0 | 0 |
| wireguard.ikpsk2.tcp | upstream | 3 | 4 | failed | guard | 1 | 0 |
| shadowsocks.aes-128-gcm.tcp | kerlico | 2 | 0 | failed | validation | 1 | 0 |
| shadowsocks.aes-128-gcm.tcp | kerlico | 3 | 0 | ok | — | 1 | 0 |
| shadowsocks.aes-128-gcm.tcp | upstream | 1 | 0 | ok | — | 1 | 0 |
| shadowsocks.aes-128-gcm.tcp | kerlico | 4 | 1 | failed | guard | 0 | 0 |
| shadowsocks.aes-128-gcm.tcp | upstream | 2 | 1 | ok | — | 5 | 4 |
| shadowsocks.aes-128-gcm.tcp | kerlico | 5 | 1 | ok | — | 5 | 4 |
| shadowsocks.aes-256-gcm.tcp | upstream | 1 | 1 | skipped | guard | 0 | 0 |
| shadowsocks.aes-128-gcm.tcp | upstream | 3 | 4 | ok | — | 11 | 10 |
| shadowsocks.aes-128-gcm.tcp | kerlico | 6 | 4 | skipped | guard | 0 | 0 |
| shadowsocks.aes-128-gcm.tcp | kerlico | 7 | 4 | ok | — | 11 | 10 |
| shadowsocks.aes-256-gcm.tcp | upstream | 2 | 1 | ok | — | 5 | 4 |
| shadowsocks.aes-256-gcm.tcp | kerlico | 1 | 1 | ok | — | 5 | 4 |
| shadowsocks.chacha20-ietf-poly1305.tcp | kerlico | 1 | 1 | ok | — | 5 | 4 |
| shadowsocks.aes-256-gcm.tcp | upstream | 3 | 4 | ok | — | 11 | 10 |
| shadowsocks.aes-256-gcm.tcp | kerlico | 2 | 4 | skipped | setup | 0 | 0 |
| shadowsocks.aes-256-gcm.tcp | kerlico | 3 | 4 | ok | — | 11 | 10 |
| shadowsocks.chacha20-ietf-poly1305.tcp | upstream | 1 | 1 | ok | — | 5 | 4 |
| shadowsocks.chacha20-ietf-poly1305.tcp | kerlico | 2 | 4 | ok | — | 11 | 10 |
| shadowsocks.chacha20-ietf-poly1305.tcp | upstream | 2 | 4 | ok | — | 11 | 10 |
| shadowsocks.aes-128-gcm.udp | kerlico | 1 | 0 | failed | guard | 0 | 1 |
| shadowsocks.2022-blake3-aes-128-gcm.tcp | kerlico | 1 | 0 | ok | — | 1 | 0 |
| shadowsocks.2022-blake3-aes-128-gcm.tcp | upstream | 1 | 0 | ok | — | 1 | 0 |
| shadowsocks.2022-blake3-aes-128-gcm.tcp | kerlico | 2 | 1 | skipped | guard | 0 | 0 |
| shadowsocks.2022-blake3-aes-128-gcm.tcp | kerlico | 3 | 1 | ok | — | 5 | 4 |
| shadowsocks.2022-blake3-aes-128-gcm.tcp | upstream | 2 | 1 | failed | validation | 5 | 4 |
| shadowsocks.aes-128-gcm.udp | kerlico | 2 | 0 | skipped | guard | 0 | 0 |
| anytls.tls.tcp | kerlico | 1 | 0 | failed | validation | 1 | 0 |
| mieru.v3-tcp.tcp | kerlico | 1 | 0 | failed | validation | 1 | 0 |
| hysteria2.quic-none.tcp | kerlico | 1 | 0 | ok | — | 1 | 0 |
| hysteria2.quic-none.tcp | upstream | 1 | 0 | skipped | guard | 0 | 0 |
| vless.vision.tcp | kerlico | 1 | 0 | ok | — | 1 | 0 |
| vless.vision.tcp | upstream | 1 | 0 | skipped | guard | 0 | 0 |
| vless.vision.tcp | upstream | 2 | 0 | skipped | guard | 0 | 0 |
| socks.noauth.tcp | kerlico | 1 | 0 | ok | — | 1 | 0 |
| socks.noauth.tcp | kerlico | 2 | 1 | ok | — | 5 | 4 |
| socks.noauth.tcp | kerlico | 3 | 4 | ok | — | 11 | 10 |
| socks.password.tcp | kerlico | 1 | 1 | failed | validation | 5 | 4 |
| shadowsocks.aes-128-gcm.udp | kerlico | 3 | 0 | failed | guard | 0 | 1 |
| shadowsocks.aes-128-gcm.udp | kerlico | 4 | 0 | ok | — | 1 | 0 |
| shadowsocks.aes-128-gcm.udp | upstream | 1 | 0 | ok | — | 1 | 0 |
| shadowsocks.aes-128-gcm.udp | kerlico | 5 | 1 | ok | — | 5 | 4 |
| shadowsocks.aes-128-gcm.udp | upstream | 2 | 1 | ok | — | 5 | 4 |
| shadowsocks.aes-128-gcm.udp | kerlico | 6 | 4 | failed | validation | 8 | 7 |
| hysteria2.quic-none.tcp | kerlico | 2 | 1 | ok | — | 5 | 4 |
| hysteria2.quic-none.tcp | upstream | 2 | 0 | ok | — | 1 | 0 |
| hysteria2.quic-none.tcp | upstream | 3 | 1 | ok | — | 5 | 4 |
| hysteria2.quic-none.tcp | kerlico | 3 | 4 | ok | — | 11 | 10 |
| hysteria2.quic-none.tcp | upstream | 4 | 4 | ok | — | 11 | 10 |
| hysteria2.quic-salamander.tcp | kerlico | 1 | 1 | ok | — | 5 | 4 |
| hysteria2.quic-salamander.tcp | upstream | 1 | 1 | ok | — | 5 | 4 |
| hysteria2.quic-salamander.tcp | kerlico | 2 | 4 | failed | validation | 11 | 10 |
| vless.vision.tcp | kerlico | 2 | 1 | failed | validation | 5 | 4 |
| vless.vision.tcp | upstream | 3 | 0 | skipped | guard | 0 | 0 |
| vless.vision-inner-tls.tcp | kerlico | 1 | 1 | failed | validation | 5 | 4 |
| vless.xhttp-stream-one.tcp | kerlico | 1 | 1 | failed | validation | 5 | 4 |
| shadowsocks.2022-blake3-aes-128-gcm.tcp | kerlico | 4 | 4 | ok | — | 11 | 10 |
| shadowsocks.2022-blake3-aes-128-gcm-eih.tcp | kerlico | 1 | 1 | failed | validation | 4 | 2 |
| shadowsocks.2022-blake3-aes-256-gcm.tcp | kerlico | 1 | 4 | ok | — | 11 | 10 |
| shadowsocks.2022-blake3-chacha20-poly1305.tcp | kerlico | 1 | 4 | failed | validation | 11 | 10 |
| shadowsocks.2022-blake3-aes-256-gcm.tcp | upstream | 1 | 1 | ok | — | 5 | 4 |
| shadowsocks.2022-blake3-aes-256-gcm.tcp | upstream | 2 | 4 | failed | guard | 11 | 9 |
| wireguard.ikpsk2-psk.tcp | kerlico | 1 | 0 | ok | — | 1 | 0 |
| wireguard.ikpsk2-psk.tcp | upstream | 1 | 0 | ok | — | 1 | 0 |
| wireguard.ikpsk2-psk.tcp | kerlico | 2 | 1 | failed | validation | 4 | 3 |
| wireguard.ikpsk2-psk.tcp | upstream | 2 | 1 | skipped | guard | 0 | 0 |
| mieru.v3-udp.tcp | kerlico | 1 | 0 | skipped | guard | 0 | 0 |

The [EU-C window ledger](european-windows.csv) retains warm-ups and partial records from each server. A matched schedule requires both sessions to finish at the same level with every step paired. Different congestion control remains an alternate comparison.

### EU-C primary comparisons

The first table lists only matched schedules. The next table keeps alternate configurations and inconclusive observations separate.

| Case | Direction | Target Mbit/s | Kerlico Mbit/s | Upstream Mbit/s | Level | Comparison |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| shadowsocks.aes-128-gcm.tcp | up | 35 | 18.874368 | 20.97152 | 1 | matched_schedule |
| shadowsocks.aes-128-gcm.tcp | up | 105 | 99.090432 | 98.304 | 4 | matched_schedule |
| shadowsocks.aes-128-gcm.tcp | up | 525 | 464.781312 | 465.3056 | 4 | matched_schedule |
| shadowsocks.aes-128-gcm.tcp | up | 955 | 856.686592 | 854.065152 | 4 | matched_schedule |
| shadowsocks.aes-128-gcm.tcp | down | 35 | 35.0 | 35.0 | 1 | matched_schedule |
| shadowsocks.aes-128-gcm.tcp | down | 105 | 105.0 | 104.595456 | 4 | matched_schedule |
| shadowsocks.aes-128-gcm.tcp | down | 525 | 448.790528 | 430.964736 | 4 | matched_schedule |
| shadowsocks.aes-128-gcm.tcp | down | 955 | 575.143936 | 550.764544 | 4 | matched_schedule |
| shadowsocks.aes-128-gcm.udp | up | 35 | 35.0 | 34.992 | 1 | matched_schedule |
| shadowsocks.aes-128-gcm.udp | down | 35 | 35.0 | 35.0 | 1 | matched_schedule |
| shadowsocks.aes-256-gcm.tcp | up | 35 | 20.185088 | 22.020096 | 1 | matched_schedule |
| shadowsocks.aes-256-gcm.tcp | up | 105 | 99.352576 | 99.090432 | 4 | matched_schedule |
| shadowsocks.aes-256-gcm.tcp | up | 525 | 471.597056 | 470.54848 | 4 | matched_schedule |
| shadowsocks.aes-256-gcm.tcp | up | 955 | 859.83232 | 928.251904 | 4 | matched_schedule |
| shadowsocks.aes-256-gcm.tcp | down | 35 | 35.0 | 35.0 | 1 | matched_schedule |
| shadowsocks.aes-256-gcm.tcp | down | 105 | 105.0 | 104.333312 | 4 | matched_schedule |
| shadowsocks.aes-256-gcm.tcp | down | 525 | 483.917824 | 460.849152 | 4 | matched_schedule |
| shadowsocks.aes-256-gcm.tcp | down | 955 | 597.950464 | 591.659008 | 4 | matched_schedule |
| shadowsocks.chacha20-ietf-poly1305.tcp | up | 35 | 19.922944 | 26.738688 | 1 | matched_schedule |
| shadowsocks.chacha20-ietf-poly1305.tcp | up | 105 | 99.352576 | 98.304 | 4 | matched_schedule |
| shadowsocks.chacha20-ietf-poly1305.tcp | up | 525 | 470.54848 | 451.936256 | 4 | matched_schedule |
| shadowsocks.chacha20-ietf-poly1305.tcp | up | 955 | 887.35744 | 844.627968 | 4 | matched_schedule |
| shadowsocks.chacha20-ietf-poly1305.tcp | down | 35 | 35.0 | 35.0 | 1 | matched_schedule |
| shadowsocks.chacha20-ietf-poly1305.tcp | down | 105 | 105.0 | 105.0 | 4 | matched_schedule |
| shadowsocks.chacha20-ietf-poly1305.tcp | down | 525 | 478.4128 | 441.71264 | 4 | matched_schedule |
| shadowsocks.chacha20-ietf-poly1305.tcp | down | 955 | 588.51328 | 565.706752 | 4 | matched_schedule |

### EU-C other upstream observations

| Case | Direction | Target Mbit/s | Kerlico Mbit/s | Upstream Mbit/s | Level | Comparison |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| shadowsocks.2022-blake3-aes-128-gcm.tcp | up | 35 | 18.087936 | 24.117248 | 1 | inconclusive |
| shadowsocks.2022-blake3-aes-128-gcm.tcp | down | 35 | 35.0 | 35.0 | 1 | inconclusive |
| shadowsocks.2022-blake3-aes-256-gcm.tcp | up | 35 | 15.72864 | 18.35008 | 1 | inconclusive |
| shadowsocks.2022-blake3-aes-256-gcm.tcp | up | 105 | 78.905344 | 88.866816 | 4 | inconclusive |
| shadowsocks.2022-blake3-aes-256-gcm.tcp | up | 525 | 373.293056 | 353.107968 | 4 | inconclusive |
| shadowsocks.2022-blake3-aes-256-gcm.tcp | up | 955 | 872.93952 | 777.781248 | 4 | inconclusive |
| shadowsocks.2022-blake3-aes-256-gcm.tcp | down | 35 | 35.0 | 35.0 | 1 | inconclusive |
| shadowsocks.2022-blake3-aes-256-gcm.tcp | down | 105 | 105.0 | 105.0 | 4 | inconclusive |
| shadowsocks.2022-blake3-aes-256-gcm.tcp | down | 525 | 483.131392 | 442.236928 | 4 | inconclusive |
| hysteria2.quic-none.tcp | up | 35 | 8.650752 | 17.825792 | 1 | alternate |
| hysteria2.quic-none.tcp | up | 105 | 10.223616 | 80.216064 | 4 | alternate |
| hysteria2.quic-none.tcp | up | 525 | 9.961472 | 56.623104 | 4 | alternate |
| hysteria2.quic-none.tcp | up | 955 | 9.961472 | 88.604672 | 4 | alternate |
| hysteria2.quic-none.tcp | down | 35 | 35.0 | 35.0 | 1 | alternate |
| hysteria2.quic-none.tcp | down | 105 | 105.0 | 105.0 | 4 | alternate |
| hysteria2.quic-none.tcp | down | 525 | 212.860928 | 222.035968 | 4 | alternate |
| hysteria2.quic-none.tcp | down | 955 | 222.035968 | 159.383552 | 4 | alternate |
| hysteria2.quic-salamander.tcp | up | 35 | 9.17504 | 18.087936 | 1 | alternate |
| hysteria2.quic-salamander.tcp | down | 35 | 35.0 | 35.0 | 1 | alternate |
| wireguard.ikpsk2.tcp | up | 35 | 8.126464 | 35.0 | 1 | inconclusive |
| wireguard.ikpsk2.tcp | down | 35 |  | 35.0 | 1 | inconclusive |

## EU-C Shadowsocks AES-128-GCM TCP

These attempts use TCP for the outer transport and the application, the tcp_gate carrier and the same Shadowsocks client release on both sides. The separate [WireGuard TCP observations](european-wireguard.md) use an outer UDP transport with the v3 carrier. Both use the Windows drain driver. The two protocols have different clients and server implementations.

Kerlico attempt 1 stopped during preparation. Attempt 2 completed four probes and both endpoints exited with zero status. The verifier looked up a client report before it was attached to the result. Replaying the saved records confirmed the probes. The original failed status remains visible. Later checks attach that report before validation. This correction changed neither the measurement software nor the acceptance criteria.

The Kerlico level-one attempt 4 stopped for paging before any application event. A preparation or resource stop supplies no rate.

| Server | Attempt | Level | Outcome | Note | Probes | Probe p50 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| kerlico | 1 | 0 | skipped | setup | — | — |
| kerlico | 2 | 0 | failed | report_order | 4 | 234.8339 |
| kerlico | 3 | 0 | ok | — | 4 | 239.4169 |
| upstream | 1 | 0 | ok | — | 4 | 272.2645 |
| kerlico | 4 | 1 | failed | paging | — | — |
| upstream | 2 | 1 | ok | — | 12 | 241.6182 |
| kerlico | 5 | 1 | ok | — | 12 | 238.7672 |
| upstream | 3 | 4 | ok | — | 12 | 247.1985 |
| kerlico | 6 | 4 | skipped | network | — | — |
| kerlico | 7 | 4 | ok | — | 12 | 241.3318 |

Each level-one direction targets 4,375,000 bytes in one second. Delivery divides all verified bytes received by submitted bytes. A successful first-level comparison does not qualify for the [four-rate table](full-comparisons.md).

| Server | Attempt | Direction | Submitted B | Unsubmitted B | On-time B | Tail B | On-time Mbit/s | Delivery % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| upstream | 2 | up | 2654208 | 1720792 | 2621440 | 32768 | 20.971520 | 100.0 |
| upstream | 2 | down | 4375000 | 0 | 4375000 | 0 | 35.000000 | 100.0 |
| kerlico | 5 | up | 2523136 | 1851864 | 2359296 | 163840 | 18.874368 | 100.0 |
| kerlico | 5 | down | 4375000 | 0 | 4375000 | 0 | 35.000000 | 100.0 |

## EU-C Shadowsocks TCP across four rates

Each row compares the first complete four-rate session for each server with the same Windows sslocal v1.25.0 client. The servers were Kerlico v2.7.1 and ssserver v1.25.0. Both the application and outer transport used TCP. Each session ran independently. The [primary comparison](paired.csv) keeps earlier eligible windows at 35 Mbit/s. This table uses each full session’s own 35 Mbit/s windows. Rates count bytes received during the one-second window, including frame headers. A single run per side cannot establish a ranking.

| Cipher | Target Mbit/s | Direction | Kerlico attempt | Kerlico Mbit/s | Upstream attempt | Upstream Mbit/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| aes-128-gcm | 35 | up | 7 | 18.350080 | 3 | 19.660800 |
| aes-128-gcm | 35 | down | 7 | 35.000000 | 3 | 35.000000 |
| aes-128-gcm | 105 | up | 7 | 99.090432 | 3 | 98.304000 |
| aes-128-gcm | 105 | down | 7 | 105.000000 | 3 | 104.595456 |
| aes-128-gcm | 525 | up | 7 | 464.781312 | 3 | 465.305600 |
| aes-128-gcm | 525 | down | 7 | 448.790528 | 3 | 430.964736 |
| aes-128-gcm | 955 | up | 7 | 856.686592 | 3 | 854.065152 |
| aes-128-gcm | 955 | down | 7 | 575.143936 | 3 | 550.764544 |
| aes-256-gcm | 35 | up | 3 | 20.971520 | 3 | 21.757952 |
| aes-256-gcm | 35 | down | 3 | 35.000000 | 3 | 35.000000 |
| aes-256-gcm | 105 | up | 3 | 99.352576 | 3 | 99.090432 |
| aes-256-gcm | 105 | down | 3 | 105.000000 | 3 | 104.333312 |
| aes-256-gcm | 525 | up | 3 | 471.597056 | 3 | 470.548480 |
| aes-256-gcm | 525 | down | 3 | 483.917824 | 3 | 460.849152 |
| aes-256-gcm | 955 | up | 3 | 859.832320 | 3 | 928.251904 |
| aes-256-gcm | 955 | down | 3 | 597.950464 | 3 | 591.659008 |
| chacha20-ietf-poly1305 | 35 | up | 2 | 19.922944 | 2 | 20.447232 |
| chacha20-ietf-poly1305 | 35 | down | 2 | 35.000000 | 2 | 35.000000 |
| chacha20-ietf-poly1305 | 105 | up | 2 | 99.352576 | 2 | 98.304000 |
| chacha20-ietf-poly1305 | 105 | down | 2 | 105.000000 | 2 | 105.000000 |
| chacha20-ietf-poly1305 | 525 | up | 2 | 470.548480 | 2 | 451.936256 |
| chacha20-ietf-poly1305 | 525 | down | 2 | 478.412800 | 2 | 441.712640 |
| chacha20-ietf-poly1305 | 955 | up | 2 | 887.357440 | 2 | 844.627968 |
| chacha20-ietf-poly1305 | 955 | down | 2 | 588.513280 | 2 | 565.706752 |

Every submitted byte arrived by the end of settlement in these sessions. At 955 Mbit/s the download windows show two separate shortfalls. Some planned bytes were never submitted. Some submitted bytes arrived after the window closed. The [full ledger](full-windows.csv) separates both counts at every rate.

| Cipher | Direction | Server | Submitted B | Unsubmitted B | On-time B | Late B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| aes-128-gcm | up | kerlico | 114786304 | 4588696 | 107085824 | 7700480 |
| aes-128-gcm | up | upstream | 114163712 | 5211288 | 106758144 | 7405568 |
| aes-128-gcm | down | kerlico | 75923456 | 43451544 | 71892992 | 4030464 |
| aes-128-gcm | down | upstream | 117506048 | 1868952 | 68845568 | 48660480 |
| aes-256-gcm | up | kerlico | 116195328 | 3179672 | 107479040 | 8716288 |
| aes-256-gcm | up | upstream | 119341056 | 33944 | 116031488 | 3309568 |
| aes-256-gcm | down | kerlico | 80117760 | 39257240 | 74743808 | 5373952 |
| aes-256-gcm | down | upstream | 110919680 | 8455320 | 73957376 | 36962304 |
| chacha20-ietf-poly1305 | up | kerlico | 118554624 | 820376 | 110919680 | 7634944 |
| chacha20-ietf-poly1305 | up | upstream | 112656384 | 6718616 | 105578496 | 7077888 |
| chacha20-ietf-poly1305 | down | kerlico | 76972032 | 42402968 | 73564160 | 3407872 |
| chacha20-ietf-poly1305 | down | upstream | 114327552 | 5047448 | 70713344 | 43614208 |

The [attempt history](full-attempts.csv) retains these skipped full schedules. Neither endpoint recorded an application event during these attempts.

| Cipher | Server | Attempt | Reason |
| --- | ---: | ---: | ---: |
| aes-128-gcm | kerlico | 6 | network |
| aes-256-gcm | kerlico | 2 | setup |

## EU-C Shadowsocks AES-128-GCM UDP

A safeguard stopped Kerlico attempt 1 during preflight. The server recorded one completed probe. The client supplied no application record. No steady window ran. This attempt provides no rate or conclusion about protocol support.

A client-side safeguard also stopped attempt 3 during preflight. The server counted two completed probes. The client reported no application events. Neither attempt supplies a transfer window.

Later UDP attempts use a separate driver build with unchanged measurement logic. Each field record identifies its client release and driver build. A paired schedule requires the same driver, client release, carrier and level on both sides. Probe-only attempts add no matrix positions. Shadowsocks TCP stays on its original driver.
