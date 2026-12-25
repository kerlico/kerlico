# Kerlico 2.7.1 WAN measurements (ongoing draft)

## Summary

The [first complete four-rate comparisons](full-comparisons.md) select whole sessions independently of the [first eligible window ledger](paired.csv).

The IPv4 study has **501 measurements for 1,232 planned positions** across 70 of 77 cases. The server stays in Japan. The primary clients are JP-C in Japan and EU-C in Europe. The [previous European client](eu-pilot.md) is excluded from every primary table. The count of flagged measurements is 14. The four target rates are 35, 105, 525 and 955 Mbit/s in each direction. The [per-case table](rates.md) lists on-time receive rates. Each one-second window describes one connection and route. It cannot establish sustainable capacity.

At the 955 Mbit/s target on the Japan route, median on-time TCP delivery was 941.49 Mbit/s (28/34) up and 923.66 Mbit/s (28/34) down. UDP delivery was 597.79 Mbit/s (21/43) up and 848.23 Mbit/s (21/43) down. The fractions count observed cases out of those planned. Earlier stops can exclude slower cases at this target.

This is an interim snapshot. The [upstream comparison](upstream.md) covers 26 Japanese WAN attempts. Both implementations have measurements at 24 positions. The [EU-C case map](native.md) identifies the 49 Windows comparison candidates. The [European field ledger](#european-field-attempts) separates probe checks from measured transfers.

The [supplemental Mieru analysis](alternate.md) keeps alternative backend checks separate from every primary count.

## Table of contents

[Cutoffs](#data-included-in-this-draft) · [Coverage](#coverage) · [Throughput and delivery](#throughput-and-delivery) · [Latency](#latency) · [Missing Japanese windows](#missing-japanese-windows) · [Attempts and gaps](#attempts-and-gaps) · [Method](method.md) · [Controls](controls.md)

## Data included in this draft

Collection is ongoing. The cutoffs below refer to the last included record in each separate series. A missed, skipped or interrupted attempt still counts as a record. Only confirmed peer measurements contribute rates.

| Client | Server | Records | Last included case | Attempt | Level |
|---|---|---:|---|---:|---:|
| JP-C | Kerlico | 105 | mieru.v3-udp.udp | 6 | all |
| JP-C | Upstream | 26 | shadowsocks.aes-128-gcm.udp | 3 | 4 |
| EU-C | Kerlico | 3 | wireguard.ikpsk2.tcp | 3 | 1 |
| EU-C | Upstream | 2 | wireguard.ikpsk2.tcp | 2 | 1 |
| EU-PILOT | Kerlico | 7 | shadowsocks.aes-128-gcm.tcp | 1 | all |

The [prior European series](eu-pilot.md) is excluded from the primary measurements. A requested level or full schedule does not imply completion.

## Coverage

Each case fixes the module, outer transport, inner service and security or framing options. Each client region contributes eight planned cells per case. Upload goes from client to server. Download goes from server to client. The Japanese client and server are separate machines.

| Client | Attempted | Complete | Partial | No measurement | Skipped only | Unscheduled | Eight cells | Measured cells | Flagged |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| JP | 75 | 46 | 24 | 5 | 2 | 0 | 49 | 500 | 13 |
| EU | 1 | 0 | 1 | 0 | 0 | 76 | 0 | 1 | 1 |

The [case ledger](coverage.csv) gives each case one state per region. Attempted cases comprise complete, partial and no measurement. A complete case has a successful full sweep. A partial case has at least one measured pair but no successful full sweep. A case with no measurement started without any usable steady pair. Skipped and unscheduled cases never started. “Eight cells” counts cases with a measurement at every target and direction across any number of attempts, including flagged observations. The last two columns count individual target and direction pairs.

| Module | TCP cases | UDP cases | Japan measured | Europe measured |
| --- | ---: | ---: | ---: | ---: |
| shadowsocks | 8 | 8 | 111/128 | 0/128 |
| socks | 2 | 2 | 28/32 | 0/32 |
| vless | 8 | 9 | 106/136 | 0/136 |
| anytls | 4 | 12 | 118/128 | 0/128 |
| mieru | 2 | 2 | 0/32 | 0/32 |
| hysteria2 | 2 | 2 | 26/32 | 0/32 |
| wireguard | 2 | 2 | 20/32 | 1/32 |
| openvpn | 6 | 6 | 91/96 | 0/96 |

The [catalog](catalog.csv) expands 11 architecture families into 34 inner TCP cases and 43 inner UDP cases. Aliases, optional congestion tuning, IPv6 and simultaneous bidirectional load are outside this comparison. [Direct and local tests](controls.md) contribute no protocol measurements.

## Throughput and delivery

The [first complete sweeps](sweeps.md) keep the eight measured steps together for each of 46 case and region combinations. The main table uses the earliest measured pair at each target and can combine several attempts.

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
| EU | TCP | up | 35 | 1/34 | 1 | 24.38 | 8.13 | 8.13 | 8.13 | 100.00 |
| EU | TCP | up | 105 | 0/34 | 0 | — | — | — | — | — |
| EU | TCP | up | 525 | 0/34 | 0 | — | — | — | — | — |
| EU | TCP | up | 955 | 0/34 | 0 | — | — | — | — | — |
| EU | TCP | down | 35 | 0/34 | 0 | — | — | — | — | — |
| EU | TCP | down | 105 | 0/34 | 0 | — | — | — | — | — |
| EU | TCP | down | 525 | 0/34 | 0 | — | — | — | — | — |
| EU | TCP | down | 955 | 0/34 | 0 | — | — | — | — | — |
| EU | UDP | up | 35 | 0/43 | 0 | — | — | — | — | — |
| EU | UDP | up | 105 | 0/43 | 0 | — | — | — | — | — |
| EU | UDP | up | 525 | 0/43 | 0 | — | — | — | — | — |
| EU | UDP | up | 955 | 0/43 | 0 | — | — | — | — | — |
| EU | UDP | down | 35 | 0/43 | 0 | — | — | — | — | — |
| EU | UDP | down | 105 | 0/43 | 0 | — | — | — | — | — |
| EU | UDP | down | 525 | 0/43 | 0 | — | — | — | — | — |
| EU | UDP | down | 955 | 0/43 | 0 | — | — | — | — | — |

The receiver starts its own clock when it verifies the first complete frame. A sender can submit less than its target. A receiver can verify all submitted data after its timed window. Inspect [both peers](windows.csv) before attributing a shortfall to packet loss. Flagged observations remain in the distributions, even if they stopped the session. Delivery percentage is undefined if the sender submitted zero bytes. The group table gives the denominator for each statistic. Later targets can exclude cases that stopped early.

## Latency

The client measured 12 sequential 64-byte round trips before each full sweep. Preflight probes include scheduling and protocol processing. The sixth ordered sample is p50. Both p95 and p99 equal the sample maximum. The table summarizes [session statistics](attempts.csv), including sessions that stopped later. Individual probe times are unavailable for this driver, so pooled probe percentiles cannot be recovered.

| Client | Sessions | Probes | Median p50 ms | Median maximum ms | Largest maximum ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| JP | 78 | 936 | 2.112 | 7.370 | 208.592 |
| EU | 1 | 12 | 255.688 | 770.115 | 770.115 |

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

The [attempt ledger](attempts.csv) contains 106 records, including 28 additional records for previously listed case and region pairs. The number of successful sessions was 46 for full sweeps, 1 for limited sweeps and 0 for single-step retries. Checked outcomes were 32 `failed`, 47 `ok`, 27 `skipped`. Earlier valid steps remain eligible when a later step fails. The [selection table](matrix.csv) uses the lowest eligible attempt number. Every recorded retry, warm-up and partial step remains in the [raw sessions](sessions.jsonl).

| Client | Status | Controller reason | Records |
| --- | ---: | ---: | ---: |
| EU | failed | validation | 1 |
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

Missing cells by reason were 614 `not_attempted`, 5 `one_peer`, 92 `session_no_window`, 16 `skipped`, 4 `unsettled`. A blank CSV field indicates an unavailable or inapplicable value. A recorded zero remains zero. The [method](method.md) defines the clocks, resource counters, selection rules and calculations. The data exclude machine identifiers, addresses, absolute times and private system details.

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

The [EU-C window ledger](european-windows.csv) retains warm-ups and partial records from each server. A matched schedule requires both sessions to finish at the same level with every step paired. Different congestion control remains an alternate comparison.

### EU-C other upstream observations

| Case | Direction | Target Mbit/s | Kerlico Mbit/s | Upstream Mbit/s | Level | Comparison |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| wireguard.ikpsk2.tcp | up | 35 | 8.126464 | 35.0 | 1 | inconclusive |
| wireguard.ikpsk2.tcp | down | 35 |  | 35.0 | 1 | inconclusive |
