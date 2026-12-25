# Separate client tests

These tests use different client builds or local connections. They add no positions to the [primary matrix](matrix.csv) or the [four-rate comparison](full-comparisons.md). Each attempt is identified by series, case, server and attempt number. Client changes start separate series even when the library version stays the same.

## European field observations

The [field records](separate-field.jsonl) include the original OpenVPN key-method-2 test client and the revised AnyTLS 0.0.13 and Mieru 3.41.0 clients. The revised clients changed how connections close. They were tested only against Kerlico 2.7.1. The original AnyTLS and Mieru attempts remain in the [earlier field records](european-field.jsonl). The OpenVPN test client implements the protocol in Go. It is separate from the official OpenVPN command-line client.

| Case | Client | Server | Attempt | Level | Outcome | Original stage | Reason | Replay | Client probes | Median ns |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| openvpn.aes-256-gcm-tls-ekm.tcp | original | kerlico | 1 | 0 | skipped | before probes | memory pressure | — | — | — |
| openvpn.aes-256-gcm-tls-ekm.tcp | original | kerlico | 2 | 0 | failed | measurement shutdown | measurement shutdown | — | 4/4 | 239994500 |
| anytls.tls.tcp | revised | kerlico | 2 | 0 | failed | validation | validation | confirmed | 4/4 | 239375400 |
| anytls.tls.tcp | revised | kerlico | 3 | 0 | failed | validation | validation | confirmed | 4/4 | 243893200 |
| mieru.v3-tcp.tcp | revised | kerlico | 2 | 0 | ok | passed | none | — | 4/4 | 246503000 |
| anytls.tls.tcp | revised | kerlico | 4 | 0 | skipped | before probes | network | — | — | — |
| anytls.tls.tcp | revised | kerlico | 5 | 0 | ok | passed | none | — | 4/4 | 238691300 |
| mieru.v3-tcp.tcp | revised | kerlico | 3 | 1 | failed | during probes | background CPU | — | 8/12 | — |

Level zero requests four probes and has no throughput window. A higher level requests twelve probes before any warm-up. A dash means no client probe count was reported. A skipped attempt before probes supplies no measurement. A partial probe count supplies no transfer rate.

### Endpoint evidence

The start flag refers to the application test. Each endpoint has a separate completion result. A side can report failure during preparation before any probe runs. A dash in a completion column means there was no recorded result for that component. The server measurement component can finish even when the overall server side fails. Application readings include partial probe counts. Transport readings require a byte counter.

| Case | Client | Server | Attempt | Started | Client completed | Server completed | Server measurement completed | Client events | Server events | Client counters | Server counters |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| openvpn.aes-256-gcm-tls-ekm.tcp | original | kerlico | 1 | no | — | no | — | no | no | no | no |
| openvpn.aes-256-gcm-tls-ekm.tcp | original | kerlico | 2 | yes | yes | no | yes | yes | no | yes | no |
| anytls.tls.tcp | revised | kerlico | 2 | yes | yes | yes | yes | yes | no | yes | yes |
| anytls.tls.tcp | revised | kerlico | 3 | yes | yes | yes | yes | yes | no | yes | yes |
| mieru.v3-tcp.tcp | revised | kerlico | 2 | yes | yes | yes | yes | yes | no | yes | yes |
| anytls.tls.tcp | revised | kerlico | 4 | no | no | no | — | no | no | no | no |
| anytls.tls.tcp | revised | kerlico | 5 | yes | yes | yes | yes | yes | no | yes | yes |
| mieru.v3-tcp.tcp | revised | kerlico | 3 | yes | no | no | — | yes | no | no | no |

### Why the attempts stopped

- **Original OpenVPN attempt 1.** The two consecutive server intervals each lasted 1,001 ms. Memory pressure stall time rose from 0% to 3.413%. The application test never started.
- **Original OpenVPN attempt 2.** All four probes completed. The client recorded 4,645 transport bytes. The server measurement component completed, but the server side failed during shutdown and supplied no transport counters. The client counts alone cannot establish agreement.
- **AnyTLS attempts 2 and 3.** Both failed during validation. Replaying each saved record confirmed both endpoint completions, four probes and matching transport bytes and frame counts. According to the test operator, the verifier requested completion results too early on attempt 2 and client statistics too early on attempt 3. The saved counters cannot establish the timing of those requests. The original outcomes remain failed. A replay adds no attempt.
- **AnyTLS attempt 4.** The client network check stopped the attempt before probes. The network reading is unavailable. No rate can be inferred.
- **Mieru attempt 3.** The client completed eight of twelve probes. Estimated server background CPU use was 18.0%, 49.9% and 49.9% over the last three consecutive intervals of 1,015, 1,008 and 1,008 ms. The test stopped before warm-up. No transfer window began.

AnyTLS attempt 5 and Mieru attempt 2 passed fresh probe checks only. In the field records, each pair under `interval_ms_and_value` gives an interval length in milliseconds followed by the measured value in the stated unit. Samples are in observation order. A missing reading has an empty list and an availability flag of false. A null completion result means unavailable. The separate replay column records only retrospective checks.

## Local checks

The [loopback records](separate-loopback.jsonl) include successful and failed attempts. The original and revised OpenVPN series use different connection shutdown sequences. Local attempts are numbered in recording order within each case, series and server. Field attempts retain their recorded numbers. Two preliminary attempts tested when to close the outer connection relative to the inner acknowledgment. The delayed tests added a 130 ms application queue in each direction on one machine. They cannot estimate field latency or throughput. The revised AnyTLS and Mieru tests use the Kerlico server only. In both delayed OpenVPN series all twelve probe checks passed and all twelve first-level runs stopped during warm-up. No server window was available to confirm those interrupted measurements.

| Protocol | Series | Server | Attempts | Passed | Failed |
| --- | ---: | ---: | ---: | ---: | ---: |
| anytls | local revised | kerlico | 5 | 5 | 0 |
| mieru | local revised | kerlico | 5 | 5 | 0 |
| openvpn | local acknowledged close | upstream | 1 | 1 | 0 |
| openvpn | local early close | upstream | 1 | 0 | 1 |
| openvpn | local original | kerlico | 26 | 25 | 1 |
| openvpn | local original | upstream | 29 | 23 | 6 |
| openvpn | local original delayed | kerlico | 12 | 6 | 6 |
| openvpn | local original delayed | upstream | 12 | 6 | 6 |
| openvpn | local revised | kerlico | 30 | 30 | 0 |
| openvpn | local revised | upstream | 29 | 23 | 6 |
| openvpn | local revised delayed | kerlico | 12 | 6 | 6 |
| openvpn | local revised delayed | upstream | 12 | 6 | 6 |

## Reading the records

Each JSON line holds one attempt. Event arrays keep client and server observations separate. An empty array means no event was recorded on that side. The probe fields give the first duration and reported percentiles in nanoseconds. A failed probe sequence reports only its completed count. The stage describes how far the attempt progressed. A resource interruption does not determine protocol support.

For transfer events, steps 0 and 1 are warm-ups. Later steps alternate upload and download through the requested level. For a receiver, the four interval counts cover the scheduled window and drain bytes arrived later. The application result distinguishes success, a timing warning and other failure. A one-sided event or a missing receipt cannot establish delivery. A late result alone does not establish settlement.

The client counter sums transmit and receive bytes. The outer and inner server counters describe opposite ends of the transport path. For a successful session all three byte counts agree and input frames at one end equal output frames at the other. These counts include protocol traffic and differ from application byte counts. CPU times are in microseconds and peak memory is in KiB. Missing counters are unavailable.
