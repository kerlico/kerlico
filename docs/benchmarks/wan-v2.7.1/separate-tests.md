# Separate client tests

These tests use different client builds or local connections. They add no positions to the [primary matrix](matrix.csv) or the [four-rate comparison](full-comparisons.md). Each attempt is identified by series, case, server and attempt number. Client changes start separate series even when the library version stays the same.

## European field observations

The [field records](separate-field.jsonl) include the original OpenVPN key-method-2 test client and the revised AnyTLS 0.0.13 and Mieru 3.41.0 clients. The revised clients changed how connections close. This first revision was tested only against Kerlico 2.7.1. The original AnyTLS and Mieru attempts remain in the [earlier field records](european-field.jsonl). The OpenVPN test client implements the protocol in Go. It is separate from the official OpenVPN command-line client.

The [six-case OpenVPN series](separate-openvpn.jsonl) uses a revised test client. The two possible servers are Kerlico 2.7.1 and OpenVPN Community 2.7.10. This series covers TCP probes and the first rate only. It has its own attempt numbering. No cross-build rate comparison is made.

The bilateral series uses a later client build. Each row identifies the server that was actually tested. The earlier revised series was Kerlico-only. Do not pool attempts across these builds. A successful probe check supplies no throughput.

ShadowTLS reference tests use AnyTLS 0.0.13 and sing-shadowtls 0.2.1 against the Kerlico server only. They do not supply an upstream comparison.

The first thirteen records in [separate-openvpn.jsonl](separate-openvpn.jsonl) contain twelve successful four-probe checks and one skip before testing. All six combinations completed the probes against both servers. The first 35 Mbit/s attempt used AES-256-GCM with the TLS exporter against Kerlico. Both warm-ups and the upload had matching receipts with timing warnings. The download lacked a final receipt and the receiver recorded a partial frame of 32,704 bytes. Neither endpoint supplied final transport counts. This failed session provides no clean comparison or throughput limit.

In the bilateral AnyTLS series, upstream attempt 2 failed after a timing warning on the upload warm-up. No other step triggered a warning. Both endpoints confirmed both steady windows. The two steady windows from this failed attempt remain visible in the [rate ledger](coverage.md#separate-steady-windows). They do not qualify for rate coverage.

In the same bilateral series, Kerlico completed all eight AnyTLS steady windows in attempt 8 at R4. Mieru attempt 5 against Kerlico stopped during probes. The [endpoint evidence](field-evidence.md#separate-anytls-and-mieru-tcp-results) gives the directional byte totals, on-time rates and stop readings. Neither session changes the primary comparison.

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
| anytls.tls.tcp | bilateral | kerlico | 6 | 0 | ok | passed | none | — | 4/4 | 240000700 |
| anytls.tls.tcp | bilateral | upstream | 1 | 0 | ok | passed | none | — | 4/4 | 236770300 |
| mieru.v3-tcp.tcp | bilateral | kerlico | 4 | 0 | ok | passed | none | — | 4/4 | 234218200 |
| mieru.v3-tcp.tcp | bilateral | upstream | 1 | 0 | ok | passed | none | — | 4/4 | 235447900 |
| anytls.tls.tcp | bilateral | kerlico | 7 | 1 | ok | passed | none | — | 12/12 | 244181900 |
| anytls.tls.tcp | bilateral | upstream | 2 | 1 | failed | validation | validation | — | 12/12 | 239967100 |
| anytls.shadowtls-v1.tcp | reference | kerlico | 1 | 0 | ok | passed | none | — | 4/4 | 240509000 |
| anytls.shadowtls-v2.tcp | reference | kerlico | 1 | 0 | ok | passed | none | — | 4/4 | 237951300 |
| anytls.shadowtls-v3.tcp | reference | kerlico | 1 | 0 | ok | passed | none | — | 4/4 | 245831400 |
| anytls.shadowtls-v1.tcp | reference | kerlico | 2 | 1 | ok | passed | none | — | 12/12 | 244479200 |
| anytls.shadowtls-v2.tcp | reference | kerlico | 2 | 1 | skipped | before probes | paging | — | — | — |
| anytls.tls.tcp | bilateral | kerlico | 8 | 4 | ok | passed | none | — | 12/12 | 244614600 |
| mieru.v3-tcp.tcp | bilateral | kerlico | 5 | 1 | failed | during probes | interrupted | — | 8/12 | — |
| mieru.v3-tcp.tcp | bilateral | upstream | 2 | 1 | ok | passed | none | — | 12/12 | 238531900 |
| anytls.shadowtls-v3.tcp | reference | kerlico | 2 | 1 | failed | validation | validation | — | 12/12 | 238288000 |
| openvpn.aes-256-gcm-tls-ekm.tcp | revised | kerlico | 1 | 0 | ok | passed | none | — | 4/4 | 238590000 |
| openvpn.aes-256-gcm-tls-ekm.tcp | revised | upstream | 1 | 0 | ok | passed | none | — | 4/4 | 238914200 |
| openvpn.aes-256-gcm-prf.tcp | revised | kerlico | 1 | 0 | ok | passed | none | — | 4/4 | 238898400 |
| openvpn.aes-256-gcm-prf.tcp | revised | upstream | 1 | 0 | ok | passed | none | — | 4/4 | 237031000 |
| openvpn.aes-128-gcm-tls-ekm.tcp | revised | kerlico | 1 | 0 | skipped | before probes | memory pressure | — | — | — |
| openvpn.aes-128-gcm-tls-ekm.tcp | revised | kerlico | 2 | 0 | ok | passed | none | — | 4/4 | 237007800 |
| openvpn.aes-128-gcm-tls-ekm.tcp | revised | upstream | 1 | 0 | ok | passed | none | — | 4/4 | 236933400 |
| openvpn.aes-128-gcm-prf.tcp | revised | kerlico | 1 | 0 | ok | passed | none | — | 4/4 | 234515200 |
| openvpn.aes-128-gcm-prf.tcp | revised | upstream | 1 | 0 | ok | passed | none | — | 4/4 | 238735000 |
| openvpn.chacha20-poly1305-tls-ekm.tcp | revised | kerlico | 1 | 0 | ok | passed | none | — | 4/4 | 244358100 |
| openvpn.chacha20-poly1305-tls-ekm.tcp | revised | upstream | 1 | 0 | ok | passed | none | — | 4/4 | 237054800 |
| openvpn.chacha20-poly1305-prf.tcp | revised | kerlico | 1 | 0 | ok | passed | none | — | 4/4 | 236487400 |
| openvpn.chacha20-poly1305-prf.tcp | revised | upstream | 1 | 0 | ok | passed | none | — | 4/4 | 243973200 |
| openvpn.aes-256-gcm-tls-ekm.tcp | revised | kerlico | 2 | 1 | failed | during transfer | interrupted | — | 12/12 | 242624000 |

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
| anytls.tls.tcp | bilateral | kerlico | 6 | yes | yes | yes | yes | yes | no | yes | yes |
| anytls.tls.tcp | bilateral | upstream | 1 | yes | yes | yes | yes | yes | no | yes | yes |
| mieru.v3-tcp.tcp | bilateral | kerlico | 4 | yes | yes | yes | yes | yes | no | yes | yes |
| mieru.v3-tcp.tcp | bilateral | upstream | 1 | yes | yes | yes | yes | yes | no | yes | yes |
| anytls.tls.tcp | bilateral | kerlico | 7 | yes | yes | yes | yes | yes | yes | yes | yes |
| anytls.tls.tcp | bilateral | upstream | 2 | yes | yes | yes | yes | yes | yes | yes | yes |
| anytls.shadowtls-v1.tcp | reference | kerlico | 1 | yes | yes | yes | yes | yes | no | yes | yes |
| anytls.shadowtls-v2.tcp | reference | kerlico | 1 | yes | yes | yes | yes | yes | no | yes | yes |
| anytls.shadowtls-v3.tcp | reference | kerlico | 1 | yes | yes | yes | yes | yes | no | yes | yes |
| anytls.shadowtls-v1.tcp | reference | kerlico | 2 | yes | yes | yes | yes | yes | yes | yes | yes |
| anytls.shadowtls-v2.tcp | reference | kerlico | 2 | no | no | no | — | no | no | no | no |
| anytls.tls.tcp | bilateral | kerlico | 8 | yes | yes | yes | yes | yes | yes | yes | yes |
| mieru.v3-tcp.tcp | bilateral | kerlico | 5 | yes | no | no | — | yes | no | no | no |
| mieru.v3-tcp.tcp | bilateral | upstream | 2 | yes | yes | yes | yes | yes | yes | yes | yes |
| anytls.shadowtls-v3.tcp | reference | kerlico | 2 | yes | yes | yes | yes | yes | yes | yes | yes |
| openvpn.aes-256-gcm-tls-ekm.tcp | revised | kerlico | 1 | yes | yes | yes | yes | yes | no | yes | yes |
| openvpn.aes-256-gcm-tls-ekm.tcp | revised | upstream | 1 | yes | yes | yes | yes | yes | no | yes | yes |
| openvpn.aes-256-gcm-prf.tcp | revised | kerlico | 1 | yes | yes | yes | yes | yes | no | yes | yes |
| openvpn.aes-256-gcm-prf.tcp | revised | upstream | 1 | yes | yes | yes | yes | yes | no | yes | yes |
| openvpn.aes-128-gcm-tls-ekm.tcp | revised | kerlico | 1 | no | — | no | — | no | no | no | no |
| openvpn.aes-128-gcm-tls-ekm.tcp | revised | kerlico | 2 | yes | yes | yes | yes | yes | no | yes | yes |
| openvpn.aes-128-gcm-tls-ekm.tcp | revised | upstream | 1 | yes | yes | yes | yes | yes | no | yes | yes |
| openvpn.aes-128-gcm-prf.tcp | revised | kerlico | 1 | yes | yes | yes | yes | yes | no | yes | yes |
| openvpn.aes-128-gcm-prf.tcp | revised | upstream | 1 | yes | yes | yes | yes | yes | no | yes | yes |
| openvpn.chacha20-poly1305-tls-ekm.tcp | revised | kerlico | 1 | yes | yes | yes | yes | yes | no | yes | yes |
| openvpn.chacha20-poly1305-tls-ekm.tcp | revised | upstream | 1 | yes | yes | yes | yes | yes | no | yes | yes |
| openvpn.chacha20-poly1305-prf.tcp | revised | kerlico | 1 | yes | yes | yes | yes | yes | no | yes | yes |
| openvpn.chacha20-poly1305-prf.tcp | revised | upstream | 1 | yes | yes | yes | yes | yes | no | yes | yes |
| openvpn.aes-256-gcm-tls-ekm.tcp | revised | kerlico | 2 | yes | no | no | — | yes | yes | no | no |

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
