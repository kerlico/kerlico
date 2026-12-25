# EU-C WireGuard TCP observations

This page covers only the EU-C client and the WireGuard case without a preshared key. The outer transport is UDP. The inner application uses TCP. Upload runs from client to server and download runs from server to client. The [field records](european-field.jsonl) include both server implementations. The earlier European pilot is a separate cohort.

## Application probes

Level zero requests four exchanges. Level one starts a new connection with twelve exchanges. Times are client-side application round trips in milliseconds. They include endpoint processing. The first exchange can include setup work. Neither these timings nor the session exit codes directly measure TCP acknowledgment latency. Blank cells indicate unavailable observations.

| Server | Attempt | Level | Session | Server exit | Client exit | Probes | First ms | p50 ms | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| kerlico | 1 | 0 | failed | 1 | 2 | — | — | — | — | — |
| kerlico | 2 | 0 | ok | 0 | 0 | 4 | 777.0096 | 253.1199 | 777.0096 | 777.0096 |
| upstream | 1 | 0 | ok | 0 | 0 | 4 | 764.4972 | 252.5051 | 764.4972 | 764.4972 |
| kerlico | 3 | 1 | failed | 1 | 2 | 12 | 770.1146 | 255.6881 | 770.1146 | 770.1146 |
| upstream | 2 | 1 | ok | 0 | 0 | 12 | 728.5053 | 241.4725 | 728.5053 | 728.5053 |

## Steady 35 Mbit/s windows

Each direction targets 4,375,000 bytes over one second. On-time bytes are complete verified frames received during that second. Tail bytes are complete frames received afterwards. Both include frame headers. The receiver rate uses on-time bytes only. A diagnostic rate from an unsettled window cannot supply a result to either side of the [comparison ledger](paired.csv). Eligibility refers to a single window. Matching two implementations also requires compatible, successful schedules.

| Server | Attempt | Direction | TX status | RX status | On-time B | Tail B | Receiver Mbit/s | Window | Eligible |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| kerlico | 3 | up | 14 | 14 | 1015808 | 2031616 | 8.126464 | tail_warning | yes |
| kerlico | 3 | down | 4 | 8 | 1015808 | 1310720 | 8.126464 | unsettled | no |
| upstream | 2 | up | 0 | 0 | 4375000 | 0 | 35.000000 | paired | yes |
| upstream | 2 | down | 0 | 0 | 4375000 | 0 | 35.000000 | paired | yes |

## Submission and final delivery

Complete-frame counts are local observations. Unsubmitted bytes are planned bytes that the sender did not submit. Final delivery divides all verified bytes received, including the tail, by submitted bytes. These quantities require matching final receipts. The receiver partial-frame count is separate from completed frames. Without settlement, the difference between local counters does not establish loss. See [window records](european-windows.csv) for the warm-ups and timing details.

| Server | Attempt | Direction | TX complete B | RX complete B | RX partial B | Submitted B | Unsubmitted B | Delivery % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| kerlico | 3 | up | 3047424 | 3047424 | 0 | 3047424 | 1327576 | 100.0 |
| kerlico | 3 | down | 2850816 | 2326528 | 32704 | — | — | — |
| upstream | 2 | up | 4375000 | 4375000 | 0 | 4375000 | 0 | 100.0 |
| upstream | 2 | down | 4375000 | 4375000 | 0 | 4375000 | 0 | 100.0 |

Kerlico attempt 3 failed overall. On upload both peers reported status 14 and confirmed all 93 frames. Of 3,047,424 submitted bytes, one third arrived during the scheduled second and two thirds in the tail. On-time reception reached 23.218469% of the target. The upload counts with a timing warning. On download the sender reported status 4 and the receiver reported status 8. Their complete-frame counts differ by 524,288 bytes, with a further 32,704 bytes in a partial frame at the receiver. The final submission and delivery counts are unknown. The diagnostic download rate remains excluded.

Upstream attempt 2 completed both 35 Mbit/s directions with 4,375,000 bytes submitted and received on time in each. The two servers requested the same schedule, but the first Kerlico level-one attempt did not complete it. These observations cannot support a matched comparison.

The [local TCP stack tests](local-stack.md) examine a possible mechanism under controlled conditions. The field measurements do not identify which limit applied.

Upstream attempt 3 requested all four rates. The server stopped on memory pressure during the probes. Three of twelve exchanges completed. No warm-up or steady window began. This interrupted attempt remains in the [full-schedule history](full-attempts.csv). It contributes no additional rate.
