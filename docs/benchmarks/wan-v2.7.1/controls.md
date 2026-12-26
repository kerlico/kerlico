# Direct paths and local checks

## Summary

All European entries on this page refer to [EU-PILOT](eu-pilot.md). These checks have no role in primary EU-C results.

The [Japanese direct checks](direct.csv) and [pilot direct checks](eu-pilot-direct.csv) measured a low-rate workload without a proxy. The [local tests](local-adapters.csv) exercised the driver and protocol adapters on macOS. Each control uses a separate clock and workload. Neither supplies a missing [protocol result](README.md).

[Direct paths](#direct-paths) · [Local driver](#local-driver) · [Local adapters](#local-adapters)

## Direct paths

The [Japanese direct records](direct.jsonl) and [European pilot records](eu-pilot-direct.jsonl) include every recorded startup decision, health exchange, completed window and reported interruption. The direct checks used JP-C and EU-PILOT. For each of one and four flows, the client scheduled TCP upload, TCP download and a UDP request and reply test in sequence. Each flow sent 416 authenticated 1,200-byte frames over two seconds, nominally 1.9968 Mbit/s per flow in each active direction.

| Client | Attempt | Traffic | Flows | TCP Mbit/s | UDP replies / requests | RTTs | p50 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| EU-PILOT | 5 | tcp up | 1 | 2.0016 | — | 12 | 233.249 | 233.457 |
| EU-PILOT | 5 | tcp down | 1 | 1.7888 | — | 12 | 237.467 | 237.673 |
| EU-PILOT | 5 | udp | 1 | — | 399 / 416 | 399 | 243.091 | 248.505 |
| EU-PILOT | 5 | tcp up | 4 | 7.2041 | — | 48 | 240.945 | 268.786 |
| JP | 5 | tcp up | 1 | 2.0010 | — | 12 | 1.530 | 2.048 |
| JP | 5 | tcp down | 1 | 1.9997 | — | 12 | 1.675 | 3.832 |
| JP | 5 | udp | 1 | — | 416 / 416 | 416 | 1.785 | 4.950 |
| JP | 5 | tcp up | 4 | 8.0046 | — | 48 | 1.612 | 7.438 |
| JP | 5 | tcp down | 4 | 7.9974 | — | 48 | 1.719 | 6.510 |
| JP | 5 | udp | 4 | — | 1659 / 1664 | 1659 | 1.730 | 8.431 |

TCP throughput sums the per-flow ratios of verified bits to receive time. Download timing includes the wait after the client half-closes its upload. Each flow sent 12 small application pings before payload transfer. The TCP latency columns pool these pings within each window. For 12 or 48 observations, nearest-rank p99 is the maximum. UDP latency measures request and reply time for returned datagrams. The sender allows an initial wait for the first response if 24 requests go unanswered. The driver allowed 500 ms after the scheduled UDP sends. Control TCP pings for UDP appear separately in the raw records.

In Japan, the endpoint received all 1,664 four-flow requests and sent 1,664 replies. The client received 1,659. On EU-PILOT, 399 of the first 416 requests reached the endpoint and all 399 replies returned. During EU-PILOT attempt 5, four further TCP connections authenticated for the download test and none reached the payload signal. The memory check stopped the run with 176 MiB available against a 192 MiB floor. The table retains the first four complete windows. No result exists for the final four-flow UDP step of that attempt.

## Local driver

The [48 local windows](local-calibration.jsonl) used two processes on one machine, one flow and a shared monotonic start. Each ran 100 small round trips before a one-second data phase. The three values in `preflight_rtt_ns` are the 50th, 95th and 99th ordered observations. Each `interval_bytes` array contains four 250 ms bins and a fifth bin for late data. The table reports rates from the first four receive bins in decimal Mbit/s. Missing frames and local send errors are totals across the three repeats. UDP pacing can group up to eight packets here. These rates cannot establish the capacity of either WAN endpoint.

| Transport | Direction | Target | Runs | Min | Median | Max | Missing frames | Send errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| tcp | up | 35 | 3 | 34.341 | 35.000 | 35.000 | 0 | 0 |
| tcp | up | 105 | 3 | 105.000 | 105.000 | 105.000 | 0 | 0 |
| tcp | up | 525 | 3 | 524.812 | 525.000 | 525.000 | 0 | 0 |
| tcp | up | 955 | 3 | 954.466 | 954.991 | 954.991 | 0 | 0 |
| tcp | down | 35 | 3 | 35.000 | 35.000 | 35.000 | 0 | 0 |
| tcp | down | 105 | 3 | 105.000 | 105.000 | 105.000 | 0 | 0 |
| tcp | down | 525 | 3 | 525.000 | 525.000 | 525.000 | 0 | 0 |
| tcp | down | 955 | 3 | 954.728 | 954.991 | 954.991 | 0 | 0 |
| udp | up | 35 | 3 | 35.000 | 35.000 | 35.000 | 0 | 0 |
| udp | up | 105 | 3 | 105.000 | 105.000 | 105.000 | 0 | 0 |
| udp | up | 525 | 3 | 478.685 | 525.000 | 525.000 | 4782 | 0 |
| udp | up | 955 | 3 | 561.005 | 955.000 | 955.000 | 40302 | 0 |
| udp | down | 35 | 3 | 35.000 | 35.000 | 35.000 | 0 | 0 |
| udp | down | 105 | 3 | 88.368 | 105.000 | 105.000 | 0 | 0 |
| udp | down | 525 | 3 | 260.842 | 525.000 | 525.000 | 0 | 0 |
| udp | down | 955 | 3 | 264.490 | 955.000 | 955.000 | 0 | 0 |

The [socket-pair tests](local-pairs.jsonl) ran both driver ends in one process. Series 1 ended after two UDP warm-ups and two measured steps. The earlier driver had no local retry counter. Series 2 and 3 completed all ten TCP and UDP steps respectively. Process CPU can overlap between peers in these runs.

## Local adapters

The [case table](local-adapters.csv) and [recorded events](local-adapters.jsonl) include 564 local attempts across 33 series. Series 9 passed all 77 cases with four echo probes each. It checks setup and exchange of small frames. It does not test the four WAN target rates.

| Series | Local workload | OK | Timeout | Other exits |
| --- | ---: | ---: | ---: | ---: |
| 1 | OpenVPN pilot | 12 | 0 | 0 |
| 2 | OpenVPN follow-up | 12 | 0 | 0 |
| 3 | Variable-size echo | 49 | 0 | 0 |
| 4 | Four probes | 49 | 0 | 0 |
| 5 | AnyTLS and OpenVPN | 20 | 0 | 0 |
| 6 | VLESS multiplexing | 7 | 0 | 0 |
| 7 | Full local SOCKS5 | 2 | 0 | 0 |
| 8 | Startup control pilot | 0 | 3 | 0 |
| 9 | Final startup control | 77 | 0 | 0 |
| 10 | Full schedule after startup check | 2 | 0 | 0 |
| 11 | First 35 Mbit/s pilot | 1 | 0 | 0 |
| 12 | V2 development probes | 77 | 0 | 0 |
| 13 | V2 development schedule | 2 | 0 | 0 |
| 14 | V2 safe probes | 77 | 0 | 0 |
| 15 | V2 through 35 | 1 | 0 | 0 |
| 16 | V2 through 105 | 1 | 0 | 0 |
| 17 | V2 through 525 | 1 | 0 | 0 |
| 18 | V2 through 955 | 2 | 0 | 0 |
| 19 | Tail probes | 77 | 0 | 0 |
| 20 | Tail through 35 | 1 | 0 | 0 |
| 21 | Tail through 105 | 1 | 0 | 0 |
| 22 | Tail through 525 | 1 | 0 | 0 |
| 23 | Tail through 955 | 2 | 0 | 0 |
| 24 | Delayed receiver | 1 | 0 | 0 |
| 25 | Delayed receipt | 1 | 0 | 0 |
| 26 | Late control with early exit | 0 | 0 | 1 |
| 27 | Late control with both exits | 0 | 0 | 1 |
| 28 | Revised TCP wait limits, probes | 77 | 0 | 0 |
| 29 | Wait limits through 35 | 1 | 0 | 0 |
| 30 | Wait limits through 105 | 1 | 0 | 0 |
| 31 | Wait limits through 525 | 1 | 0 | 0 |
| 32 | Wait limits through 955 | 2 | 0 | 0 |
| 33 | Revised wait limits with delay | 1 | 0 | 0 |

The first two series exercised the standalone OpenVPN fixture. Series 3 checked four variable-length echoes and series 4 used the measurement driver's four-probe mode. Series 3 and 4 contain only process outcomes and elapsed time. Series 7 ran both SOCKS5 transports through the local speed schedule. In series 8, the three clients reported successful probes before the controller timed out. The test authors narrowed the final flush to standard output before series 9. No stack trace established the cause of the earlier timeouts. Series 10 repeated the two local SOCKS5 schedules with the revised startup checks. Series 11 used an early 35 Mbit/s schedule. Series 12 and 13 used an earlier V2 build that was never used for WAN measurements. Series 14 through 18 used the first nonblocking WAN driver. The short series 14 exercised all 77 cases. The longer local sessions covered the four schedule lengths. Times in `elapsed` are seconds, while `elapsed_ms` uses milliseconds. Exit codes list the server first and client second.

Series 19 through 23 repeated those checks with the updated TCP receipt. Series 24 through 27 deliberately delayed the Shadowsocks 2022 AES-128 TCP adapter on one machine. In series 24 the receiver paused for 1,480 ms. Series 25 added a 1,660 ms data pause and a 256 ms delay on the return control path. Both trials reported status 14 and confirmed receipt at both ends before continuing. Series 26 and 27 used 1,980 ms and 256 ms delays. Neither advanced to the next window. One process exited early in series 26. Both processes exited independently in series 27. These delays describe the test setup and do not measure network latency.

Series 28 through 32 exercised the revised TCP waiting limits. Series 33 repeated the delayed exchange. The sender waited 2,007,989,791 ns for acknowledgment, beyond its previous limit. The receiver measured 1,998,309,250 ns from its first verified frame, within its previous limit. Both confirmed the delayed transfer with status 14 and completed the three subsequent windows.

## Controller checks

The [Japanese setup records](pilots.jsonl) and [European pilot setup records](eu-pilot-pilots.jsonl) distinguish a local run on the fixed server from WAN setup attempts. The local run exercised four round trips within one machine. These setup checks used the earlier four-probe driver, separate from the formal sweeps. Its region code describes the configuration. A WAN pilot requests four 64-byte round trips and has no throughput phase. Its first version required more than 75% idle CPU, less than 8 Mbit/s background traffic and over 210 MiB available memory before proceeding. Skipped pilots sent no measurement data. A combined swap or out-of-memory counter increase cannot identify which event occurred. From the second WAN pilot in each region, the reason field distinguishes these events. The numerical counter remains combined. Starting with attempt 3 in each region, the controller could wait up to 14 samples for three consecutive acceptable readings. From attempt 4 on EU-PILOT and 5 in Japan, up to eight swapped-in pages over five samples were allowed with more than 210 MiB of memory available and pressure below 0.1%. Swap-out and out-of-memory events still stopped the check. These checks are excluded from protocol rates.

| Scope | Region | Attempt | Outcome | Reason | Samples | p50 ms | Max ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| local | — | 1 | ok | completed | 4 | 0.090 | 8.358 |
| wan | JP | 1 | skipped | swap_or_oom | — | — | — |
| wan | EU-PILOT | 1 | skipped | network | — | — | — |
| wan | EU-PILOT | 2 | skipped | available | — | — | — |
| wan | JP | 2 | skipped | swap_in | — | — | — |
| wan | EU-PILOT | 3 | ok | completed | 4 | 247.422 | 945.398 |
| wan | JP | 3 | ok | completed | 4 | 1.533 | 3.071 |
| wan | JP | 4 | skipped | start | — | — | — |
| wan | EU-PILOT | 4 | ok | completed | 4 | 256.038 | 265.431 |
| wan | JP | 5 | ok | completed | 4 | 1.780 | 12.046 |

The [Linux local trials](local-linux.jsonl) used the nonblocking driver within a single machine. They are excluded from the WAN results. The region field describes the planned route only.

| Case | Attempt | Schedule | Max Mbit/s | Outcome | Matched steps after warm-up |
| --- | ---: | ---: | ---: | ---: | ---: |
| shadowsocks.2022-blake3-aes-128-gcm.tcp | 1 | prefix | 35 | ok | 2 |

The [European loopback checks](local-europe.jsonl) ran both ends on EU-PILOT using the updated TCP receipt. These results are excluded from the Japan to Europe measurements.

The [Linux SOCKS5 UDP controls](local-linux-associate.jsonl) ran on the fixed server in Japan with an additional setup signal on the server side and the original client. Their attempts and resource samples remain separate from WAN observations.

## SOCKS5 UDP setup

A separate macOS loopback test used a TCP control connection and a UDP data path together against Kerlico. Both the unauthenticated and password modes completed four probes at R0 and twelve probes, two warm-ups and two steady windows at R1. In each mode, warm-up and steady transfers together delivered all 5,468,750 submitted bytes per direction. Earlier setup and shutdown failures remain failures. The local checks sampled socket ownership at specific points. They cannot establish continuous ownership, joint shutdown on Windows or WAN throughput. Neither mode adds a European field result.

The [local association checks](local-associate.jsonl) tested an additional server setup signal with the same client and driver. The waiting period precedes the probe clock. Two short trials completed four probes, including one after a 6,100 ms wait. An invalid signal, an early close and a timeout each stopped before the first probe. Rung 1 covered 35 Mbit/s without authentication. Rung 4 used a password and covered all four targets. The [later checks](local-associate-drain.jsonl) repeated the setup with the revised driver. Two trials succeeded and an invalid signal stopped the third before preflight.

## EU-PILOT system observations

The [system samples](europe-io.jsonl) record availability checks outside the protocol windows. The first series prompted a pause in European testing. Each sample lists eight system CPU tick increments over about one second in the order defined under [resource samples](method.md#resource-samples), a blocked task count, I/O and memory pressure percentages and increments for swap-in, swap-out and out-of-memory events. Each pressure pair contains the ten-second moving averages for some and full stalls. The initial CPU tick series is separate. These counters describe the client system. They cannot identify which process caused a stall.

| Series | Samples | Stable | Min wait ticks | Max wait ticks | Min I/O some % | Max I/O some % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 30 | False | 88 | 99 | 99 | 99 |
| 2 | 30 | False | 95 | 100 | 99 | 99 |
| 3 | 30 | False | 94 | 99 | 99 | 99 |
| 4 | 30 | False | 92 | 99 | 99 | 99 |
| 5 | 30 | False | 92 | 99 | 99 | 99 |
| 6 | 30 | False | 89 | 99 | 99 | 99 |
| 7 | 30 | False | 91 | 99 | 99 | 99 |

## CPU before traffic

The [macOS idle samples](local-idle.jsonl) cover three intervals of about 350 ms per build and case after readiness and before the traffic signal. For one core, multiply user and system ticks combined by 100 and by the recorded time conversion ratio, then divide by elapsed nanoseconds. A zero means no CPU ticks were recorded. This local control cannot identify the cause of a system-wide CPU guard interruption during the Japanese Mieru UDP trial.
