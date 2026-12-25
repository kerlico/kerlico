# Measurement method and data dictionary

## Summary

A measurement joins two driver events for one transfer step on one connection. The fixed server stays in Japan. JP-C in Japan or EU-C in Europe starts each primary session. The [EU-PILOT archive](eu-pilot.md) has its own attempt numbers. Never join it by region alone. Both endpoints use local monotonic clocks. The [report](README.md) compares verified data during the requested interval and retains late arrivals separately.

[Workload](#workload) · [Timing and accounting](#timing-and-accounting) · [Selection rules](#selection-rules) · [Recompute the tables](#recompute-the-tables)

## Workload

The [case definitions](catalog.csv) follow the Kerlico 2.7.1 SDK and its eight pinned protocol modules. The Japanese test programs link Kerlico protocol code into paired client and server processes. The European client runs the selected third-party implementation against the designated server. The server hands one accepted flow to a local verification endpoint. The client uses a local adapter. Each end includes a socket pair and measurement work. No separate Internet origin participates. The results apply to the tested implementations and cannot establish third-party client compatibility.

The 77 workloads cover eight modules. The two raw Vision TCP workloads use the same proxy settings. Only the inner application differs. In the European Hysteria 2 TCP tests, the same Windows client calls the Hysteria core TCP API for each application stream. The outer connection uses QUIC over UDP. The upstream client uses its default standard BBR profile. The Kerlico server uses its default BBRv3 with the medium loss setting. The upstream server defaults to standard BBR. Differences in these runs cannot isolate the effect of the server implementation or establish a ranking. Optional congestion-control tuning is outside the catalog. WireGuard's optional preshared key changes the handshake inputs. All AnyTLS clients advertise session version 2, including those using UDP-over-TCP v1. OpenVPN checks certificate common names. Both the outer socket and synthetic destination use IPv4. This study does not test legacy AnyTLS settings, OpenVPN certificate fingerprint matching or inner IPv6 traffic.

The catalog identifies the inner TCP or UDP workload as `network` and the WAN carrier as `outer`. One logical flow may require several physical connections. For example, split XHTTP can use several connections, and SOCKS5 UDP keeps a TCP control connection. REALITY and ShadowTLS use a local TLS handshake target.

| Adapter | Cases | Evidence required |
|---|---:|---|
| `landfn` | 49 | The Kerlico landing client opens the chosen transport. |
| `landfn-inner-tls` | 1 | Vision carries a TLS connection with a TLS 1.3 minimum. A valid exchange cannot identify the internal fast path. |
| `vless-wire` | 7 | Dedicated multiplexed framing over Kerlico REALITY or HTTP/2 primitives. |
| `anytls-wire` | 8 | Dedicated UDP-over-TCP v1 or v2 non-connect framing over Kerlico transport primitives. |
| `openvpn-client` | 12 | The client offers one cipher and derivation, verifies negotiation and opens the inner flow. The `negotiated` event includes handshake and inner opening durations in nanoseconds. |

The dedicated packet-up VLESS multiplexing adapter waits for each HTTP success response before the next upload fragment. Each fragment carries at most 16 KiB of stream data or one datagram of up to 1,200 bytes. This serial exchange can limit throughput on long routes. It cannot establish a general XHTTP capacity limit.

A handshake alone never counts as a measurement. The full driver starts with 12 sequential 64-byte echo probes. The client uploads in even steps and the server sends in odd steps. Two 250 ms warm-ups at 35 Mbit/s precede eight one-second steps at 35, 105, 525 and 955 Mbit/s, upload first at each rate. All steps share one logical flow. Later rates can reflect the earlier load and can be absent when an earlier step stops the session.

SOCKS5 UDP builds with the `-associate` suffix add a server readiness check before the probe clock starts. The client remains unchanged.

The Japanese driver uses version 2 with a nonblocking descriptor for the duration of each session. The adapter sets a maximum test rate before it starts. A `prefix` attempt includes both warm-ups and every rate up to `rate_mbps`. An `all` attempt includes all four rates. A `single` retry creates a fresh connection, performs 12 probes and measures just the requested step without warm-up. It has `retest` set and cannot supply results for any other step. The [group table](groups.csv) distinguishes these schedules. A short successful prefix establishes no result for higher rates.

Data frames carry up to 32,768 bytes for TCP and 1,200 for UDP. The last frame may be shorter. Each includes an eight-byte header and 32-byte authenticator. A full schedule plans 405,000,000 bytes of steady data and 2,187,500 warm-up bytes across both directions. The driver checks sequence and integrity before counting each new frame. It does not resend data frames. UDP reordering counts newly seen frames below the highest sequence already received. The sender shifts its schedule when it falls more than 2 ms behind and starts no new frame after the deadline.

### Probes and completion

TCP uses a single 64-byte request and response per probe. UDP sends three consecutive requests and three responses spaced 1 ms apart. The client times the first valid matching reply. On short routes the previous round can add about 2 ms of scheduling delay to the next observation. Initial setup can affect the first sample. A probe has a two-second deadline within a 12-second preflight budget.

To close each window the sender reports its submitted counts, the receiver acknowledges with its verified counts, and the sender confirms them. TCP sends each control frame once. UDP sends four copies of each, 70 ms apart. The nominal overhead before encapsulation is 128 TCP or 384 UDP bytes per preflight exchange and 192 TCP or 768 UDP bytes per window. A full ten-window session therefore budgets 3,456 TCP or 12,288 UDP control bytes. Protocol framing and retransmission can add more traffic.

The original driver (`v2safe`, the default if `driver` is absent) stops on status 14 when the last verified frame arrives more than one second beyond the window. The revision `v2safe-tail` allows a TCP session to continue after a verified late delivery. The receiver sends an extra 64-byte receipt after checking the final confirmation. The sender allows up to 1.4 seconds for that receipt. Both peers retain status 14. Neither the time bins nor UDP behavior change.

The receiver allows up to four seconds for initial data and three seconds after the first verified frame for the end marker. After the first UDP end marker, it waits up to 600 ms for missing frames, or 270 ms if all have arrived. The sender waits up to 1.8 seconds for acknowledgment and the receiver up to 1.4 seconds for final confirmation. Once the receiver freezes its totals, additional data during confirmation count only in `post_cutoff`. More than 5% missing UDP frames stops further levels. A step has a 12-second I/O budget. The driver starts no further step after 48 seconds.

The `v2-eu-drain` revision adjusts only TCP control timing. After a positive submission without a sender overrun, the sender waits up to 7.5 seconds for acknowledgment. The receiver waits up to 2.25 seconds after each verified frame and at most six seconds after the first. The original one-second bins and status checks still apply. In `settlement_wait_ns` the sender times the read after sending the end marker. The receiver times the interval from its first verified frame to the end marker or the end of the read attempt. UDP and unreached stages have null waits.

Each peer reports `legacy_deadline_exceeded` if its wait exceeds 1.8 seconds on the sender or three seconds on the receiver. The window column is true if either limit was crossed and false if both waits were observed within the limits. Other cases remain blank. This flag describes a duration. It cannot establish how an earlier build would have performed. The attempt ledger counts affected steps including warm-ups. The group table counts only selected steady windows.

## Timing and accounting

The [raw sessions](sessions.jsonl) contain one object per attempt. `case_id`, `client_region` and `attempt` identify the session. `step` and `role` identify each peer event within it. Order across processes has no timing meaning. Exit codes list the server first and client second. Durations are relative. Each `preflight` event records the first observation and three nearest-rank summaries. A `warmup` or `steady` event records the following measurements.

| Fields | Meaning |
|---|---|
| `target_mbps`, `planned_ns`, `planned_bytes` | Nominal rate, local window length and byte budget. Multiply rate by 125,000 and window length in seconds. |
| `interval_bytes`, `drain_bytes` | Four contiguous 250 ms bins and bytes credited at or after the deadline. Only the first bin is active during warm-up. |
| `bytes`, `frames`, `verified_body_bytes` | Total credited data including the late tail, frame count and bytes after subtracting 40 per frame. Protocol headers are excluded. |
| `last_ns`, `elapsed_ns` | Time to the last credited frame and time through control handling at the end of the step. The sender starts before sending. The receiver starts when it verifies its first data frame. |
| `window_wall_ns` | Step duration including control handling and the wait for initial data. Preflight is excluded. |
| `submitted_bytes`, `delivered_bytes` | Totals exchanged by the peers. A null value means the driver could not establish the count. |
| `partial_frame_bytes` | Bytes of an incomplete frame, excluded from the completed frame counts. |
| `body_in_time_bytes`, `body_drain_bytes` | Body bytes through the local deadline and after it. Together they equal `verified_body_bytes`. |
| `end_copies`, `ack_copies`, `commit_copies` | Copies consumed at that endpoint for the end, acknowledgment and confirmation messages. |
| `stale`, `post_cutoff` | Older-step packets and late packets observed after the delivery count was frozen. Neither contributes to delivery. |
| `not_submitted_bytes`, `missing_frames` | Bytes the sender never submitted, and the difference between submitted and uniquely received frames at the receiver. |
| `peak_lag_us`, `stalls`, `local_retries` | Maximum sender schedule lag, pacing adjustments after more than 2 ms of lag, and retries of temporary local UDP send errors. These retries differ from a new session attempt. |
| `process_user_us`, `process_system_us`, `vol_ctx`, `invol_ctx` | Per-process user and system CPU time in microseconds and voluntary and involuntary context switches over the step, including control handling. |
| `peak_rss_kib` | Process high-water resident memory in KiB at the end of the step. This value can include earlier steps. |

The receiver records process counters before waiting for the first frame, but starts its elapsed clock only after verifying that frame. Dividing CPU time by this shorter elapsed time would misstate utilization. A blocking send started before the deadline can finish after it. Separate sender and receiver bins show the difference. CPU measurements include the adapter, framing, pacing, checks and protocol in the same process. They cannot isolate proxy cost or a particular system call.

The [attempt ledger](attempts.csv) records the controller duration in milliseconds, including setup and control work. Each endpoint’s `process_user_us` and `process_system_us` refer to that endpoint only. A body byte counted by the sender represents generated data. Only the receiver verifies those bytes.

## Selection rules

The first Japanese VLESS Vision inner TLS attempt ended before the protocol test began. It has no throughput result.

The first Japanese OpenVPN AES-256-GCM TLS-EKM TCP attempt stopped when the controller rejected the cipher and key derivation fields in the negotiation event. Some earlier windows were recorded. The event itself is missing, so all three steady pairs remain outside the matrix. The controller subsequently accepted those fields. This interruption cannot establish an adapter failure.

The [window table](windows.csv) retains warm-ups and measured events. `tx` means sender and `rx` means receiver. In an upload the client is `tx`. In a download the fixed server is `tx`. A pair is eligible when both sides agree on the step and counters, the connection has a full preflight, required negotiation matches and both peer records are present. Matched nonzero driver statuses and measured zero delivery remain in the primary results. The first pair stays selected even when a later retry succeeds. Earlier eligible windows survive later interruptions. A successful step requires matching counts and zero status on both sides. A successful session also requires both zero exit codes and all steps in the requested schedule. Full sweeps have ten steps. A driver-reported failure with mutually established counts is a measurement, even though the step failed. A marked case is never replaced by a later clean result.

| Pair or missing reason | Evidence |
|---|---|
| `not_attempted` | No attempt covered this target and direction for this case and region. A lower prefix cannot cover higher rates. |
| `skipped` | All records mark the session as skipped. |
| `session_no_window` | An attempt exists but neither peer emitted this step. The records cannot distinguish a step that never started from one that stopped before either peer reported a result. |
| `one_peer` | Just one side reported a window. |
| `unconfirmed` | Control messages did not complete. For example, losing every final confirmation can produce sender status 0 and receiver status 16. The peer totals remain available for inspection. |
| `unsettled` | An endpoint lacks final submission, delivery or missing-frame counts. The available byte intervals and incomplete frames remain in the window table. |
| `tail_warning` | Both TCP peers report status 14 and `tail_cleared`. Positive submitted and delivered byte and frame totals match exactly. Neither peer reports a missing, duplicate, reordered, partial or post-cutoff frame. The end marker, acknowledgment and confirmation are present. |
| `driver_error` | A paired step ended with a nonzero status. Status 5 denotes sender overrun or an empty send, 12 denotes a TCP delivery mismatch, 13 denotes the UDP gap limit and 14 denotes a long receive tail. |
| `peer_mismatch` | Endpoint counters or outcomes disagree or violate a completed-transfer check. |
| `preflight_or_negotiation` | Required preflight or negotiation evidence is absent. |
| `empty` | No receive data was credited. |

The ledger uses `warning` when the entire schedule finished with zero exits and at least one confirmed late TCP window, with every other window clean. The [case ledger](coverage.csv) counts full schedules of this kind separately in `warning_sweeps`. They do not qualify as clean sweeps. The `tail_warnings` column counts only selected steady observations. An asymmetric receipt leaves the step unconfirmed.

Statuses 1–3 indicate a setup or probe failure. Codes 4 and 6 indicate a data or end-marker write failure. Codes 7–11 indicate an acknowledgment, input, sequence or counter failure. Codes 15–17 indicate incomplete or inconsistent completion messages. Codes 18 and 19 indicate the session time limit or a descriptor mode error. Exit codes can also come from the enclosing adapter. Interpret them with the recorded phase. A `preflight_failure` event preserves how many exchanges completed.

## Recompute the tables

Start with the [raw observations](sessions.jsonl). Join events by session, step and role. Check that each peer's four bins plus its late bytes equal its total and that body bytes equal total bytes less 40 times frame count. Missing and credited receiver frames must sum to submitted frames. Compare the submitted and delivered counts reported on each side with the respective complete frame totals. A successful TCP step also requires byte equality.

- `submitted_mbps` divides sender bytes including late sends by 125,000 times scheduled seconds. `tx_in_time_mbps` and `rx_in_time_mbps` apply that divisor to each four-bin sum.
- `delivered_pct` divides total received bytes including late data by total submitted bytes and multiplies by 100. `target_pct` divides the on-time receive count by the planned byte count and multiplies by 100.
- `body_mbps` multiplies verified receive body bytes by 8,000 and divides by the larger of the planned nanoseconds and time of the last credited frame in nanoseconds.

For each case, region, direction and target, choose the first eligible steady step by numeric attempt. The [matrix](matrix.csv) lists every planned position. Use the [catalog](catalog.csv) to add the inner network. Within each region, inner network, direction and target group, compute the ordinary median of the available cases and nearest-rank fifth and 95th percentiles. Rank is the ceiling of the sample count times the quantile. The [group table](groups.csv) rounds rates to six decimal places. Small groups can have extreme observations at both tail ranks.

## Resource samples

The [protocol samples](resources.jsonl) and [pilot records](pilots.jsonl) group samples by endpoint. Join them to their corresponding attempt by case, region and attempt number. Each array contains the phase, sampling interval in milliseconds, system CPU idle percentage, total non-loopback traffic in both directions in Mbit/s, available memory in MiB, child resident memory in KiB, memory pressure stall time as a percentage if available, and the combined increment in swap-in, swap-out and out-of-memory counters. CPU idle and traffic are system-wide. Samples on the two sides are independent. Their array positions do not identify simultaneous instants. A zero child memory value before process startup is not a memory estimate for the protocol.

When present, `wire` holds an independent run-phase series per endpoint. Each sample gives the interval in milliseconds, total bytes sent and received outside loopback, the change in TCP socket bytes for the test port if available, and the cumulative TCP retransmission byte counter. Socket bytes include protocol encapsulation and may include retransmissions. IP and TCP headers are excluded. Unavailable retransmission counts appear as zero, so a zero cannot establish that no packets were retransmitted. These samples cannot be joined by array position to `stats`, transfer steps or samples at the other endpoint.

The [field controls](safeguards.md) describe runtime limits and when they changed. When present, `cpu` lists the phase, sampling interval in milliseconds, child CPU microseconds, child CPU as a share of whole-machine capacity and estimated background CPU percentage. The controller subtracted the child share from the system busy percentage. Each `tick_coverage` value gives the system CPU ticks observed during the corresponding CPU sample as a percentage of expected ticks based on interval length, visible processor count and clock frequency. Where present, `cpu_parts` gives tick increments for user, nice, system, idle, I/O wait, hardware interrupt, software interrupt and steal time for each `cpu` sample, followed by the current thread count of the test process. These estimates use controller sample intervals, which may end before the final data frame. Do not assign them to a specific step.

For UDP runs, `wire_background_tcp` samples list interval milliseconds, non-loopback byte change, background TCP byte change and a null placeholder. The TCP counter detects competing traffic. It cannot measure UDP delivery. The last system sample can precede a CPU or traffic reading when a safety check stops the session. The resource series need not have equal lengths.
