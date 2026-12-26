# Measurement limits

These thresholds apply to Kerlico runs with JP-C and the [EU-PILOT archive](eu-pilot.md). The [method](method.md) defines the data windows and timing. Separate [upstream trials](upstream.md) use different process boundaries. Local tests do not contribute to WAN results.

## Interpreting interruptions

Samples on each side cover approximately 350 ms. Sampling intervals and application windows have independent start and end points. System activity includes unrelated work. A short attempt can end before a sample completes. A missing counter gives no evidence of zero activity.

A session can end with one peer record, a subset of paired windows or no transfer data. The [attempt ledger](attempts.csv) retains the outcome. The [window table](windows.csv) keeps all reported steps. Selection uses the first eligible pair at each position. Never convert an unreported step to zero or infer the cause of congestion from a stop alone.

## CPU and memory

Before measurement, three consecutive samples required more than 75% idle CPU and less than 8 Mbit/s total traffic. The first two Japanese runs and the first EU-PILOT run used a minimum of 55% idle CPU during the test. Subsequent runs estimated background load by subtracting measurement CPU time from total busy time. Runs stopped for a background estimate of 85% in one sample, 45% averaged across three samples or at most 5% idle for three consecutive samples.

Starting with the second Japanese OpenVPN attempt, a single interval with less than 70% of the expected CPU ticks after an interval with at least 70% did not by itself trigger the 85% test. The three-sample limits still applied. Tick granularity and kernel work limit the accuracy of these estimates.

Memory checks required more than 144 MiB available, measurement process resident memory below 48 MiB and memory pressure below 1% where reported. Swap-out or an out-of-memory event stopped the run. With more than 210 MiB available and pressure below 0.1%, the checks allowed up to eight swapped-in pages over five samples. The process limits were 14 CPU seconds soft, 16 CPU seconds hard and 768 MiB of address space.

## Network samples

The 35 Mbit/s prefix had sampled limits of 60 Mbit/s and 48 MiB per side. The full schedule used 1,200 Mbit/s and 534 MiB. These system counters exclude loopback traffic. They can cross a limit within a sampling interval. The application counters measure verified frames before protocol encapsulation.

Over three intervals, TCP runs compared total traffic with the test socket's byte increments, allowing 14% overhead, 14 Mbit/s of unrelated traffic and a 0.5 MiB timing allowance. UDP runs compared background TCP traffic against 14 Mbit/s plus 0.5 MiB over three intervals. This cannot isolate unrelated UDP traffic.

During the EU-PILOT 105 Mbit/s upload interruption, three intervals recorded 10,309,102 system bytes and 6,890,798 test socket bytes. Counter timing and retransmissions can affect the difference. Both raw series remain available in the [pilot resource samples](eu-pilot-resources.jsonl).
