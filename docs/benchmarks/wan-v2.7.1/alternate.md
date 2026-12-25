# Mieru UDP transport and waiting time

The default JP-C checks for `mieru.v3-udp.tcp` and `mieru.v3-udp.udp` stopped before measurement. Both use UDP as the outer transport. The [primary results](README.md) retain the failed readiness checks and leave the rates blank. Alternative backend measurements belong only in this supplement.

## Default observations

During attempt 6 for the inner UDP case, 35 intervals covered 12.347 seconds before traffic. System I/O pressure rose by 12.320947 seconds for some stalls and 12.244016 seconds for full stalls. None of the 36 process samples recorded a thread in uninterruptible sleep, a major page fault, block I/O delay or disk bytes read or written. Sampling cannot rule out activity between observations. These system counters cannot attribute a stall to a particular process.

The [readiness samples](mieru-observations.jsonl) list thread count, threads in uninterruptible sleep, threads in interruptible sleep, major page faults, block I/O delay ticks, read bytes, written bytes and changes in system I/O pressure for some and full stalls in microseconds. The first row has no preceding interval. The interval array gives elapsed milliseconds for subsequent rows. Only differences in pressure counters are retained.

## What Linux can count

The Mieru [UDP receiver](https://github.com/kerlico/mieru/blob/00c4a272975eec259ecda23b32a4797abab35e48/src/inbound.cpp#L6539-L6564) can submit a multishot receive before any payload arrives. Its [event wait](https://github.com/kerlico/mieru/blob/00c4a272975eec259ecda23b32a4797abab35e48/src/inbound.cpp#L6636-L6647) calls a [completion wait](https://github.com/kerlico/mieru/blob/00c4a272975eec259ecda23b32a4797abab35e48/src/uring.hpp#L1339-L1365) that can sleep until an event or timeout. In Linux 6.12, the kernel checks for [pending requests](https://github.com/torvalds/linux/blob/v6.12/io_uring/io_uring.c#L2373-L2380) without restricting the check to disk requests. It can mark the [waiting task](https://github.com/torvalds/linux/blob/v6.12/io_uring/io_uring.c#L2463-L2482) as being in I/O wait during [interruptible sleep](https://github.com/torvalds/linux/blob/v6.12/io_uring/io_uring.c#L2583-L2592). The [idle accounting](https://github.com/torvalds/linux/blob/v6.12/kernel/sched/cputime.c#L220-L231) and [pressure accounting](https://github.com/torvalds/linux/blob/v6.12/kernel/sched/psi.c#L225-L229) can then include the wait. An idle network request can therefore contribute to an I/O wait statistic even without a recorded disk transfer.

The kernel documentation distinguishes [pressure states](https://docs.kernel.org/accounting/psi.html) from per-task [delay accounting](https://docs.kernel.org/accounting/delay-accounting.html). Delay accounting may be unavailable. These mechanisms offer a possible explanation. The observations do not prove which backend ran during the default attempt or what caused the pressure.

## Separate backend configuration

The [Mieru startup option](https://github.com/kerlico/mieru/blob/00c4a272975eec259ecda23b32a4797abab35e48/src/uring.hpp#L343-L350) `KERLICO_NO_URING=1` selects the [Linux fallback](https://github.com/kerlico/mieru/blob/00c4a272975eec259ecda23b32a4797abab35e48/src/inbound.cpp#L6834-L6918) for the test process. The supplemental configuration applies this option only to the two measurement processes at startup. It uses the same build, traffic schedule and resource limits. The UDP reactor waits with `ppoll` and receives batches with `recvmmsg`. The option affects more than waiting alone. Even a successful transfer would not identify the cause of a previous stop or establish the default implementation's throughput.

## Supplemental results

The [session records](alternate-sessions.jsonl), [resource samples](alternate-resources.jsonl) and [attempt ledger](alternate-attempts.csv) use a separate attempt sequence. The table reports each attempt, including any that ended before a steady window.

| Case | Attempt | Outcome | Reason | Paired steady windows | Flagged |
| --- | ---: | ---: | ---: | ---: | ---: |
| mieru.v3-udp.tcp | 3 | ok | — | 8 | 0 |
| mieru.v3-udp.udp | 7 | ok | — | 8 | 0 |

The [window records](alternate-windows.csv) include both warm-ups. Rates below use verified complete frames received within the scheduled second. Delivery includes the late tail. A missing step has no reported rate.

| Case | Attempt | Direction | Target Mbit/s | On time Mbit/s | Delivery % | Pair |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| mieru.v3-udp.tcp | 3 | up | 35 | 35.000 | 100.000 | paired |
| mieru.v3-udp.tcp | 3 | down | 35 | 35.000 | 100.000 | paired |
| mieru.v3-udp.tcp | 3 | up | 105 | 105.000 | 100.000 | paired |
| mieru.v3-udp.tcp | 3 | down | 105 | 105.000 | 100.000 | paired |
| mieru.v3-udp.tcp | 3 | up | 525 | 386.400 | 100.000 | paired |
| mieru.v3-udp.tcp | 3 | down | 525 | 495.190 | 100.000 | paired |
| mieru.v3-udp.tcp | 3 | up | 955 | 338.428 | 100.000 | paired |
| mieru.v3-udp.tcp | 3 | down | 955 | 693.371 | 100.000 | paired |
| mieru.v3-udp.udp | 7 | up | 35 | 34.790 | 100.000 | paired |
| mieru.v3-udp.udp | 7 | down | 35 | 35.000 | 100.000 | paired |
| mieru.v3-udp.udp | 7 | up | 105 | 104.602 | 100.000 | paired |
| mieru.v3-udp.udp | 7 | down | 105 | 104.784 | 100.000 | paired |
| mieru.v3-udp.udp | 7 | up | 525 | 345.254 | 97.664 | paired |
| mieru.v3-udp.udp | 7 | down | 525 | 421.574 | 100.000 | paired |
| mieru.v3-udp.udp | 7 | up | 955 | 330.970 | 98.163 | paired |
| mieru.v3-udp.udp | 7 | down | 955 | 434.429 | 100.000 | paired |
