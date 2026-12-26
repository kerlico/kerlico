# Local TCP window and settlement tests

These offline macOS tests examine two separate questions. The first measures the TCP byte budgets in the Kerlico 2.7.1 library. The second checks how the application records a delayed or incomplete transfer. Neither test contributes a WAN observation, a pilot result or a comparison against an upstream implementation.

## Frozen library

The [WireGuard stream setup](https://github.com/kerlico/wireguard/blob/6b7e6a444b9eb111a4f8de075b421a9cea0ce064/src/inbound.cpp#L168-L176) uses the shared TCP implementation through the [WireGuard stack alias](https://github.com/kerlico/wireguard/blob/6b7e6a444b9eb111a4f8de075b421a9cea0ce064/src/ip_stack.hpp#L6-L10). The 2.7.1 [buffer limits](https://github.com/kerlico/kerlico/blob/7845cb0ea0352b1d9e8a53a4d0d64e110132856c/sdk/kerlico/ip_stack/ip_stack.cpp#L28-L29), [send accounting](https://github.com/kerlico/kerlico/blob/7845cb0ea0352b1d9e8a53a4d0d64e110132856c/sdk/kerlico/ip_stack/ip_stack.cpp#L1313-L1329) and [receive and send budgets](https://github.com/kerlico/kerlico/blob/7845cb0ea0352b1d9e8a53a4d0d64e110132856c/sdk/kerlico/ip_stack/ip_stack.cpp#L1516-L1531) set a 256 KiB capacity in each direction. On download the sender can send more data as [acknowledgment processing](https://github.com/kerlico/kerlico/blob/7845cb0ea0352b1d9e8a53a4d0d64e110132856c/sdk/kerlico/ip_stack/ip_stack.cpp#L1057-L1125) releases outstanding bytes. On upload the receive limit applies to unread data. It does not bound cumulative bytes delivered or directly set an upload speed. The test used the frozen release library in memory with synthetic packets. No WireGuard encryption, public network or Windows client was involved.

The [raw stack measurements](local-stack.jsonl) use bytes and milliseconds. Each trial requested one byte more than the smaller of the peer's positive advertised window and 262,144 bytes. With acknowledgments withheld for at least 256 ms, the write remained incomplete. Acknowledging one byte allowed exactly one more byte through. Elapsed time includes completion after that acknowledgment. The peer window equals the transmitted window field multiplied by two raised to the peer shift.

| Peer window B | Before ACK B | Elapsed ms | After one-byte ACK B | Local shift | Advertised B | Accepted B | Reopened B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1048576 | 262144 | 266 | 262145 | 2 | 262140 | 262144 | 32768 |
| 65536 | 65536 | 258 | 65537 | 2 | 262140 | 262144 | 32768 |
| 65535 | 65535 | 265 | 65536 | 0 | 65535 | 262144 | 32768 |

The last four columns describe the opposite direction. The test withheld application reads until the advertised receive window reached zero. With a local shift of two, the largest advertised window was 65,535 × 4 = 262,140 bytes. The unread buffer held 262,144 bytes. Reading 32,768 bytes reopened the window by 32,768 bytes. Receive capacity and maximum advertised credit are distinct quantities.

## Conditional estimate

For illustration, assume a continuously full 262,144-byte window and one window of progress per 255.6881 ms. Dividing 262,144 × 8 bits by 0.2556881 seconds gives approximately 8.202 Mbit/s. The time input is the median of twelve application probes from [EU-C Kerlico attempt 3](european-wireguard.md). It includes application processing and does not measure the actual TCP acknowledgment round trip. The estimate uses a hypothetical credit cycle. The field upload received 8.126464 Mbit/s on time. Similar magnitudes cannot establish causation. Window scaling, delayed acknowledgments, buffering, scheduling, pacing and other transport limits can affect progress. The upload observation concerns the receive side of the server. The separate download had no final settlement. Neither result measures actual bytes in flight.

## Separate application model

The [local application events](local-settlement.jsonl) come from a separate socket-pair model using a one-second 35 Mbit/s download. The model adds 128 ms in each direction. The down control adds no credit pause. The flight model pauses for 256 ms after each 262,144-byte block. The partial model stops forwarding 64 bytes before the end of the 72nd 32,768-byte frame. The partial model deliberately chose this boundary to exercise the frame rule. The model includes no TCP congestion algorithm. These scenarios do not reproduce the public network or measure the production TCP stack.

| Model | Probe p50 ms | TX status | RX status | TX complete B | RX complete B | On-time B | Tail B | RX partial B | Settled Mbit/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| down | 256.3642 | 0 | 0 | 4375000 | 4375000 | 4375000 | 0 | 0 | 35.000000 |
| flight | 256.3710 | 0 | 0 | 1343488 | 1343488 | 1048576 | 294912 | 0 | 8.388608 |
| partial | 256.3678 | 4 | 8 | 2588672 | 2326528 | 2326528 | 0 | 32704 | — |

The partial case has 71 complete frames and a 32,704-byte fragment at the receiver. The two peers did not settle the transfer. A difference between local complete-frame counters cannot quantify loss. No submission count, final delivery percentage or settled rate is inferred. The same interpretation applies to the unresolved field download.
