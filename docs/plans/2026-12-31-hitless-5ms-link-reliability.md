# Hitless 5ms peer-link reliability and multi-carrier erasure coding

- Status: done
- Owner: Kerlico maintainers
- Repositories: kerlico/kerlico, kerlico/nitrogen

## Goal

Eliminate packet loss, head-of-line TCP stall spikes, and single-landing blackholes on router-to-router `PeerLink` hops within a bounded `5 ms` playout budget. When `links.<name>.reliability` is enabled, Nitrogen protects forwarded IPv4 and IPv6 traffic with systematic `GF(2^8)` Cauchy Reed-Solomon forward error correction (`FEC`), `1+1` parallel slot duplication (`PRP`) for interactive packets, a `65,536`-packet sliding deduplication window, a bounded `5 ms` in-order playout ring, congestion-aware slot selection, unsent queue rescue on slot teardown, and multi-endpoint striping across `via` landing policies.

## Context

`NitrogenPeerLink` (`protocols/nitrogen/src/session.cpp`) hashes each 5-tuple IP flow onto one TCP or landing stream (`slot = 1..count`) and pins all streams of a session to the first `LandingEndpoint` selected during `OPEN`. Under cross-border packet loss or carrier throttling:

- A single dropped outer TCP segment stalls all inner IP packets assigned to that slot for `1..3` outer RTTs (`150..500 ms`), triggering inner TCP timeouts before `probeTimeoutMs` (`3,000 ms` on `noise`, `90,000 ms` on IPsec) retires the slot.
- `on_slot_stream_exited` discards queued unsent IP packets on the failed slot.
- A multi-target `landingPolicy` leaves backup proxy landings idle until the entire session fails, and `slot = 0` recovery retries only the dead pinned landing endpoint.
- `FibRouter` (`sdk/kerlico/bgp/fib.cpp`) distributes ECMP flows across `data_ready` `PeerLink` legs without checking whether a leg's sockets are stalled on write backpressure.

## Design

```mermaid
flowchart LR
    IN["PeerLink::send_ip_packet"] --> CLS{"reliability.mode"}
    CLS -->|"duplicate or<br/>adaptive #lt;= smallPacketBytes"| DUP["1+1 active-active TX<br/>2 carrier-diverse slots"]
    CLS -->|"fec or<br/>adaptive bulk"| SYS["0us-hold systematic TX<br/>+ SIMD GF(2^8) Cauchy RS<br/>flushMs #lt;= 2ms tail timer"]
    DUP & SYS --> SCHED["Congestion-aware scheduler<br/>+ stripeLandings diversity<br/>+ queue rescue"]
    SCHED --> WIRE["REL_DATA (0x43) /<br/>REL_PARITY (0x44)"]
    WIRE --> DEDUP["65,536-packet bitmap<br/>+ 64-group Cauchy solver"]
    DEDUP --> RING["2,048-slot ReorderPlayoutRing<br/>0us in-order / #lt;= 5ms gap hold"]
    RING --> SINK["FibRouter::on_peer_packet"]
```

### Capability negotiation and wire records

- Omitting `reliability` (or setting `mode: "off"`) keeps `01 OPEN` (`3` bytes), `02 OPEN_OK` (`19` bytes), and raw `0x40` / `0x60` IP records unchanged byte-for-byte.
- When `reliability` is enabled, `01 OPEN` appends a fourth capability byte (`flags = 0x01`, `kOpenFlagReliabilityV1`), and a supporting listener replies with a `20`-byte `02 OPEN_OK` echoing `ack_flags = 0x01`. Both `noise` and `ipsec-tcp` / `gm-ipsec-tcp` (`ESP Next Header = 253`) then accept `0x43 REL_DATA` and `0x44 REL_PARITY` on active data carriers.
- `0x43 REL_DATA` prepends a `16`-byte header (`seq:u64`, `fec_group:u32`, `shard_idx:u8`, `data_count:u8`, `parity_count:u8`, `flags:u8`) ahead of the exact unpadded IP packet (`20..mtu` bytes).
- `0x44 REL_PARITY` prepends a `16`-byte header (`base_seq:u64`, `fec_group:u32`, `parity_idx:u8`, `data_count:u8`, `parity_count:u8`, `reserved:u8`) ahead of `2 + max_pkt_len` Cauchy-coded bytes computed over virtual shards `[be16(len_i) || pkt_i || zero_pad]`.

### Systematic `GF(2^8)` Cauchy erasure coding and `5 ms` playout

- Field arithmetic uses primitive polynomial `0x11d` with split-nibble 16-byte lookup tables accelerated by ARM64 NEON `vqtbl1q_u8` and x86 SSSE3 `_mm_shuffle_epi8`.
- Data shards transmit immediately on arrival (`0 us` sender hold) while updating $M$ parity accumulators (`parityShards` in `1..4`). Parity shards emit as soon as $K$ (`dataShards` in `2..16`) packets fill the block or when `flushMs` (default `2 ms`, `<= windowMs`) expires on a partial burst (`1 <= k < K`).
- At the receiver, `jitterBufferMs == 0` delivers contiguous in-order packets immediately (`0 us` hold). On a sequence gap, out-of-order packets wait in the `2,048`-slot `ReorderPlayoutRing` up to `windowMs` (default `5 ms`). As soon as any $k$ shards of an FEC group arrive, Gauss-Jordan inversion over the $r \times r$ ($r \le 4$) stack Cauchy submatrix reconstructs the missing packet(s) and flushes the contiguous prefix without waiting for the stalled slot or the remainder of `windowMs`. Late duplicates arriving after recovery or `1+1` duplication are dropped in $O(1)$ by the `65,536`-bit sliding bitmap.

### Congestion-aware multi-carrier scheduling and ECMP health

- `Outbound` exposes `list_landing_endpoints(via_ref)` and tracks short passive circuit-breaker cooldowns on failed landing dials so dead endpoints in a policy do not stall parallel slot dials while falling back cleanly when all endpoints are in cooldown.
- When `stripeLandings` is `true` (default when `reliability` is enabled) and `via` resolves to multiple endpoints, Nitrogen stripes data slots round-robin across endpoints, selects carrier-diverse slots for `1+1` copies and FEC shards, rescues unsent queued packets when a slot closes, and fails `ATTACH(slot = 0)` over to surviving endpoints if the primary endpoint dies, preserving `session_epoch()`.
- `SlotStream` records in-flight write duration and queue depth; `LinkMetrics::congested` lets `FibRouter` steer multi-link ECMP flows away from backpressured `PeerLink` legs before liveness timeouts expire.

## Steps

- [x] Extend `LinkMetrics`, `LinkReliabilityConfig`, `LinkSpec`, `ServerConfig`, `Outbound` landing endpoint listing, and `FibRouter` congestion-aware ECMP selection — `kerlico/kerlico` — SDK unit tests
- [x] Implement `GF(2^8)` SIMD Cauchy RS codec, `ReliabilitySender`, and `5 ms` `ReliabilityReceiver` — `kerlico/nitrogen` — codec and playout unit tests
- [x] Wire `OPEN`/`OPEN_OK` negotiation, `0x43`/`0x44` records, carrier-diverse scheduling, queue rescue, and hitless multi-landing `slot = 0` failover into `NitrogenPeerLink` — `kerlico/nitrogen` — fault-injection tests
- [x] Update `docs/design.md`, `docs/architecture.md`, and `docs/optimization.md`, sync `protocols/nitrogen`, and verify full test suites — `kerlico/nitrogen`, `kerlico/kerlico` — CTest

## Verification

```bash
export PATH=/tmp/kerlico-cmake/cmake/data/bin:$PATH
cmake -S nitrogen -B nitrogen/build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR=$PWD/kerlico
cmake --build nitrogen/build -j8 && ctest --test-dir nitrogen/build --output-on-failure --no-tests=error
cmake -S kerlico -B kerlico/build -DCMAKE_BUILD_TYPE=Release
cmake --build kerlico/build -j8 && ctest --test-dir kerlico/build --output-on-failure --no-tests=error
```

## Outcome

Landed `LinkReliabilityConfig` (`links.<name>.reliability`), `Outbound::list_landing_endpoints`, and congestion-aware `FibRouter` ECMP selection in `sdk/kerlico/{module,outbound,bgp,server}`, together with the split-nibble SIMD `GF(2^8)` Cauchy Reed-Solomon codec, `1+1` adaptive parallel duplication, `65,536`-packet deduplication bitmap, `5 ms` `ReorderPlayoutRing`, queue rescue, and multi-landing `slot = 0` failover in `protocols/nitrogen/src/{reliability,session}.*`. Verified across all standalone `kerlico/nitrogen` tests (`4/4`) and assembled `kerlico/kerlico` tests (`48/48`).
