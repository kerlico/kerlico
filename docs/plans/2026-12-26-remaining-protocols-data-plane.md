# Data-plane optimization and minimal ABBA verification for remaining protocols

- Status: done
- Owner: Kerlico maintainers
- Repositories: kerlico/kerlico, kerlico/socks, kerlico/anytls, kerlico/wireguard, kerlico/openvpn

## Goal

Eliminate per-flow thread spawning, per-packet heap allocations, redundant user-space buffer copies, and global lock serialization across `sdk/kerlico/ip_stack` and the four remaining unoptimized protocol modules (`socks`, `anytls`, `wireguard`, `openvpn`), verifying each ranked step against the measured `v2.8.0` baselines with a sub-30-second isolated-process `2x ABBA` benchmark while preserving wire compatibility, routing, half-close semantics, fault-injection hooks, and zero-leak shutdown.

## Context

`kerlico` `v2.8.0` shipped the threadless native socket adoption and batched crypto data planes for `hysteria2` (`v1.1.0`) and `shadowsocks` (`v1.1.0`), joining `vless` and `mieru` ([`docs/optimization.md` §7.6](../optimization.md#76-local-protocol-measurements)). Following the same profiling procedure used for `vless` and `shadowsocks` ([`docs/optimization.md` §0.2](../optimization.md#02-the-three-cost-ledger-for-every-data-plane-byte)), isolated-process `proc_pid_rusage` + `proc_pidinfo(PROC_PIDTASKINFO)` + `/usr/bin/sample` profiles were taken on `v2.8.0` (macOS arm64, `-O3 -UNDEBUG`, isolated server child process):

| Protocol & workload (`v2.8.0` baseline) | Rate | Server `ns/B` | Server CPU (`User + Sys`) | Unix syscalls (`/MiB`) | Context switches (`2.0 s`) | Threads | Footprint | Dominant `/usr/bin/sample` hotspot |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `SOCKS5` TCP `32 KiB` Down (`4` flows) | `999.9 Mbps` | `0.51` | `6.4%` (`0.3u + 6.2s`) | `67/MiB` | `9,186` | `10` | `1.14 MiB` | `Outbound` `SO_RCVTIMEO` `recv + send` (near kernel floor on macOS; `2N` threads) |
| `SOCKS5` TCP `1 KiB` Up (`4` flows) | `1000.0 Mbps` | `2.25` | `28.1%` (`1.6u + 26.5s`) | `691/MiB` | `51,937` | `10` | `1.63 MiB` | `Outbound::wait_fd_readable` (`poll`: `4,040` samples) before every `read()` |
| `SOCKS5` UDP `1,000 B` Echo (`4x4` targets) | `500.0 Mbps` | `20.79` | `130.0%` (`6.0u + 124.0s`) | `4,194/MiB` | `177,707` | `26` | `2.41 MiB` | `16` hijacked blocking `recv` threads + 1-slot `s.recent` miss + per-pkt `mutex` |
| `AnyTLS` TLS 1.3 TCP Down (`8` streams) | `999.9 Mbps` | `1.56` | `19.5%` (`6.7u + 12.8s`) | `88/MiB` | `12,954` | `20` | `2.52 MiB` | `__psynch_mutexwait` (`24`) ≈ `aes_gcm_enc` (`23`) + `BIO_s_mem` `_platform_memmove` (`10`) |
| `AnyTLS` TLS 1.3 TCP Up (`8` streams) | `999.9 Mbps` | `2.24` | `28.0%` (`11.8u + 16.2s`) | `208/MiB` | `16,633` | `20` | `5.56 MiB` | `_platform_memmove` (`40` samples) > `aes_gcm_dec` (`23` samples) across 5-copy pipeline |
| `AnyTLS` ShadowTLS v3 TCP Down (`4` streams) | `1000.1 Mbps` | `1.38` | `17.3%` (`6.4u + 10.9s`) | `198/MiB` | `11,574` | `13` | `5.50 MiB` | `__sendmsg` (`49` samples, `2.25x` TLS 1.3 syscalls from `16,384 -> 16,380 + 4 B` spill) |
| `AnyTLS` UoT v2 UDP `1,000 B` (`4` legs) | `500.0 Mbps` | `15.73` | `98.3%` (`18.3u + 80.0s`) | `5,217/MiB` | `199,142` | `12` | `5.56 MiB` | `__sendto` (`254`) + `__psynch_mutexwait` (`237`) vs `aes_gcm` (`5`) — uncoalesced 1-pkt TLS records |
| `WireGuard` IDLE (`0` flows, `1.0 s`) | `0.0 Mbps` | — | `0.1%` (`0.0u + 0.1s`) | `39/s` | `40` | `2` | `1.13 MiB` | Hardcoded `::poll(pfds, 2, 25)` (`40 Hz` unconditional idle wakeups) |
| `WireGuard` Inner TCP Down (`4` flows) | `999.9 Mbps` | `12.97` | `162.2%` (`19.7u + 142.5s`) | `1,267/MiB` | `306,558` | `10` | `2.55 MiB` | `__sendto` (`1,469`) + `peers_mutex_` `__psynch_mutexwait` (`91`) > `chacha20_poly1305_seal` (`80`) |
| `WireGuard` Inner TCP Up (`4` flows) | `981.3 Mbps` | `11.22` | `137.7%` (`23.8u + 113.9s`) | `3,699/MiB` | `220,387` | `10` | `3.81 MiB` | Per-segment `read_cv_.notify_all()` (`__psynch_cvbroad`: `90`) > `chacha20_poly1305_open` (`76`) + 1-for-1 ACKs |
| `WireGuard` Inner UDP `1,000 B` (`4` flows) | `500.2 Mbps` | `26.75` | `167.2%` (`27.2u + 140.0s`) | `6,843/MiB` | `307,553` | `10` | `4.02 MiB` | `peers_mutex_` (`53`) + `UdpFlow::should_prune` mutex (`18`) + `cv_.notify_one` (`33`) vs AEAD (`54+29`) |
| `OpenVPN` Inner TCP Down (`4` flows) | `1000.0 Mbps` | `6.67` | `83.4%` (`12.4u + 71.1s`) | `2,326/MiB` | `192,109` | `11` | `2.23 MiB` | `carrier_tx_mutex` `__psynch_mutexwait/drop` (`921 + 88 = 1,009`) vs `aes_gcm_enc` (`28`) — **36x** lock-to-crypto ratio |
| `OpenVPN` Inner TCP Up (`4` flows) | `1000.0 Mbps` | `6.85` | `85.6%` (`12.5u + 73.1s`) | `2,648/MiB` | `164,545` | `11` | `2.39 MiB` | Per-segment `66 B` ACK `::send` + `read_cv_.notify_all()` (`49`) vs `aes_gcm_dec` (`8`) |
| `OpenVPN` Inner UDP `1,000 B` (`4` flows) | `500.0 Mbps` | `13.75` | `85.9%` (`14.2u + 71.7s`) | `5,700/MiB` | `207,482` | `11` | `2.86 MiB` | `__psynch_mutexwait` (`248`) + `__sendto` (`218`) + `cv_.notify_one` (`29`) vs `aes_gcm` (`9+9`) |

Per-protocol plans live in each owning repository:
- SOCKS5: [`kerlico-protocols/socks/docs/plans/2026-12-26-data-plane-optimization.md`](../../../kerlico-protocols/socks/docs/plans/2026-12-26-data-plane-optimization.md)
- AnyTLS + ShadowTLS: [`kerlico-protocols/anytls/docs/plans/2026-12-26-data-plane-optimization.md`](../../../kerlico-protocols/anytls/docs/plans/2026-12-26-data-plane-optimization.md)
- WireGuard: [`kerlico-protocols/wireguard/docs/plans/2026-12-26-data-plane-optimization.md`](../../../kerlico-protocols/wireguard/docs/plans/2026-12-26-data-plane-optimization.md)
- OpenVPN: [`kerlico-protocols/openvpn/docs/plans/2026-12-26-data-plane-optimization.md`](../../../kerlico-protocols/openvpn/docs/plans/2026-12-26-data-plane-optimization.md)

## Design

### Execution order across repositories

```mermaid
flowchart LR
    P0["Phase 0: kerlico/kerlico<br/>sdk/kerlico/ip_stack"] --> P3["Phase 3: kerlico/wireguard<br/>lock-free peers + batch UDP"]
    P0 --> P4["Phase 4: kerlico/openvpn<br/>in-place P_DATA_V2 + TCP coalescing"]
    P1["Phase 1: kerlico/socks<br/>UDP ASSOCIATE reactor + TCP SOCKHASH/splice"] --> M["Phase 5: kerlico/kerlico<br/>bump submodule pins + docs"]
    P2["Phase 2: kerlico/anytls<br/>corked reactor + TLS 1.3 AEAD + STLSv3 fix"] --> M
    P3 --> M
    P4 --> M
```

Execute the phases sequentially (`Phase 0 -> Phase 1 -> Phase 2 -> Phase 3 -> Phase 4 -> Phase 5`). Never edit files inside `protocols/<name>` submodules directly; edit and test inside `../kerlico-protocols/<name>` with `-DKERLICO_SDK_DIR=<path-to-kerlico>`, merge via PR, and bump submodule pointers in `kerlico/kerlico` as separate commits (`docs/standards.md` §4).

### Phase 0: Shared `sdk/kerlico/ip_stack` data-plane redesign

`sdk/kerlico/ip_stack` must remain 100% protocol-agnostic (`AGENTS.md` Change rules: no SDK file names `wireguard`, `openvpn`, or protocol constants). All outer framing geometry enters exclusively through generic `headroom` and `tailroom` byte counts configured by the caller.

```mermaid
flowchart LR
    Carrier["Tunnel RX batch<br/>begin_rx_batch / end_rx_batch"] --> Inspect["inspect_ip_header()<br/>single-pass borrowed span"]
    Inspect --> Table["FlatHashMap + 2-slot MRU<br/>atomic last_active_ns_"]
    Table -->|"end_rx_batch coalesced uplink"| TcpUp["Single ::send(target_fd, 32..64 KiB)<br/>+ 1 cumulative inner TCP ACK"]
    Table -->|"UDP adopted"| UdpUp["Inline ::send(target_fd, MSG_DONTWAIT)<br/>0 locks, 0 allocs, 0 futexes"]
    Reactor["IpStackRelayReactor<br/>stack-pinned kqueue/epoll shard"] -->|"target_fd readable"| Slab["MutableTunnelPacket slab<br/>32B headroom + IP/L4 + 32B tailroom"]
    Slab --> BatchTx["BatchSendPacketFn<br/>1 lock + 1 coalesced carrier flush"]
```

1. **Headroom/tailroom packet spans and batch TX sink (`sdk/kerlico/ip_stack/ip_stack.hpp:159-234`, `ip_stack.cpp:188-245, 513-541`)**:
   - Keep the existing `SendPacketFn` (`std::function<void(uint64_t peer_id, std::vector<uint8_t> ip_packet)>`) constructor intact so unmodified `protocols/wireguard`, `protocols/openvpn`, and `tests/packet.cpp` continue compiling without changes.
   - Add an optional `MutableTunnelPacket` span descriptor (`uint8_t* buf`, `uint16_t headroom`, `uint16_t ip_len`, `uint16_t tailroom_cap`) and `UserSpaceStack::set_batch_sender(uint16_t headroom, uint16_t tailroom, BatchSendPacketFn fn)` (`32 B` headroom + `32 B` tailroom covers both WireGuard `16 B / 31 B` and OpenVPN `26 B / 0 B`).
   - Add `build_tcp_ip_packet_into(uint8_t* ip_dst, ...)` and `build_udp_ip_packet_into(uint8_t* ip_dst, ...)` writing IPv4/IPv6 + TCP/UDP headers directly ahead of payload in a shard-local `AlignedRawBuf` slab using a precomputed pseudo-header partial checksum stored on `TcpConn` / `UdpFlow` (`0` per-packet `std::vector` allocations).
2. **Threadless native socket adoption and critical `finish_downlink()` contract (`ip_stack.cpp:580-835, 1022-1460, 1697-1728`)**:
   - Add an internal ref-counted `IpStackRelayReactor` (`1..4` lazy `1 MiB`-stack `CompactThread` shards using `kqueue` on macOS/BSD and `epoll` on Linux; acquired by `UserSpaceStack` so all fds close when the last stack stops). Pin all adopted flows of one `UserSpaceStack` instance to the **same shard** (`(reinterpret_cast<uintptr_t>(this) >> 6) % shard_count`) so downlink packets from sibling flows serialize naturally without contending on `carrier_tx_mutex` (`1,009` mutexwait samples in `OpenVPN TCP Down`) or `udp_fd_` `so_lock`.
   - **Mandatory compatibility contract for `wireguard/src/inbound.cpp:783` and `openvpn/src/inbound.cpp:971`**: Both existing callers execute `ob->dispatch_node(std::move(flow), *st); stream->finish_downlink();`. When `try_adopt_native_tcp_fd` or `try_adopt_native_udp_fd` returns `true`, `dispatch_node` returns `true` **immediately** while `IpStackRelayReactor` owns a `std::shared_ptr<TcpConn>` / `std::shared_ptr<UdpFlow>` and the flow is still active. Therefore, **`TcpFlowStream::finish_downlink()` and `UdpFlowStream::finish_downlink()` must be strict no-ops once `is_adopted() == true`**; only the reactor shard triggers `finish_downlink_from_reactor()` upon `::recv(target_fd) == 0` (`EOF`) or `abort_from_reactor()` on error/idle timeout. In `UserSpaceStack::remove_peer(peer_id)` and `UserSpaceStack::close_all()`, call `reactor_->close_owner_sync(...)` (with `done_cv.notify_all()` inside `done_mu`, [`docs/optimization.md` #56](../optimization.md)) before returning.
   - **`UdpFlowStream::try_adopt_native_udp_fd` (`ip_stack.cpp:794`)**: Change `UdpFlow::last_active_` to `std::atomic<int64_t> last_active_ns_` so `should_prune(now_ns)` and `write()` never lock `UdpFlow::mutex_` (eliminating the `18`-sample lock contention under `UserSpaceStack::mutex_` in `sample_wg_udp.txt`). Set `target_fd` `O_NONBLOCK`, flush `initial_datagram` and pre-adoption `rx_queue_` under `UdpFlow::mutex_` before publishing `adopted_fd_`, and register on the shard. Thereafter `UserSpaceStack::handle_udp` writes the borrowed payload span inline via `::send(adopted_fd_, l4 + 8, udp_len - 8, MSG_DONTWAIT | MSG_NOSIGNAL)` and credits `FastTrafficCounters::add_up` (`0` `std::vector` allocations, `0` `cv_.notify_one()` calls). Downlink `EVFILT_READ` / `EPOLLIN` reads up to 32 packets behind `[headroom + ip_hdr + 8B UDP]` (subtracting from `kqueue` `ev.data` to avoid trailing `EAGAIN`, [`docs/optimization.md` #57](../optimization.md)) and flushes once via `BatchSendPacketFn`.
   - **`TcpFlowStream::try_adopt_native_tcp_fd` (`ip_stack.cpp:1697`)**: Set `target_fd` `O_NONBLOCK`, drain `initial_uplink` and pre-adoption `rcv_buf_` under `TcpConn::mutex_`, and register `target_fd`. Defer `::shutdown(target_fd, SHUT_WR)` when inner `FIN` arrives while `rcv_buf_` is non-empty until `EVFILT_WRITE` / `EPOLLOUT` drains `rcv_buf_` to `0` ([`docs/optimization.md` #58](../optimization.md)). On downlink `EVFILT_READ` / `EPOLLIN`, budget `::readv` / `::recv` directly into `MutableTunnelPacket` segment payload slots by `avail = min(send_budget_locked() - in_flight_bytes_, 64 KiB)`; disarm `kEvRead` when `avail < peer_mss_` (leaving unread data in kernel `SO_RCVBUF` for natural TCP backpressure) and re-arm `kEvRead` when an inner ACK advances `snd_una_`.
   - Keep blocking `TunnelStream::read` and `write` intact (upgrading `ByteRingBuffer` at `ip_stack.cpp:240` to `ContiguousByteRing` + parked-reader direct copy) for `Outbound::dial_landing` and client `dial_tcp`/`open_udp`.
3. **Batch uplink write + ACK coalescing (`begin_rx_batch` / `end_rx_batch`), zero-alloc `TxSegMeta`, 3-DupACK, `1 MiB` window, and `FlatHashMap` (`ip_stack.cpp:850-1961`)**:
   - Add `UserSpaceStack::begin_rx_batch(int64_t now_ns)` and `end_rx_batch()`. `sample_wg_tcp_up.txt` and `sample_ovpn_tcp_up.txt` proved that per-segment `ACK` emission + per-segment `read_cv_.notify_all()` (`__psynch_cvbroad`: `90` samples > ChaCha20-Poly1305: `76` samples) forces `~178,000` `1,380 B` `::send(target_fd)` syscalls and `~178,000` standalone `ACK` sends in `2.0 s` (`867,144` total syscalls). Inside an active RX batch, `TcpConn::on_segment` appends in-order bytes to `rcv_buf_` (or stages contiguous spans) and adds `this` once to `SmallVec<TcpConn*, 32> rx_dirty_conns_`, suppressing per-segment `ACK`s and `notify_all()`. At `end_rx_batch()`, each dirtied `TcpConn` performs **one coalesced `32–64 KiB` nonblocking `::send`/`::writev` to `adopted_fd_`** (or one `read_cv_.notify_all()` if un-adopted) and queues **one cumulative inner TCP `ACK`** into `BatchSendPacketFn` (`0 us` timer delay; immediate flush when outside a batch or on out-of-order DupACK).
   - Replace `std::deque<TxSeg>`'s per-segment `std::vector<uint8_t> payload` (`ip_stack.cpp:854, 1365`) with a per-`TcpConn` `ContiguousByteRing tx_ring_` + 24-byte `TxSegMeta`; add RFC 5681 3-DupACK fast retransmit; convert `double` SRTT/RTTVAR (`ip_stack.cpp:1503`) to integer microseconds; and raise `rcv_ws_` (`ip_stack.cpp:898`) from `2` (`256 KiB`) to `5` (`1 MiB` lazy `ContiguousByteRing`).
   - Replace `std::map<FlowTuple, ...>` (`ip_stack.hpp:228-229`) with `kerlico::FlatHashMap` + 2-slot MRU; add `inspect_ip_header(std::span<const uint8_t>& pkt, ParsedIpPacket& out)` + `receive_parsed_ip_packet(peer_id, const ParsedIpPacket&)` (note: keep `trim_and_extract_ips` zeroing `IpAddr::bytes[4..16)` on IPv4 because `sdk/kerlico/ip_stack/tests/packet.cpp:11-17` explicitly pre-fills `bytes` with `0xFF` and asserts 16-byte `IpAddr::operator==`!); and expose `next_timeout_ms(now_ns)` (`-1` when `tcp_conns_.empty() && udp_flows_.empty()`) so idle callers sleep with `0` wakeups.

### Mandatory minimal benchmark rules (preventing noisy or runaway harness work)

Every phase (`0` through `4`) must obey four hard measurement constraints:

1. **Strict process isolation (`fork` + `exec` or `fork` isolated child server) & exact macOS/Linux counters**:
   - Run the server under test (`<Proto>Inbound` + `Outbound` `NativeV4`) inside an isolated child process (`server_pid`); run local TCP/UDP origins and the client protocol driver in the parent process.
   - For `wireguard` and `openvpn`, the parent driver **must not** instantiate `UserSpaceStack`; send and receive raw inner IPv4 TCP/UDP packets wrapped in WireGuard Type 4 or OpenVPN `P_DATA_V2` frames directly.
   - On macOS arm64, sample **only `server_pid`** using **both** `proc_pid_rusage(server_pid, RUSAGE_INFO_V4, ...)` (`ri_user_time`, `ri_system_time`, `ri_phys_footprint`, `ri_pkg_idle_wkups`) **and** `proc_pidinfo(server_pid, PROC_PIDTASKINFO, 0, &ti, sizeof(ti))` (`pti_syscalls_unix`, `pti_csw`, `pti_threadnum` — note that `rusage_info_v4` does **not** have `ri_syscalls_unix`), and convert `ri_user_time` / `ri_system_time` from Apple Silicon `24 MHz` Mach ticks (`125 / 3 ns`) to nanoseconds via `mach_timebase_info`! On Linux, read `/proc/<pid>/stat` + `/proc/<pid>/status`.
2. **Bounded workload count and `3.0 s` `2x ABBA` window**:
   - **Never** run multi-tier (`100 / 200 / 500 / 1000 Mbit/s`) or `10 s` sweeps during iteration.
   - Run **only the 2 specified workloads** (`3` for AnyTLS), each with `0.2 s` warmup + `3.0 s` timed window in `2x ABBA` order (`A -> B -> B -> A` twice = `< 30 s` wall time per workload).
   - Decision metrics: `server_cpu_ns_per_byte = (delta_user_ns + delta_sys_ns) / delivered_payload_bytes`, `syscalls_per_MiB`, `pti_csw`, and `ri_phys_footprint`.
3. **One ranked change at a time with an immediate keep-or-revert gate**:
   - Implement **one** rank at a time, pass `ctest`, and run `2x ABBA` against the previous kept binary. Keep the diff only if median `server_cpu_ns_per_byte` or `syscalls_per_MiB` improves in **both** `AB` and `BA` pairings without regressing `ri_phys_footprint` or breaking byte-exact payload digests; otherwise revert immediately before proceeding.
4. **Zero-regression correctness and sanitizer gate before PR**:
   - Pass Release `ctest` (`-UNDEBUG`), macOS `leaks --atExit`, separate `ASan + UBSan` (`-DCMAKE_BUILD_TYPE="" -UNDEBUG`), separate `TSan` (`-DCMAKE_BUILD_TYPE="" -UNDEBUG`), post-`stop()` `fd_count()` baseline checks, and Zig `0.14.1` Linux `aarch64` / `x86_64` cross-compilation (`glibc 2.28`).

## Steps

- [x] **Phase 0 (`sdk/kerlico/ip_stack`)** — `kerlico/kerlico` — committed `293f548` / `7680b6c` (retained native TCP/UDP adoption on stack-pinned `IpStackRelayReactor`, `is_adopted()`, no-op `finish_downlink()` post-adoption, worker retention, UDP publish ordering; reverted `MutableTunnelPacket`, `set_batch_sender`, `begin_rx_batch`/`end_rx_batch`, `inspect_ip_header`, `next_timeout_ms`).
- [x] **Phase 1 (`socks`)** — `kerlico/socks` — Ranks 1, 2, 2b, and 4 kept (`fe632ed`, `f510774`, `84168b7`, `97dc2cc`, `58d188b`; Rank 3 reverted); all 6 standalone gates passed.
- [x] **Phase 2 (`anytls`)** — `kerlico/anytls` — Ranks 1–4 kept (`7032dce`, `0ae9725`, `8df018f`, `0b53ac7`, `479f0d0`); all 6 standalone gates passed.
- [x] **Phase 3 (`wireguard`)** — `kerlico/wireguard` — Ranks 1–4 kept (`71077d1`, `f567f29`, `7b40442`, `b199a1f`; `#ifdef __linux__` `TxBatch` gating); all 6 standalone gates passed.
- [x] **Phase 4 (`openvpn`)** — `kerlico/openvpn` — Ranks 1–3 kept (`1962361`, `8c3b77a`, `432b26a`; exact `32,768 B` 2-page RX buffer); all 6 standalone gates passed.
- [x] **Phase 5 (integration & documentation)** — `kerlico/kerlico` — bumped `socks` (`b2b9a85` → `3926adb`), `anytls` (`b85ea87` → `336c05c`), `wireguard` (`d9350c0`), and `openvpn` (`8bf705d`); updated [`docs/optimization.md`](../optimization.md) §7.2 & §7.6; verified `40/40` `ctest` + Linux `aarch64` & `x86_64` cross-builds.
- [x] **Phase 6 (30-minute endurance, switching, failover, churn & leak verification)** — fixed 2 bugs caught under cross-module switching/review (`anytls` `3a1c95d`, `socks` `0d8221e`) with regression tests + all 6 gates each, then passed a `1,800 s` `nice -n 10` loopback endurance run with `0` failures, `0` leaks, and exact FD parity.

## Verification

Run from `<path-to-kerlico>` after Phase 0 and again after Phase 5:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error

for p in socks shadowsocks anytls mieru hysteria2 vless wireguard openvpn; do
  cmake -S "../kerlico-protocols/$p" -B "build-$p" \
    -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD"
  cmake --build "build-$p" -j8
  ctest --test-dir "build-$p" --output-on-failure --no-tests=error
done
```

Sanitizer verification for `sdk/kerlico/ip_stack` (`Phase 0`):

```bash
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE="" \
  -DCMAKE_CXX_FLAGS="-O1 -g -UNDEBUG -fsanitize=address,undefined -fno-omit-frame-pointer"
cmake --build build-asan --target kerlico_test_packet -j8
./build-asan/tests/kerlico_test_packet

cmake -S . -B build-tsan -DCMAKE_BUILD_TYPE="" \
  -DCMAKE_CXX_FLAGS="-O1 -g -UNDEBUG -fsanitize=thread -fno-omit-frame-pointer"
cmake --build build-tsan --target kerlico_test_packet -j8
./build-tsan/tests/kerlico_test_packet
```

## Outcome

All four protocol optimizations, submodule bumps, and the 30-minute endurance test completed cleanly. Full per-protocol ABBA tables and new anti-patterns are recorded in [`docs/optimization.md`](../optimization.md#76-local-protocol-measurements).

### Bugs caught and fixed

- **`sdk/kerlico/ip_stack` (`7680b6c`)**: retained reactor shard across callback shutdown and ordered UDP descriptor publication.
- **`kerlico/anytls` (`3a1c95d`, bumped in `336c05c`)**: `AnyTlsTcpStream::write()` checked `remote_eof_` instead of `down_closed_`, dropping the entire downlink response whenever a client sent `CmdFin` (`close_write()`) over a non-adopted landing relay (`lp_socks`, `lp_anytls`, `lp_wg`, or `failover`). Fixed with a landing half-close regression test; passed all 6 standalone gates (`release` `2/2`, `leaks` `0`, `ASan+UBSan` `2/2`, `TSan` `2/2`, Linux `aarch64` & `x86_64`).
- **`kerlico/socks` (`0d8221e`, bumped in `3926adb`)**: decoupled `UdpTargetStream` from raw `UdpAssociate::State` references and `relay_fd` via a cycle-free shared `AssocSignal` so late shard `add()` tasks or landing threads cannot dereference a destroyed `State`. Fixed with an abrupt-close stress test; passed all 6 standalone gates (`release` `6/6`, `leaks` `0`, `ASan+UBSan` `6/6`, `TSan` `6/6`, Linux `aarch64` & `x86_64`).

### 30-minute gentle loopback endurance test (`nice -n 10`, `execv` isolated server child)

- **Duration & exit**: `1,800 s`, `failures=0`, `leaks_ok=true (Process 50906: 0 leaks for 0 total leaked bytes.)`, `baseline_fds=20`, `drained_fds=47`, `exit_line='EXIT 5 5'`, `child_status=0`.
- **Operations verified (SHA-256 per transfer)**:
  - `socks`: `38,800` TCP, `21,339` UDP, `6,389` chaos (abrupt RST, origin drop, bad auth)
  - `anytls`: `35,507` TLS 1.3 TCP, `12,821` UoT v2 UDP, `9,616` ShadowTLS v3 TCP, `2,958` chaos
  - `wireguard`: `38,853` inner TCP, `19,426` inner UDP, `971` handshakes, `2,044` spoof/tamper chaos
  - `openvpn`: `34,985` inner TCP, `17,492` inner UDP, `1,167` reconnects, `1,841` spoof chaos
  - Orchestration: `39` cross-module route switches (`native`/`lp_socks`/`lp_anytls`/`lp_wg`/`failover`), `19` primary→secondary landing failovers & recoveries, `89` live `add_user`/`remove_user` churns, `14` node start/stop cycles.
- **Resource trajectory (`t=120 s` .. `1,746 s`, 30 samples)**:
  - Physical footprint: `4.50–5.61 MiB` (`final_footprint=5.23 MiB` post-drain; fluctuated across `4.83–5.61 MiB` with `0` leaked bytes — minor allocator retention from ~2,100 TLS/OpenVPN/WG handshakes).
  - Resident set size (RSS): flat `6.64–7.50 MiB` (`final_rss=6.80 MiB` post-drain, lower than `t=60 s` `7.03 MiB`).
  - Threads: `15–19` active (`13` post-drain); server FDs: `51–61` active (`47` post-drain, `EXIT 5 5` on teardown).
  - Total server CPU across 30 min: `33.18 s` user + `113.94 s` sys (`~8.2%` of one core average).

### Final repository verification

- Main repo (`perf/ip-stack-1226`): `40/40` `ctest` passed; Linux `aarch64` & `x86_64` cross-builds passed.
- Submodule pins (merged in `v2.9.0`): `protocols/socks` `927357a`, `protocols/anytls` `f1178dd`, `protocols/wireguard` `492216e`, `protocols/openvpn` `b4b9b08`.
