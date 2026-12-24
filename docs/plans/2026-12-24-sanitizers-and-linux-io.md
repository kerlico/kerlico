# Sanitizer findings and Linux I/O verification

- Status: in progress
- Owner: Kerlico maintainers
- Repositories: kerlico/kerlico, kerlico/socks, kerlico/shadowsocks, kerlico/anytls, kerlico/mieru, kerlico/vless, kerlico/openvpn

## Goal

Investigate the sanitizer reports from the [repository split](2026-12-24-protocol-repository-split.md) and verify which Linux I/O backend handles the test traffic.

## Context

On macOS arm64 with AppleClang 21, ASan + UBSan passed 27/29 tests. UBSan found unaligned reads at `sdk/third_party/lshpack/deps/xxhash/xxhash.c:228` in `api` and `vless_e2e`. ASan reported no errors. TSan passed 18/29 tests. Eleven tests reported listener shutdown races in SDK DNS, SOCKS, Shadowsocks, AnyTLS, OpenVPN and the `mieru_stress` echo server. Nested third-party builds retained their Release settings. The affected paths predate the split. No pre-split sanitizer baseline was collected.

## Design

```mermaid
flowchart LR
    A["Full test suite"] --> B["ASan + UBSan"]
    A --> C["TSan"]
    B --> D["Check HPACK reads"]
    C --> E["Check listener shutdown"]
    F["Linux relay tests"] --> G["Observe io_uring activity"]
    F --> H["Force epoll fallback"]
```

Run the sanitizers separately. Record kernel activity because automatic fallback can make a Linux test pass without exercising `io_uring`.

## Steps

- [x] Trace the macOS findings to their owners and retest the candidate sources in standalone and assembled builds.
- [x] Repeat both sanitizer suites on macOS with the assembled candidates.
- [ ] Repeat both sanitizer suites on Linux following the [verification guide](../optimization.md#73-verification-discipline-and-the-measured-mieru-gains-as-a-yardstick).
- [ ] Compare VLESS and mieru on a Linux host with `io_uring` available and with fallback forced.

## Verification

Run from a checkout with initialized submodules and fresh build directories. Record failures for each suite independently.

```bash
for mode in address,undefined thread; do
  flags="-fsanitize=$mode -fno-omit-frame-pointer -UNDEBUG"
  dir="build-$mode"
  cmake -S . -B "$dir" -DCMAKE_BUILD_TYPE=Debug -DCMAKE_C_FLAGS="$flags" -DCMAKE_CXX_FLAGS="$flags" &&
    cmake --build "$dir" -j8 &&
    ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 TSAN_OPTIONS=halt_on_error=1 \
      ctest --test-dir "$dir" --output-on-failure --no-tests=error
done
```

On Linux, use a regular [full build](../../README.md#build). Capture successful ring setup and submissions with `strace` and compare the same tests with `KERLICO_NO_URING=1`.

```bash
unset KERLICO_NO_URING
for test in mieru_stress vless_e2e; do
  echo "Tracing $test"
  strace -f -e trace=io_uring_setup,io_uring_enter ctest --test-dir build -R "^$test$" --output-on-failure --no-tests=error
  KERLICO_NO_URING=1 ctest --test-dir build -R "^$test$" --output-on-failure --no-tests=error
done
```

Expect clean sanitizer runs and passing tests on both backends. If a test shows no ring activity, record that path as unverified.

## Outcome

The [candidate build](2026-12-25-protocol-io.md#candidate-build) includes the listener shutdown fixes. The SDK uses fixed-size `memcpy` loads for unaligned input in lshpack's bundled xxHash. A dedicated test exercises misaligned input. A subsequent TSan run also exposed a management API shutdown race. The [API now waits for its workers](../architecture.md#45-management-api-grpc-over-http2) before releasing callback state.

Two mieru changes address different failures. The stress test joins its echo thread before closing the socket. In the production UDP reader, the last owner can be released on the reader thread itself. That path detaches the current thread and releases both ends of the wake pipe. The regression test checks that the descriptor count returns to baseline.

On macOS 26.5.1 arm64 with AppleClang 21 and CMake 4.5.1, separate Debug builds passed 34/34 tests under ASan + UBSan (56.37 s) and 34/34 under TSan (83.96 s). Each sanitizer used `halt_on_error=1` without added suppressions. Under TSan, `api` and `mieru_stress` each passed ten further repetitions. Both builds registered all eight modules and accepted all eight example configurations. BoringSSL and lsquic used uninstrumented Release archives. Linux sanitizer and backend checks remain open.
