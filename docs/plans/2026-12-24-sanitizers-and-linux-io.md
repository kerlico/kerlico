# Sanitizer findings and Linux I/O verification

- Status: proposed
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

- [ ] Reproduce each finding and identify the owning SDK or protocol code. Review any fixes in the owning repository and retest standalone and assembled builds.
- [ ] Repeat both sanitizer suites on macOS and Linux following the [verification guide](../optimization.md#73-verification-discipline-and-the-measured-mieru-gains-as-a-yardstick).
- [ ] Compare VLESS and mieru on a Linux host with `io_uring` available and with fallback forced.

## Verification

Run from a checkout with initialized submodules and fresh build directories. Record failures for each suite independently.

```bash
for mode in address,undefined thread; do
  flags="-fsanitize=$mode -fno-omit-frame-pointer -UNDEBUG"
  dir="build-$mode"
  cmake -S . -B "$dir" -DCMAKE_C_FLAGS="$flags" -DCMAKE_CXX_FLAGS="$flags" &&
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

Open. No fixes or dedicated Linux backend results have been verified.
