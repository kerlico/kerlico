# Protocol repository split

- Status: done
- Owner: kerlico maintainers
- Repositories: kerlico/kerlico, kerlico/socks, kerlico/shadowsocks, kerlico/anytls, kerlico/mieru, kerlico/hysteria2, kerlico/vless, kerlico/wireguard, kerlico/openvpn

## Goal

The main repository owns the SDK, server assembly, integration tests and shared documentation. Each protocol is its own repository with history. Each protocol builds and passes its tests both standalone and as a submodule. Every repository follows `docs/standards.md`.

## Context

See [ADR 0001](../adr/0001-one-repository-per-protocol.md) and [architecture §5](../architecture.md#5-c-project-structure-server-only).

## Design

```mermaid
sequenceDiagram
    participant K as kerlico/kerlico
    participant P as kerlico/<name>
    K->>K: move framework to sdk/, add ProtocolModule + registry
    K->>K: move server.cpp protocol parsing into protocols/<name>/src/module.cpp
    K->>P: git subtree split of the old directory (history kept)
    P->>P: add module.cpp, CMakeLists.txt, docs, examples
    P-->>K: pin a protocol commit under protocols/<name>
    K->>K: full build + ctest, standalone build + ctest per protocol
```

The main repository pins each protocol independently. Standalone tests use the SDK from the checkout under review so that a pending SDK change can be tested before it reaches `main`.

## Steps

- [x] Move the framework and server into `sdk/kerlico/`. Add `ProtocolModule`, `ModuleRegistry`, `modjson` and the generated `builtin_modules()`.
- [x] Move protocol-specific setup to each `src/module.cpp`. Build all eight protocols standalone with `cmake/KerlicoSdk.cmake` and together in the full server.
- [x] Add English design docs, repository standards, contributor instructions, examples and plans.
- [x] Publish all eight protocol repositories. Each pinned commit matched its repository's `main` when checked for the split.
- [x] Confirm that both `kerlico/vless` and `kerlico/mieru` publish `refs/heads/archive/standalone-v1`.
- [x] Replace the in-tree protocol directories with submodules and open [PR #3](https://github.com/kerlico/kerlico/pull/3).
- [x] Define the [main repository workflow](../../.github/workflows/ci.yml) for the assembled server and standalone builds against the SDK under review.
- [x] Prepare each protocol workflow on a separate local branch in its repository. All nine workflows passed `actionlint` locally.
- [x] Run separate ASan+UBSan and TSan builds on macOS. See the findings below.
- [x] Merge [PR #3](https://github.com/kerlico/kerlico/pull/3) after the [main repository CI checks](https://github.com/kerlico/kerlico/actions/runs/51607456855) passed.
- [x] Publish each protocol workflow and verify standalone CI against `KERLICO_SDK_REF=main` on pull requests and on the eight resulting merge commits.
- [x] Track the open sanitizer findings and Linux backend checks in a [separate plan](2026-12-24-sanitizers-and-linux-io.md).

## Verification

Run from the main repository root with CMake 3.22 or newer. Each test suite must pass, each standalone binary must list only its own module, and each example must parse.

```bash
set -e
git submodule update --init --recursive
cmake -S . -B build
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-server -v
for p in protocols/*; do
  n=$(basename "$p")
  cmake -S "$p" -B "build-$n" -DKERLICO_SDK_DIR="$PWD"
  cmake --build "build-$n" -j8
  ctest --test-dir "build-$n" --output-on-failure --no-tests=error
  "./build-$n/kerlico-$n-server" -v
  "./build-$n/kerlico-$n-server" -t -c "$p/examples/config.json"
done
```

## Outcome

Local verification on macOS arm64 with AppleClang 21 and CMake 4.5.1 passed 29/29 tests in the full build, 11/11 with only SOCKS (including the API test), 15/15 with SOCKS and Shadowsocks, and 21/21 across the eight standalone builds. The version checks and example parses passed.

A clean SOCKS build also passed 4/4 tests using `FetchContent` against a temporary local Git repository with the split SDK on its `main` branch. It fetched no protocol submodules.

The SDK and server assembly landed in `kerlico/kerlico` at [d16595e](https://github.com/kerlico/kerlico/commit/d16595eec91a7f01cbdf7b068dcd924cce1dc486). All eight protocol repositories then passed standalone CI using the published SDK, both before and after their workflow merges. Each updated submodule adds only `.github/workflows/ci.yml` relative to its original pin.

The local sanitizer runs used `halt_on_error=1`. Nested third-party builds kept their usual Release settings.

| macOS build | Tests passed | Findings |
|---|---|---|
| ASan + UBSan | 27/29 | UBSan reported unaligned reads in `api` and `vless_e2e` at `sdk/third_party/lshpack/deps/xxhash/xxhash.c:228`. ASan reported no errors. |
| TSan | 18/29 | Eleven tests exposed races while closing listening sockets in SDK DNS, SOCKS, Shadowsocks, AnyTLS, OpenVPN and the `mieru_stress` test echo server. |

The affected code paths existed before the split. The pre-split revision was not tested under sanitizers, so these results cannot establish whether the split introduced the failures.

The [follow-up plan](2026-12-24-sanitizers-and-linux-io.md) covers investigation, fixes and retesting. Linux sanitizer runs and explicit verification of the `io_uring` and fallback paths remain open.
