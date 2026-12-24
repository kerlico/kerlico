# Protocol repository split

- Status: in progress
- Owner: kerlico maintainers
- Repositories: kerlico/kerlico, kerlico/socks, kerlico/shadowsocks, kerlico/anytls, kerlico/mieru, kerlico/hysteria2, kerlico/vless, kerlico/wireguard, kerlico/openvpn

## Goal

The main repository keeps only the SDK, the integration tests and the docs. Each protocol is its own repository with history. Each protocol builds and passes its tests both standalone and as a submodule. Every repository follows `docs/standards.md`.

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
    P-->>K: submodule protocols/<name> at P's main
    K->>K: full build + ctest, standalone build + ctest per protocol
```

## Steps

- [x] Move `src/{core,dns,outbound}`, `src/protocols/ip_stack` and `src/server` into `sdk/kerlico/` (kerlico/kerlico). Verified by the full build.
- [x] Add `ProtocolModule`, `ModuleRegistry`, `modjson::` and the generated `builtin_modules()`. Verified by the 29/29 ctest.
- [x] Write `src/module.cpp` for all 8 protocols. Verified by the server and api integration tests.
- [x] Make each protocol build standalone via `cmake/KerlicoSdk.cmake`. Verified by 8 standalone builds, each passing its own tests.
- [x] Translate the docs to English with mermaid diagrams, and add `standards.md`, AGENTS.md, design docs and plans.
- [ ] Create the 6 new GitHub repositories. Push the split history plus the restructure commit to all 8. Archive the old `vless` / `mieru` main as `archive/standalone-v1`.
- [ ] Replace `protocols/*` in the main repository with submodules, and open the main repository PR.
- [ ] Add CI to each repository: a standalone build against `KERLICO_SDK_REF=main`, plus the full build in the main repository.
- [ ] Run the ASan/UBSan/TSan builds and the Linux io_uring paths on a real Linux host (`docs/optimization.md` §7.3).

## Verification

```bash
git submodule update --init
cmake -S . -B build && cmake --build build -j8 && ctest --test-dir build --output-on-failure   # 29/29
for p in protocols/*; do n=$(basename $p); cmake -S $p -B build-$n -DKERLICO_SDK_DIR=$PWD && cmake --build build-$n -j8 && ctest --test-dir build-$n; done
```

## Outcome

To be filled in when the PRs are merged.
