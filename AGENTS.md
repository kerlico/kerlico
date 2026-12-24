# Kerlico

Kerlico is a C++20 multi-protocol proxy server. This is the main repository: the SDK (`sdk/`), the integration tests (`tests/`), the docs, and one git submodule per protocol under `protocols/`. It builds the full `kerlico-server`.

Do not read or use the git branch `old`. The old Rust implementation is archived in `archive/rust`, and the history from before the protocol set was trimmed is in `archive/unsupported-combinations`. Both are frozen.

## Read first

| Before you change… | Read |
|---|---|
| anything | `docs/standards.md` (repository layout, documentation rules, git) |
| module boundaries, config, exits, landings, DNS, API | `docs/architecture.md` |
| data-plane or protocol hot paths | `docs/optimization.md` |
| a protocol | that protocol's `AGENTS.md` and `docs/design.md` in `protocols/<name>` |

## What lives where

- `sdk/kerlico/{core,dns,outbound,ip_stack}`: the shared framework.
- `sdk/kerlico/module`: the `ProtocolModule` contract and `ModuleRegistry`.
- `sdk/kerlico/server`: config, gRPC API and the protocol-agnostic `Server`.
- `sdk/cmake/`: the build helpers used by this repository and by every protocol repository.
- `protocols/<name>`: submodules. **Do not edit them here.** Change the protocol repository, merge it there, then bump the submodule pointer in this repository as its own commit.

## Change rules

- One behavior has one path. A protocol inbound only authenticates and hands off a flow; only `sdk/kerlico/outbound` dials.
- The SDK never names a specific protocol. Protocols reach the server only through `kerlico::modules::<name>()` and `kerlico_add_protocol()`.
- Routing rules belong to nodes and resolve to `OutboundChoice`. There is no global routing table.
- Multiple landings are named endpoints plus ordered policies. They fail over and never load-balance. Node-level `landingAccess` is checked at startup, and a rejection never silently falls back.
- Landing credentials never appear in logs, the API or error messages.
- TLS and crypto use `sdk/third_party/boringssl`.
- A design change updates `docs/architecture.md` in the same change. A new data-plane technique or anti-pattern goes into `docs/optimization.md` in the same change.
- All docs, comments and commit messages are in English. Design docs use mermaid diagrams (`docs/standards.md` §2).

## Verify

```bash
git submodule update --init
export PATH=/tmp/kerlico-cmake/cmake/data/bin:$PATH   # this machine only
cmake -S . -B build && cmake --build build -j8 && ctest --test-dir build --output-on-failure
```

A change to `sdk/` must also keep every protocol building standalone. For each one, run:

```bash
cmake -S protocols/<name> -B build-<name> -DKERLICO_SDK_DIR=$PWD && cmake --build build-<name> -j8 && ctest --test-dir build-<name>
```
