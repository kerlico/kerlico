# 0001. One repository per protocol, SDK in the main repository

- Status: accepted
- Date: 2026-12-24

## Context

Until v2.6.0 every protocol lived in `src/protocols/<name>` inside `kerlico/kerlico`. The server's `server.cpp` included every protocol header and held all of their JSON parsing, roughly 600 lines of protocol-specific code. `kerlico/vless` and `kerlico/mieru` existed as standalone copies, but each carried its own fork of `core`, `dns` and `outbound`, and both had already drifted from the main repository.

## Decision

```mermaid
flowchart TB
    subgraph BEFORE["before"]
        S1["server.cpp<br/>includes every protocol"] --> V1["src/protocols/vless"]
        S1 --> M1["src/protocols/mieru"]
        S1 --> X1["…"]
        CV["kerlico/vless<br/>copy of core/dns/outbound"]
        CM["kerlico/mieru<br/>copy of core/dns/outbound"]
    end
    subgraph AFTER["after"]
        S2["sdk/kerlico/server<br/>protocol-agnostic"] --> R2["ModuleRegistry<br/>(generated)"]
        R2 --> V2["kerlico/vless<br/>module.cpp"]
        R2 --> M2["kerlico/mieru<br/>module.cpp"]
        R2 --> X2["…"]
        V2 & M2 & X2 -->|"build against"| SDK2["sdk/ (one copy)"]
    end
```

- `kerlico/kerlico` holds the SDK (`sdk/`): the framework, the `ProtocolModule` contract, the protocol-agnostic server, and the CMake helpers. It includes each protocol as a git submodule under `protocols/<name>`.
- Each protocol is its own repository. Its only entry point is `kerlico::modules::<name>()`, defined in `src/module.cpp`, which owns all of that protocol's config parsing. The repository builds standalone by locating the SDK through `cmake/KerlicoSdk.cmake`, either from a local checkout or by fetching `kerlico/kerlico`.
- CMake generates the registry from `kerlico_add_protocol()` calls, so adding a protocol never edits the server.
- Each protocol repository was created from `git subtree split` of its old directory, which keeps its history. The existing `kerlico/vless` and `kerlico/mieru` repositories keep their old history on the branch `archive/standalone-v1`, and `main` takes over the split history.
- The repository names are `socks`, `shadowsocks`, `anytls`, `mieru`, `hysteria2`, `vless`, `wireguard` and `openvpn`. They use the protocol's full name, not its config alias.

## Alternatives considered

- **Monorepo with per-protocol CMake options.** This is simpler and atomic across protocols, but it does not give each protocol its own repository, history, issues and releases, which was the goal.
- **SDK as its own repository (`kerlico/sdk`).** This is a cleaner dependency graph, but it adds one more repository to keep in lockstep, and the main repository would become little more than submodules. We can extract the SDK later without changing protocol code, because protocols only see `KERLICO_SDK_DIR`.
- **Protocols as shared libraries loaded at runtime.** This adds no capability the static registry lacks. It costs LTO and inlining across the SDK boundary, and it adds an ABI to maintain.

## Consequences

- A change that touches the SDK and a protocol lands in two PRs: the SDK first, then the protocol, then a submodule bump in the main repository.
- A protocol repository's CI must build against a known SDK ref. `KERLICO_SDK_REF` pins it.
- Shared third-party code (BoringSSL, nlohmann JSON, ls-hpack) lives once in `sdk/third_party`. Private dependencies stay in their protocol: lsquic in `hysteria2`, BLAKE3 in `shadowsocks`.
- `kerlico-vless-server` and `kerlico-mieru-server` now read the main server's config format instead of their old bespoke formats.
