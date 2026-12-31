# Kerlico repository standard

[English](standards.md) · [简体中文](zh/standards.md)

This standard governs `kerlico/kerlico` and every `kerlico/<name>` protocol repository. If a local `AGENTS.md` conflicts with it, follow this standard and correct the local guide.

## 1. Repository layout

```mermaid
flowchart TB
    Full["kerlico-server"] --> SDK["sdk/"]
    Full --> Pinned["protocols/&lt;name&gt;"]
    Pinned -.->|"pins a commit"| Protocol["kerlico/&lt;name&gt;"]
    Protocol --> Module["src/module.cpp"]
    Module --> SDK
    Test["Integration tests"] --> Full
    Standalone["Protocol tests"] --> Module
```

Every protocol builds independently against the SDK and as a pinned module of the full server.

### 1.1 All repositories

| Path | Responsibility |
| --- | --- |
| `AGENTS.md` | Ownership, reading order, change rules and exact verification commands in about 80 lines or fewer. |
| `CLAUDE.md` | Only `Follow AGENTS.md.` and any branch restrictions. |
| `README.md` and `README.zh-CN.md` | Scope, features, build, test, run and links to the design. |
| `LICENSE` | Identical MIT + NO CLAUDE License (MITNC-1.0) in all repositories. |
| `docs/` | Design, translations and work plans. |
| `.gitignore` | Ignore at least `build/`, `.DS_Store`, `*.log`, `.env` and `.env.*`. |

### 1.2 Main repository

- `sdk/` owns the framework, server and build helpers. Keep the SDK independent of protocol names. See [architecture](architecture.md).
- `protocols/<name>` pins a commit. Never edit a protocol in the main checkout. Merge any required SDK change first, then the protocol change, then update the pointer.
- `tests/` contains integration tests for the assembled server.

### 1.3 Protocol repositories

- `src/module.cpp` defines the only entry point, `kerlico::modules::<name>()`, and owns protocol-specific JSON parsing. Register the module with `kerlico_add_protocol()`.
- Keep `cmake/KerlicoSdk.cmake` byte-identical to `sdk/cmake/KerlicoSdk.cmake` in the main repository.
- Reserve `third_party/` for private dependencies such as `lsquic` in Hysteria 2. If two modules need a library, share it through `sdk/third_party/`, as with `kerlico-blake3` and `kerlico-lshpack`.
- Build and test both standalone and in the main server. Use `-DKERLICO_SDK_DIR=<path-to-checkout>` to test a local SDK, or `KERLICO_SDK_REF` to select a remote branch or tag (default `main`).

## 2. Documentation

### 2.1 Language and scope

- English is canonical. Pair `README.md` with `README.zh-CN.md` and each long-lived `docs/<path>` with `docs/zh/<path>`. Include indexes, designs, standards, optimization guidance and decision records. Keep `docs/plans/`, agent instructions, code comments, diagnostics, logs, commit messages and PR descriptions in English.
- Start from the English pages. Read Chinese mirrors when synchronizing a change or explicitly working on Chinese documentation. Update both editions together. Preserve conditions, limits, measured results, identifiers, commands and diagram structure. Translate labels where useful. Link between editions except in immutable records.
- Apply `dsh-prose-standard` and `dsh-trim-cot-leakage` as described in `AGENTS.md`. Lead with the fact. Keep rationale that affects decisions. Omit promotional claims, emoji and drafting history.
- Put identifiers, paths, flags, syscalls and configuration keys in backticks. State units and conditions with measurements, for example `943.7 Mbit/s, 4 streams, MTU 1500, Linux 7.1.6`.
- From the main repository, run `python3 scripts/check_docs.py` for the main pages or `python3 scripts/check_docs.py --workspace ..` for sibling checkouts. Review translations and rendered diagrams alongside these structural checks.

### 2.2 Mermaid diagrams

Use Mermaid for structure and flow in design documents. Follow each diagram with the conclusion readers should draw. Keep one idea and roughly 15 nodes per diagram. Update the diagram with the code.

| Subject | Format |
| --- | --- |
| Components and dependencies | `flowchart` with arrows pointing to dependencies |
| Handshake, request or failover | `sequenceDiagram` |
| Connection or session states | `stateDiagram-v2` |
| Frame fields | `packet-beta` where supported or a table |
| Storage or configuration | `classDiagram` or a table |

Quote labels containing punctuation, for example `A["recv() + decrypt"]`. Use `<br/>` for line breaks and `#lt;` and `#gt;` for literal angle brackets.

### 2.3 Document ownership

```mermaid
flowchart LR
    Change{"What changed?"} -->|"System or configuration"| A["docs/architecture.md"]
    Change -->|"Technique, pitfall or benchmark"| O["docs/optimization.md"]
    Change -->|"Protocol behavior"| D["Protocol docs/design.md"]
    Change -->|"Cross-repository decision"| R["docs/adr/"]
    Change -->|"Work in progress"| P["docs/plans/"]
```

Keep each explanation in one place and link to it. Update the owning design in the same commit as the code. Add new data-plane techniques and pitfalls as numbered items in the optimization guide.

### 2.4 Protocol design

Every `docs/design.md` follows this order.

1. **Scope** lists combinations, aliases, inbound, landing or link roles and explicit exclusions.
2. **Interoperability** identifies the reference implementation, version and verification method.
3. **Architecture** maps source files to responsibilities in a table and shows dependencies in a flowchart.
4. **Wire format** describes frames and fields in a table or packet diagram.
5. **Handshake and session lifecycle** shows the sequence and any state machine.
6. **Data plane** covers buffers, threading and I/O backends such as `epoll`, `kqueue` and `io_uring` in a flowchart.
7. **Configuration** lists each role's `settings` keys, types, defaults and aliases.
8. **Security notes** cover authentication, replay protection, fallback and data excluded from logs.
9. **Testing** maps test executables to coverage.
10. **Performance** gives measured results with conditions or links to the optimization guide.

### 2.5 Plans (`docs/plans/`)

For work spanning multiple changes or repositories, create `YYYY-MM-DD-short-title.md` using this template. Keep its status current. Retain completed plans as history and record where the results live.

```markdown
# <Title>

- Status: proposed | in progress | done | dropped
- Owner: <who>
- Repositories: kerlico/kerlico, kerlico/<name>, …

## Goal
One paragraph: what is true when this is done.

## Context
Why now; links to the code and docs involved.

## Design
The approach, with at least one mermaid diagram.

## Steps
- [ ] step — repository — how it is verified

## Verification
Exact commands and expected results.

## Outcome
Filled in when done: what landed, where, and what was left out.
```

### 2.6 Architecture decision records

Use `docs/adr/NNNN-short-title.md` in the main repository. Include context, decision, alternatives considered and consequences. Supersede an accepted record with a new one. Leave the accepted text intact in both languages.

## 3. Code

- Use C++20 and CMake 3.22 or newer for the bundled BoringSSL. Share `-Wall -Wextra` and assertions in Debug and Release through `sdk/cmake/KerlicoDefaults.cmake`.
- Include headers from their include root, for example `#include "kerlico/outbound/outbound.hpp"` in the SDK and `#include "foo.hpp"` under `src/`.
- Group files by responsibility. Keep parsing, state transitions and I/O separate when they have different owners or lifetimes. Explain non-obvious ownership, thread affinity, shutdown ordering and failure behavior at the relevant declaration.
- Inbounds authenticate and hand off flows. Only `kerlico-outbound` dials. Proxy routes belong to nodes. Landing policies fail over in order and never load-balance. Keep landing credentials out of logs, API responses and errors.
- Register `assert` test executables with `kerlico_add_test()`. Each bug fix needs a regression test that fails without the fix.

## 4. Git and releases

- Work on a branch and merge through a PR to `main`. Follow English Conventional Commits (`feat(vless)`, `fix(outbound)`, `docs`). Limit subjects to 72 characters and explain why in the body.
- Commit submodule pointer updates separately, for example `chore(protocols): bump vless to <short-sha>`.
- Tag each repository independently with `vMAJOR.MINOR.PATCH`. Main release notes list every pinned protocol commit.
- Set the main version once in `sdk/cmake/KerlicoVersion.cmake`. Standalone releases pass `-DKERLICO_SERVER_VERSION=MAJOR.MINOR.PATCH` without the `v`. Verify each binary's `--version` against its tag and expected modules.
- Never commit secrets, machine inventories, `.env` files or build outputs.
