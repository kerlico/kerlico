# Kerlico Repository and Documentation Standard

This standard applies to every repository in the `kerlico` organization: the main repository `kerlico/kerlico` and each protocol repository `kerlico/<name>`. When a repository's own `AGENTS.md` disagrees with this file, this file wins. Fix the repository.

## 1. Repository layout

```mermaid
flowchart TB
    subgraph MAIN["kerlico/kerlico (main)"]
        M1["AGENTS.md / CLAUDE.md / README.md / LICENSE"]
        M2["CMakeLists.txt<br/>full kerlico-server"]
        M3["sdk/<br/>framework + module contract"]
        M4["tests/<br/>integration tests"]
        M5["docs/<br/>architecture / optimization / standards / plans / adr"]
        M6["protocols/&lt;name&gt;<br/>git submodules"]
    end
    subgraph PROTO["kerlico/&lt;name&gt; (one per protocol)"]
        P1["AGENTS.md / CLAUDE.md / README.md / LICENSE"]
        P2["CMakeLists.txt<br/>standalone or submodule"]
        P3["cmake/KerlicoSdk.cmake"]
        P4["src/ + src/module.cpp"]
        P5["tests/"]
        P6["examples/config.json"]
        P7["docs/design.md + docs/plans/"]
        P8["third_party/ (private deps only)"]
    end
    M6 -. "pins a commit of" .-> PROTO
    PROTO -->|"builds against"| M3
```

### 1.1 Files every repository has

| File | Purpose |
|---|---|
| `AGENTS.md` | The rules for agents and contributors: what the repository owns, which document to read first, the change rules, and the exact verification command. Keep it short, at most about 80 lines. |
| `CLAUDE.md` | Exactly `Follow AGENTS.md.` plus any branch restrictions. Rules live only in `AGENTS.md`. |
| `README.md` | What it is, a feature summary, the build/test/run commands, and a link to the design document. No design detail. |
| `LICENSE` | MIT + NO CLAUDE License (MITNC-1.0), identical in every repository. |
| `docs/` | Design and plans. See §2. |
| `.gitignore` | At least `build/`, `.DS_Store`, `*.log`, `.env`, `.env.*`. |

### 1.2 Main repository only

- `sdk/`: everything protocols share (§5 of `docs/architecture.md`). No SDK file names a specific protocol.
- `protocols/<name>`: one git submodule per protocol. The main repository never edits files inside a submodule; changes land in the protocol repository first, then the main repository bumps the submodule pointer.
- `tests/`: integration tests that need the assembled server.
- `docs/architecture.md`: the single overall design. `docs/optimization.md`: the data-plane optimization guide. `docs/standards.md`: this file.

### 1.3 Protocol repositories only

- `src/module.cpp` is the only entry point: it defines `kerlico::modules::<name>()` and nothing else is called from outside.
- `cmake/KerlicoSdk.cmake` is a byte-identical copy of `sdk/cmake/KerlicoSdk.cmake` from the main repository.
- `third_party/` holds only libraries no other repository needs (for example `lsquic` in `hysteria2`). Anything two protocols need belongs in `sdk/third_party/` (for example `kerlico-blake3` and `kerlico-lshpack`).
- A repository builds and passes its tests standalone, and again as a submodule of the main repository. Test pending SDK changes with `-DKERLICO_SDK_DIR=<path-to-checkout>`. For remote builds, select a branch or tag containing the SDK with `KERLICO_SDK_REF` (default `main`).

## 2. Documentation

### 2.1 Language and tone

- **All documentation is in English**: Markdown files, code comments, commit messages, PR descriptions, and log and error strings.
- Write plain, precise engineering English. Lead with the fact, then the reason. No marketing words ("blazing", "ultimate"), and no emoji.
- Put identifiers, paths, flags, syscalls and config keys in backticks.
- Give numbers with units and conditions: `943.7 Mbit/s, 4 streams, MTU 1500, Linux 7.1.6`.

### 2.2 Diagrams: use mermaid

Every design document explains structure and flow with mermaid diagrams, not ASCII art or images.

| Explaining | Diagram |
|---|---|
| components and dependencies | `flowchart` (arrows point at what is depended on) |
| a handshake, request or failover sequence | `sequenceDiagram` |
| connection or session lifecycle | `stateDiagram-v2` |
| wire layout of a frame | `packet-beta` where supported, else a table |
| on-disk or config structure | `classDiagram` or a table |

Rules:

- Quote labels that contain punctuation: `A["recv() + decrypt"]`. Use `<br/>` for line breaks. Write `<` and `>` as `#lt;` / `#gt;` inside labels.
- One idea per diagram, at most about 15 nodes. Split larger diagrams.
- Every diagram is followed by text that states what matters. A diagram never replaces the sentence.
- A diagram must match the code. When the code changes, update the diagram in the same change.

### 2.3 Which document owns what

```mermaid
flowchart LR
    Q{"What changed?"}
    Q -->|"overall design, module boundaries,<br/>config model, exits, landings"| A["kerlico/kerlico<br/>docs/architecture.md"]
    Q -->|"a data-plane technique,<br/>pitfall or benchmark"| O["kerlico/kerlico<br/>docs/optimization.md"]
    Q -->|"one protocol's wire format,<br/>state machine, data plane"| D["kerlico/&lt;name&gt;<br/>docs/design.md"]
    Q -->|"a cross-repo decision<br/>with alternatives"| R["kerlico/kerlico<br/>docs/adr/NNNN-title.md"]
    Q -->|"multi-step work<br/>not done yet"| P["docs/plans/<br/>YYYY-MM-DD-title.md"]
```

- One fact lives in one place. Link to it instead of copying it.
- A design change updates its document in the same commit as the code. There is no separate "architecture notes" file.
- Found a new effective optimization, low-level technique or anti-pattern? Add it to `docs/optimization.md` in the same change, as a numbered item.

### 2.4 Protocol design document (`docs/design.md`)

Every protocol repository has one, with these sections in this order:

1. **Scope**: the supported combinations, config aliases, and inbound / landing roles. Also list what is deliberately not supported.
2. **Interoperability**: the reference implementation and version this is byte-compatible with, and how that was checked.
3. **Architecture**: the source files and their roles (a table), plus one `flowchart`.
4. **Wire format**: the frames and fields, with a table or `packet-beta` diagram.
5. **Handshake and session lifecycle**: a `sequenceDiagram`, plus a `stateDiagram-v2` where there is state.
6. **Data plane**: buffers, threading and the I/O backends (epoll / kqueue / io_uring), with a `flowchart`.
7. **Configuration**: every `settings` key for the inbound and the landing, with its type, default and alias.
8. **Security notes**: authentication, replay protection, fallback behavior, and what must never be logged.
9. **Testing**: what each test executable covers.
10. **Performance**: measured results with their conditions, or a link to `docs/optimization.md`.

### 2.5 Plans (`docs/plans/`)

- Name files `YYYY-MM-DD-short-title.md`. Write one when work spans more than one change or more than one repository.
- Use the template below. Keep `Status` current: `proposed`, `in progress`, `done` or `dropped`. A plan that is `done` stays in the repository as history, and its last section says where the result lives.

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

### 2.6 Architecture decision records (`docs/adr/`, main repository)

Name files `NNNN-short-title.md`. Each record has Context, Decision, Alternatives considered and Consequences. Records are never edited after acceptance; a later record supersedes them.

## 3. Code

- Use C++20 and CMake 3.22 or newer. The Kerlico entry points declare 3.21, but a clean build configures the vendored BoringSSL, which requires 3.22. The compile flags come from `sdk/cmake/KerlicoDefaults.cmake` (`-Wall -Wextra`, asserts enabled in Debug and Release).
- Include headers root-relative: `#include "kerlico/outbound/outbound.hpp"` for the SDK, `#include "foo.hpp"` for the repository's own `src/`.
- Rules from `docs/architecture.md` that every repository keeps:
  - Protocol inbounds only authenticate and hand off a flow; only `kerlico-outbound` dials.
  - Routing rules belong to nodes; there is no global routing table.
  - Landings fail over in order and never load-balance.
  - Landing credentials never appear in logs, the API or error messages.
- Tests are plain `assert` executables registered with `kerlico_add_test()`. A bug fix comes with a test that fails without it.

## 4. Git and releases

- Commit messages: Conventional Commits in English (`feat(vless): …`, `fix(outbound): …`, `docs: …`). The subject is at most 72 characters and the body explains why.
- Work on a branch and merge to `main` through a PR. The main repository's submodule bumps are their own commits: `chore(protocols): bump vless to <short-sha>`.
- Tags are `vMAJOR.MINOR.PATCH` and are versioned per repository. The main repository's release notes list the protocol commit each submodule points at.
- Set the main version once in `sdk/cmake/KerlicoVersion.cmake`. Standalone release builds pass `-DKERLICO_SERVER_VERSION=MAJOR.MINOR.PATCH` without the tag prefix. Check each binary's `--version` output against its tag and expected modules.
- Never commit secrets, machine inventories, `.env` files or build outputs.
