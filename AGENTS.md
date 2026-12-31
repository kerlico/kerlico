# kerlico/kerlico

Kerlico is a C++20 multi-protocol proxy server. This repository builds `kerlico-server` and owns the shared SDK, integration tests, system design and protocol submodule revisions.

**Never read or use the `old` branch.** Both `archive/rust` (Rust implementation) and `archive/unsupported-combinations` (earlier protocol combinations) are frozen.

## Read first

Read [docs/standards.md](docs/standards.md) before any change. It governs all Kerlico repositories and takes precedence over local instructions. Use the [documentation index](docs/README.md) to find the relevant pages.

| Task | Read |
| --- | --- |
| Module boundaries, configuration, exits, landings, DNS, gRPC, links or MP-BGP | [Architecture](docs/architecture.md) |
| Data plane or protocol hot paths | [Optimization guide](docs/optimization.md) |
| Protocol changes | `AGENTS.md` and `docs/design.md` in the standalone protocol repository. See `protocols/<name>/` for the pinned revision. |
| Cross-repository decisions or ongoing work | [Architecture decisions](docs/adr/) and [plan index](docs/plans/README.md) |

## Mandatory skills

Apply both skills to all prose, including Markdown, code and test comments, docstrings, prompts, diagnostics and CLI text.

- Use `dsh-prose-standard` to preserve requirements, ownership, preconditions and failure cases.
- Use `dsh-trim-cot-leakage` to remove drafting notes, review exchanges and references readers cannot verify.

Before writing, editing, reviewing or auditing prose, check for both skills in `.agents/skills/` or the active skill registry. If both are available, skip installation. Otherwise, install them automatically from the repository root.

1. If `skills-lock.json` exists, run `npx -y skills install`.
2. If there is no lockfile or either skill is still missing, run `npx -y skills add deepseek-ai/deepseek-harness -p --skill dsh-prose-standard dsh-trim-cot-leakage -y`.

Verify availability, then load and apply both skills for every prose task.

## Module boundaries

- `sdk/kerlico/{core,dns,outbound,ip_stack}` provides the shared framework. Keep one implementation per behavior. Proxy inbounds only authenticate and hand off flows. Only `sdk/kerlico/outbound` dials.
- `sdk/kerlico/module` defines `ProtocolModule` and `ModuleRegistry`. The SDK must never name a protocol. Register each module through `kerlico::modules::<name>()` and `kerlico_add_protocol()`.
- `sdk/kerlico/server` owns configuration, the gRPC API and the protocol-agnostic `Server`. Proxy routing rules belong to nodes and resolve to `OutboundChoice`. There is no global proxy routing table.
- Landing policies fail over in order across named endpoints. Never load-balance. Check each node's `landingAccess` at startup and never silently fall back after a rejection. Keep landing credentials out of logs, API responses and errors.
- `sdk/kerlico/bgp` owns MP-BGP and IP routing. Peer-link modules carry IP packets and opaque BGP bytes.
- `sdk/cmake/` owns the shared build helpers. Keep protocol copies of `KerlicoSdk.cmake` byte-identical. Use `sdk/third_party/boringssl` for TLS and cryptography.
- `tests/` covers the assembled server. **Never edit files under `protocols/<name>/` here.** Merge any required SDK changes first, then merge the protocol PR in its own repository. Update the submodule pointer in a separate commit.

## Working conventions

- Treat English as canonical. Mirror `README.md` in `README.zh-CN.md` and long-lived `docs/` pages under `docs/zh/` at the same relative path. Update both editions and their Mermaid diagrams in the same change.
- Read and search English sources by default. Access Chinese mirrors only when synchronizing or explicitly working on them. Keep `docs/plans/`, agent instructions, comments, diagnostics, logs, PR descriptions and commits in English.
- Separate parsing, state and I/O where their lifetimes differ. Document ownership, concurrency and failure behavior where the code alone cannot express them.
- Update [architecture](docs/architecture.md) with design changes and [optimization](docs/optimization.md) with new data-plane techniques, pitfalls or benchmarks in the same commit. Keep protocol details in the protocol's design document.
- For work spanning multiple changes or repositories, use the [plan template](docs/standards.md#25-plans-docsplans). Keep status current and retain completed plans as history. Record cross-repository decisions in `docs/adr/`. Supersede accepted records with a new ADR.
- Use a branch and a PR into `main`. Follow Conventional Commits with a subject of at most 72 characters. Never commit secrets, machine inventories, `.env` files or build outputs.
- Cover each bug fix with a regression test that fails without it. Register assertion-based tests with `kerlico_add_test()`.

## Verification

Check bilingual documentation with `python3 scripts/check_docs.py`. Add `--workspace ..` to check sibling repositories too.

Run from the repository root with CMake 3.22 or newer. If using the local CMake bundle on this machine, run `export PATH=/tmp/kerlico-cmake/cmake/data/bin:$PATH` first.

```bash
git submodule update --init --recursive
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-server --version
```

For any `sdk/` change, also build and test every protocol standalone against this checkout.

```bash
(
  set -e
  for src in protocols/*; do
    name=${src##*/}
    cmake -S "$src" -B "build-$name" -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD"
    cmake --build "build-$name" -j8
    ctest --test-dir "build-$name" --output-on-failure --no-tests=error
    "./build-$name/kerlico-$name-server" -t -c "$src/examples/config.json"
  done
)
```
