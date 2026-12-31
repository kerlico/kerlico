# Bilingual documentation and module boundaries

- Status: done
- Owner: Kerlico maintainers
- Repositories: kerlico/kerlico, kerlico/anytls, kerlico/hysteria2, kerlico/mieru, kerlico/nitrogen, kerlico/openvpn, kerlico/shadowsocks, kerlico/socks, kerlico/vless, kerlico/wireguard

## Goal

Maintain English and Simplified Chinese editions of the public documentation. Separate independent responsibilities in the SDK and the nine protocol repositories without changing their public entry points.

## Context

The [repository standard](../standards.md) governs each independent checkout. Readers need matching configuration details, operational limits, diagrams and runnable examples in both languages. Several translation units combine parsing, connection lifetime and I/O. These responsibilities need explicit owners and independently testable behavior.

## Design

```mermaid
flowchart LR
    Docs["English source"] --> Mirror["Chinese edition"]
    Mirror --> Review["Links, commands and diagrams"]
    Review --> SDK["Shared SDK"]
    Review --> Modules["Standalone modules"]
    SDK --> Tests["Standalone and integration tests"]
    Modules --> Tests
```

Verify the documentation before changing source boundaries. Keep protocol-specific parsing in each module and shared services in the SDK. Use a separate assembly for integration tests with unpublished protocol changes.

## Steps

- [x] Align the ten guides and the shared standard. Check every public English page against its Chinese counterpart.
- [x] Verify Markdown links, examples, diagrams and documented roles.
- [x] Separate SDK responsibilities and clarify ownership and lifetime in comments.
- [x] Split protocol implementations at domain boundaries and update the affected designs in both languages.
- [x] Add regression coverage for any fixes. Test the assembled server and all standalone targets.

## Verification

From the main checkout, verify each sibling repository and the pinned integration build.

```bash
python3 scripts/check_docs.py --workspace ..
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-server --version
```

Run the standalone commands in every protocol's `AGENTS.md` against this SDK. Check the example configuration with each binary and confirm that only its own module is registered. Run the [main guide's standalone loop](../../AGENTS.md#verification) for the pinned revisions.

To test the working protocol sources without changing any submodule, run these commands from the main checkout. Each protocol must have a sibling checkout named after its submodule.

```bash
(
  set -e
  tree=$(mktemp -d)
  mkdir "$tree/protocols"
  for name in CMakeLists.txt sdk tests; do
    ln -s "$PWD/$name" "$tree/$name"
  done
  for src in protocols/*; do
    name=${src##*/}
    ln -s "$PWD/../$name" "$tree/protocols/$name"
  done
  cmake -S "$tree" -B "$tree/build" -DCMAKE_BUILD_TYPE=Release
  cmake --build "$tree/build" -j8
  ctest --test-dir "$tree/build" --output-on-failure --no-tests=error
  "$tree/build/kerlico-server" --version
  for config in "$tree"/protocols/*/examples/config.json; do
    "$tree/build/kerlico-server" -t -c "$config"
  done
)
```

The assembled server must list all nine modules. All tests must pass and each configuration must produce `config ok`.

## Outcome

The [documentation index](../README.md) links the English and [Simplified Chinese](../zh/README.md) editions. The [documentation checker](../../scripts/check_docs.py) verified 26 page pairs across ten repositories. All 124 Mermaid blocks in the reviewed pages and the two work plans rendered to SVG.

The [architecture](../architecture.md) and protocol designs map the new source boundaries. The SDK separates configuration parsing, BGP, outbound routing and statistics, peer coordination, DNS and IP packet handling. Each protocol keeps its existing module entry point. Regression tests cover landing policy validation, failed route deletion and retry, DNS TTL propagation and upstream exceptions, shared counters and short mieru UDP domain frames.

| macOS arm64 Release build | Pinned protocols | Working protocols |
| --- | ---: | ---: |
| Full server, SDK and protocol tests | 49/49 | 49/49 |
| Standalone tests across nine builds | 39/39 | 39/39 |
| Full server configuration checks | 10/10 | 10/10 |
| Standalone example configurations | 9/9 | 9/9 |

All 48 new private headers compiled in isolation. All 116 project implementation files compiled to Linux objects for both x86-64 and AArch64. Linux linking, third-party builds and runtime tests were outside that check.

The table records the final full runs. Earlier runs exposed timing assumptions in the Shadowsocks and Nitrogen rejection tests. Both tests now account for an early close and passed three consecutive runs each. The pinned Shadowsocks revision still contains its original test.

The working OpenVPN build failed the `torn_down` assertion twice outside the full integration runs. Both builds subsequently passed 20 consecutive runs each with the timeout and assertion unchanged. The cause remains unresolved. To repeat the comparison after the standalone builds, run the following commands from the main checkout.

```bash
ctest --test-dir build-openvpn -R '^openvpn_inbound$' --repeat until-fail:20 --output-on-failure
ctest --test-dir ../openvpn/build -R '^openvpn_inbound$' --repeat until-fail:20 --output-on-failure
```
