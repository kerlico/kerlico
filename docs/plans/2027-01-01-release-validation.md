# Server and protocol release verification

- Status: in progress
- Owner: Kerlico maintainers
- Repositories: kerlico/kerlico, kerlico/anytls, kerlico/hysteria2, kerlico/mieru, kerlico/nitrogen, kerlico/openvpn, kerlico/shadowsocks, kerlico/socks, kerlico/vless, kerlico/wireguard

## Goal

Ship two reviewed releases of the server and all nine modules. Each release must have a reproducible source revision, a matching executable for each Linux architecture and a verified example configuration.

## Context

The [module split](2027-01-01-bilingual-docs-and-modules.md) affects both standalone builds and the assembled server. A protocol repository can advance independently of the SDK. A release needs exact module revisions and version checks for every binary.

## Design

```mermaid
flowchart TB
    SDK["Review and test SDK"] --> Modules["Review and test standalone servers"]
    Modules --> Pins["Pin merged module commits"]
    Pins --> Integration["Test the assembled server and all examples"]
    Integration --> Publish["Publish binaries and SHA-256 checksums"]
    Publish --> Download["Verify Linux downloads on both architectures"]
    Download --> Review["Review the released code and test results"]
```

A release uses only merged commit IDs. Keep the protocol pins in a separate commit and list them in the release notes. Rebuild changed targets before publishing. Verify each release on both architectures before relying on it as the next baseline.

## Steps

- [x] Review the management API, configuration, routing and protocol lifetimes. Exercise full and single-module targets against one SDK.
- [x] Publish the first set of tags and verify the downloads.
- [ ] Review the first release, improve remaining ownership and failure paths, and repeat the tests.
- [ ] Publish and verify the second set of tags.

## Verification

From the main checkout, run the [standalone builds](../../AGENTS.md#verification) and the commands below. Set each module version to its intended tag without the leading `v` when building release assets.

```bash
python3 scripts/check_docs.py --workspace ..
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_BUILD_MODULE_SERVERS=ON
cmake --build build --parallel 4
ctest --test-dir build --output-on-failure --no-tests=error
```

On Linux, check out the published main tag and its submodules. Run `bash scripts/check_release.sh "$(git describe --tags --exact-match)"`. All checksums, versions, module lists and example configurations must match. The [workflow](../../.github/workflows/release-smoke.yml) runs these checks on x86-64 and ARM64.

## Outcome

[Kerlico v2.13.0](https://github.com/kerlico/kerlico/releases/tag/v2.13.0) and the nine protocol releases passed [native Linux checks](https://github.com/kerlico/kerlico/actions/runs/53038046652) on x86-64 and ARM64. The workflow checked 20 binaries and ran 36 example configurations. The macOS arm64 Release build passed 67 tests with the additional single-module targets and 39 across independent builds. The C++ builds with AddressSanitizer and UndefinedBehaviorSanitizer, and separately ThreadSanitizer, each passed 49 tests.

See [published releases](https://github.com/kerlico/kerlico/releases) for the final revisions, test results and asset checksums.
