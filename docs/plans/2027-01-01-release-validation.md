# Server and protocol release verification

- Status: done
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
- [x] Review the first release, improve remaining ownership and failure paths, and repeat the tests.
- [x] Publish and verify the second set of tags.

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

The server release notes identify the SDK tree, every pinned protocol commit and the checksums for both Linux executables. Each protocol release also identifies its SDK revision.

| Repository | First release | Second release |
| --- | --- | --- |
| `kerlico/kerlico` | [v2.13.0](https://github.com/kerlico/kerlico/releases/tag/v2.13.0) | [v2.13.1](https://github.com/kerlico/kerlico/releases/tag/v2.13.1) |
| `kerlico/socks` | [v1.1.1](https://github.com/kerlico/socks/releases/tag/v1.1.1) | [v1.1.2](https://github.com/kerlico/socks/releases/tag/v1.1.2) |
| `kerlico/shadowsocks` | [v1.1.2](https://github.com/kerlico/shadowsocks/releases/tag/v1.1.2) | [v1.1.3](https://github.com/kerlico/shadowsocks/releases/tag/v1.1.3) |
| `kerlico/anytls` | [v1.1.1](https://github.com/kerlico/anytls/releases/tag/v1.1.1) | [v1.1.2](https://github.com/kerlico/anytls/releases/tag/v1.1.2) |
| `kerlico/mieru` | [v2.1.1](https://github.com/kerlico/mieru/releases/tag/v2.1.1) | [v2.1.2](https://github.com/kerlico/mieru/releases/tag/v2.1.2) |
| `kerlico/hysteria2` | [v1.1.1](https://github.com/kerlico/hysteria2/releases/tag/v1.1.1) | [v1.1.2](https://github.com/kerlico/hysteria2/releases/tag/v1.1.2) |
| `kerlico/vless` | [v2.1.1](https://github.com/kerlico/vless/releases/tag/v2.1.1) | [v2.1.2](https://github.com/kerlico/vless/releases/tag/v2.1.2) |
| `kerlico/wireguard` | [v1.1.1](https://github.com/kerlico/wireguard/releases/tag/v1.1.1) | [v1.1.2](https://github.com/kerlico/wireguard/releases/tag/v1.1.2) |
| `kerlico/openvpn` | [v1.1.1](https://github.com/kerlico/openvpn/releases/tag/v1.1.1) | [v1.1.2](https://github.com/kerlico/openvpn/releases/tag/v1.1.2) |
| `kerlico/nitrogen` | [v2.0.1](https://github.com/kerlico/nitrogen/releases/tag/v2.0.1) | [v2.0.2](https://github.com/kerlico/nitrogen/releases/tag/v2.0.2) |

Native [v2.13.0](https://github.com/kerlico/kerlico/actions/runs/53038046652) and [v2.13.1](https://github.com/kerlico/kerlico/actions/runs/53042683417) checks downloaded and ran all ten servers on Linux x86-64 and ARM64. Each run verified 20 checksums and version strings and performed 36 configuration checks.

| macOS arm64 verification | v2.13.0 | v2.13.1 |
| --- | ---: | ---: |
| Release with the pinned modules | 49/49 | 49/49 |
| Release with nine additional single-module binaries | 67/67 | 67/67 |
| Independent standalone builds | 39/39 | 39/39 |
| C++ AddressSanitizer and UndefinedBehaviorSanitizer | 49/49 | 49/49 |
| C++ ThreadSanitizer | 49/49 | 49/49 |

The first release separated SDK responsibilities and module lifetimes. Its regressions cover policy selection, route deletion, DNS cache lifetimes and management callbacks. The second release covers forwarding after resolver failures, late resets after connection retirement, descriptor ownership, dual-stack lease capacity and worker startup rollback. The [architecture](../architecture.md) and [protocol designs](../README.md#protocol-designs) describe the resulting behavior.

The v2.13.1 review also compiled 114 project headers in isolation and ran all 67 test invocations under macOS `leaks --atExit`. The tool reported zero leaks, subject to its process inspection restrictions.
