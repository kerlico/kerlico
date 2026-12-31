# Agent instructions across Kerlico repositories

- Status: done
- Owner: Kerlico maintainers
- Repositories: kerlico/kerlico, kerlico/anytls, kerlico/hysteria2, kerlico/mieru, kerlico/nitrogen, kerlico/openvpn, kerlico/shadowsocks, kerlico/socks, kerlico/vless, kerlico/wireguard

## Goal

Make the two required writing skills and the relevant build and test commands available from each repository's root `AGENTS.md`.

## Context

Each protocol builds independently. An agent working in a standalone checkout needs the protocol's own rules and a link to the [organization standard](../standards.md).

## Design

```mermaid
flowchart TD
    Main["kerlico/kerlico AGENTS.md"] --> Standard["docs/standards.md"]
    Protocol["Protocol AGENTS.md"] --> Standard
    Protocol --> Design["Protocol docs/design.md"]
    Main --> Skills["dsh-prose-standard and dsh-trim-cot-leakage"]
    Protocol --> Skills
```

The main repository owns the shared rules. Each guide identifies its own entry points and includes the same skill installation and review instructions.

## Steps

- [x] Check the main guide against the SDK layout and submodule workflow.
- [x] Check each protocol guide against its design, module entry point and standalone CMake target.
- [x] Compare the skill sections and check links, shell syntax and whitespace in all ten guides.

## Verification

Run from the directory containing the ten checkouts.

```bash
for repo in kerlico anytls hysteria2 mieru nitrogen openvpn shadowsocks socks vless wireguard; do
  git -C "$repo" diff --check || exit 1
  sed -n '/^## Mandatory skills$/,/^## /p' "$repo/AGENTS.md" | shasum
  awk '/^```bash$/ { code=1; next } /^```$/ { code=0 } code' "$repo/AGENTS.md" | bash -n || exit 1
done
```

All ten hashes must match.

## Outcome

The [main guide](../../AGENTS.md) and all nine protocol guides contain identical skill requirements. Each protocol guide names its own module, standalone binary and example configuration. The checks passed for all ten checkouts. The submodule revisions remain unchanged.
