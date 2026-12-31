# 0003. Bilingual documentation in each repository

[English](0003-bilingual-documentation.md) · [简体中文](../zh/adr/0003-bilingual-documentation.md)

- Status: accepted
- Date: 2027-01-01

## Context

Each Kerlico protocol can be checked out, built and released independently. A reader using a pinned version needs the same configuration details, limitations and diagrams in English and Simplified Chinese.

## Decision

Keep both editions with the code they describe. Use `README.md` and `docs/<path>` as the canonical English pages. Pair them with `README.zh-CN.md` and `docs/zh/<path>`. Synchronize durable pages in the same change. Keep plans, agent instructions and code comments in English.

```mermaid
flowchart TB
    Change["Module change"] --> Design["docs/design.md"]
    Design --> Mirror["docs/zh/design.md"]
    Design & Mirror --> Check["Check both editions"]
    Check --> Release["Protocol revision"]
    Release --> Pin["Main repository submodule pointer"]
```

A protocol revision carries both editions. Updating its submodule pointer selects them together with the implementation.

## Alternatives considered

A central translation repository would require a second version map for every protocol release. Interleaving two languages in one file would duplicate headings, lengthen diagrams and make release-specific links harder to scan.

## Consequences

Reviewers compare technical meaning and rendered diagrams. The main repository's `scripts/check_docs.py` checks pairing, internal links, examples and structure across sibling checkouts. Accepted records retain their original wording. The documentation index distinguishes those decisions from current implementation guidance.
