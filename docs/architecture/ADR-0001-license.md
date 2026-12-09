# ADR-0001 — Hybrid licensing of SignPort

Status: Accepted (final). The strategy was approved on 26/11/2026 (SPEC 2.1, §22.1). The formal grants and the scope of every path were consolidated on 09/12/2026 by maintainer decisions D-R01, D-R02, D-R03, D-R10 and D-R11. This record is the maintainer's decision. **It is not a legal opinion, and no professional legal review has taken place** (see "Legal review").

## Context

SignPort is a monorepo with a server core (Hub, Engine), clients installed on user machines (Desktop, Extension), reusable libraries and contracts (SDKs, Protocol) and documentation. The core needs reciprocity for improvements, including when it is offered as a network service. Applications that integrate through the REST API, SDKs or protocol must stay free to use any license. SPEC §22.1 recorded the strategy, and SPEC §23 (L01–L12) listed what had to be formalized before the first public distribution. Root documents and repository configuration had no scope rule until D-R11.

## Decision

1. **Hybrid model** (strategy of 26/11/2026, SPEC §22.1). The core is AGPL-3.0-or-later, the clients are GPL-3.0-or-later, the libraries and contracts are Apache-2.0, and the documentation is CC-BY-4.0. It replaces the earlier proposal of a uniform Apache-2.0 license.
2. **Rights holder (D-R01, 09/12/2026).** The holder is the natural person Lucas Azevedo, who confirmed that he holds the rights to his original contributions. The notice is `Copyright (c) 2026 Lucas Azevedo` in `LICENSE`, `NOTICE` and `REUSE.toml`. This is the holder's own declaration.
3. **Formal grants (D-R02, 09/12/2026).** The holder grants the licenses below for the original material he holds the rights to, recorded in `LICENSE`, `NOTICE` and `REUSE.toml`. No component was relicensed.
4. **Official texts (D-R03, 09/12/2026).** `LICENSES/` holds the unmodified official texts, including `CC0-1.0.txt` (added 09/12/2026 for `NOTICE`). `LICENSES/AGPL-3.0-or-later.txt` was replaced with the verbatim GNU text. SHA-256 values are recorded in `docs/release-gates.md`.
5. **Scope by path** (component scopes D-R02; root files and configuration D-R11, 09/12/2026):

| Scope | SPDX |
|---|---|
| `apps/engine/`, `apps/hub/`, `providers/birdid/`, `infrastructure/`, `tools/`, shared core integration and conformance tests under `tests/`, `.github/workflows/`, `.env.example`, and build, validation and operational automation that belongs to the core | AGPL-3.0-or-later |
| `apps/desktop/`, `apps/extension/` | GPL-3.0-or-later |
| `packages/protocol/`, `packages/sdk-js/`, `packages/sdk-php/`, general repository configuration under `.github/` (not `.github/workflows/`), original general-purpose configuration under `.claude/`, `.editorconfig`, `.gitignore` | Apache-2.0 |
| Original documentation prose, diagrams and evidence under `docs/`, plus the root documents `README.md`, `README.pt-BR.md`, `SPEC.md`, `ROADMAP.md`, `CHANGELOG.md`, `AGENTS.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `GOVERNANCE.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `THIRD_PARTY_NOTICES.md` and `BRAND.md` | CC-BY-4.0. Independent code examples in `docs/` are Apache-2.0 only when the file explicitly says so |
| `LICENSES/*`, `LICENSE`, `packages/protocol/LICENSE` | Official license texts and the license index. They keep their own terms |
| `NOTICE` | Formal copyright declaration. Only its original project-authored text is CC0-1.0 (maintainer decision of 09/12/2026). The dedication does not extend to the components, the licenses it names, third-party material or trademarks |
| Third-party material: dependencies, normative artifacts, adopted templates | Its original terms. Never relicensed |

`CODE_OF_CONDUCT.md` was inspected under D-R11: it is an original two-line draft with no upstream template, attribution or license, so it is classified as original root documentation. `THIRD_PARTY_NOTICES.md` is original project prose that lists third-party components; it quotes no third-party notice text, and the components keep their own licenses. Component `README`/`AGENTS` files follow the license of the component path they are in. Lockfiles and synthetic fixtures are original material generated for their component and follow its license.

6. **Contributions.** Developer Certificate of Origin 1.1 (`git commit -s`), with no CLA and no copyright assignment. Contributors keep their copyright, and a contribution is licensed under the license of the path it changes. A CLA requires a separate decision.
7. **SPDX and REUSE.** An `SPDX-License-Identifier` header in a file is authoritative for that file. `REUSE.toml` (REUSE Specification 3.3) maps every other path to the matrix above, with `precedence = "closest"` and paths that do not overlap. New third-party files need their own annotation. The validation result is recorded in `docs/release-gates.md`.
8. **Third-party material.** Licenses, copyright and attribution notices are preserved (`THIRD_PARTY_NOTICES.md`). Copyleft code is never copied into the Apache-2.0 SDKs or Protocol. SDKs and Protocol do not import the copyleft core.
9. **Brand.** The license grants do not license the SignPort name, slogan or any logo. Use of the name is governed separately by `BRAND.md` (D-R09), which does not restrict any right the licenses grant.

## Distribution obligations

- **AGPL §13.** An operator who modifies the Hub or Engine and lets users interact with it remotely must offer those users the corresponding source of the running version. The Hub and Engine must expose a configurable source link (SPEC §22.1).
- **GPL/AGPL binaries.** Distribution of Desktop and Extension builds, images and installers must come with corresponding source, including the build and installation scripts, or a valid written offer.
- **Apache-2.0.** Keep the license, `NOTICE` and modification notices.
- **CC-BY-4.0.** Give attribution and indicate changes.
- **Per artifact.** Before any artifact is distributed: an SBOM, a license map and a record of the corresponding source (`docs/release-gates.md` section B). v0.1.0 distributes source only.

## Alternatives

- **Uniform Apache-2.0** (SPEC v2.0). Rejected: it gives no reciprocity on core improvements offered as SaaS.
- **AGPL for everything.** Rejected: it would deter integrations and SDK use in proprietary applications.
- **Leaving root files and configuration unclassified.** Rejected by D-R11: L03 and REUSE coverage both need an explicit scope.
- **A CLA or copyright assignment.** Not adopted. DCO is enough for the current founder-led model.

## Legal review (D-R10)

- **No professional legal review has taken place.** On 09/12/2026 the maintainer explicitly deferred it for the **source-only v0.1.0 pre-release** (decision D-R10).
- The deferral is not a legal opinion, not a trademark clearance and not a statement that a review was done.
- A professional legal review remains required before the first distribution of binary artifacts or packages, before any commercial distribution, and before production use (SPEC §23 L12; `docs/release-gates.md` sections B and C). It should cover patents, redistribution obligations, combined works, third-party rights and liability.

## Accepted residual risks (source-only v0.1.0)

- **D-R10:** professional legal review deferred, as above.
- **D-R13:** dependency publisher provenance (PyPI attestations; npm provenance for every transitive package) is not independently verified. Lockfile integrity remains mandatory (`docs/release-gates.md`).
- Brand: L09 is open. A materially similar name is in use (`docs/brand/L09-preliminary-search.md`), and this ADR does not decide the name.

## Consequences

The scope of every original path is defined, and licensing metadata can be validated mechanically with REUSE. Contributors know which license applies to a change from its path. Commercial integration through the API, SDKs and Protocol stays open, and modified hosted cores owe source to their users. Each future artifact has to be checked separately before distribution.

## Validation evidence

`LICENSE`, `NOTICE`, `REUSE.toml`, `LICENSES/` hashes, the REUSE lint result and the publication gates are in `docs/release-gates.md` (audit of 09/12/2026).
