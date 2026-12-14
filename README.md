# SignPort

**One port. Any certificate.**

Open-source, self-hosted digital signature infrastructure for developers.

[Português (Brasil)](README.pt-BR.md) · [Specification](SPEC.md) · [Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

> **Pre-alpha — [v0.1.0](https://github.com/lucasmazevedo/signport/releases/tag/v0.1.0) (Protocol Foundation & Engine Cryptographic Core) is published as a source-only pre-release.** The protocol contracts (P0) and the private signing Engine (P1) are implemented and tested. The end-user platform — Hub, Desktop agent, browser extension, SDKs and installers — is planned, not built. Nothing here is production-ready, homologated by ITI or a claim of universal certificate compatibility; the slogan expresses the project's goal.

## Why SignPort?

Integrating digital signatures into web applications often requires proprietary signing engines, native certificate middleware, separate cloud integrations and complex PDF/CMS handling. SignPort aims to provide a common API and extensible certificate adapters, keeping documents under the operator's control and avoiding software-imposed per-signature fees.

The name combines **Sign** and **Port**, reflecting a gateway to digital signatures and the Ports & Adapters architectural pattern.

## What works today (P0 + P1)

- **Protocol contracts:** OpenAPI 3.1 and JSON Schema 2020-12 for the Engine API, Native Messaging protocol 1 and local authorization, with a canonical error taxonomy and synthetic fixtures ([packages/protocol](packages/protocol/)).
- **Engine private HTTP API:** the 12 canonical routes (ADR-0014) with service-token authentication, HTTPS in production, contract validation and persistent idempotency ([apps/engine](apps/engine/)).
- **External signing:** preparation and completion of PAdES signatures where the private key stays with an external signer. CMS signed attributes are frozen at preparation; the document hash, the ByteRange digest and the signed-attributes digest are kept distinct, and only the latter is signed.
- **Raw RSA signature verification** before CMS assembly (no double hashing), and incremental PAdES signing that preserves earlier signatures.
- **Validation** of certificates and signed PDFs with separated dimensions and strict revocation; post-signature modifications are detected.
- **Durable, authenticated and encrypted persistence** with crash recovery, idempotency and crash-safe artifact delivery.
- **ICP-Brasil AD-RB 1.3** signature generation and normative validation within the implemented scope (no timestamping, LTV or A3 yet).
- **Interoperability sample:** two synthetic PDFs signed with a real ICP-Brasil A1 certificate were approved by OpenSSL, the Engine and ITI VALIDAR (sample evidence, not institutional homologation).
- **Process isolation and resource containment:** each untrusted operation runs in a single-use worker with CPU, memory and deadline limits (containment, not a sandbox).

## Planned capabilities

- Authorization Foundation (P1.5, next): installation identity, JWS authorization issuance and single-use consumption in the Hub.
- Desktop agent for local A1 certificates, A3 USB tokens and smart cards (Windows first).
- Browser extension (Chrome/Edge, Native Messaging) and JavaScript SDK.
- Complete Hub: tenants, documents, workflow, audit, batch and multiple signatures, REST API.
- Optional Bird ID cloud certificate provider, subject to provider terms.
- PHP SDK, distribution and self-hosted production deployment (Compose, installer, signed artifacts, SBOM).

## Architecture

```mermaid
flowchart TD
    Client[External applications] -->|REST API / SDKs| Hub[SignPort Hub — planned]
    Hub <-->|Private API| Engine[SignPort Engine — implemented]
    Hub <-->|Browser workflow| Ext[SignPort Extension — planned]
    Ext <-->|Native Messaging| Host[SignPort Desktop — planned]
    Host --> Local[A1 / A3 certificates]
    Hub <-->|Optional REST adapter| Cloud[Bird ID — planned]
    Hub --> Storage[Private storage / PostgreSQL / Valkey]
    Protocol[Protocol contracts — implemented] -.-> Hub
    Protocol -.-> Engine
    Protocol -.-> Host
```

The diagram shows the intended complete architecture. Implemented in v0.1.0: Protocol and Engine. Everything else is planned.

| Component | Technology | Status | License strategy |
|---|---|---|---|
| [Hub](apps/hub/) | Laravel, React, Inertia | Planned (P1.5, P5) | AGPL-3.0-or-later |
| [Engine](apps/engine/) | Python, FastAPI, pyHanko | Implemented (P1) | AGPL-3.0-or-later |
| [Desktop](apps/desktop/) | C#, .NET, CNG, PKCS#11 | Planned (P2) | GPL-3.0-or-later |
| [Extension](apps/extension/) | TypeScript, WXT, Manifest V3 | Planned (P3) | GPL-3.0-or-later |
| [JS SDK](packages/sdk-js/) / [PHP SDK](packages/sdk-php/) | TypeScript / PHP | Planned (P4, P7) | Apache-2.0 |
| [Protocol](packages/protocol/) | OpenAPI, JSON Schema | Implemented (P0) | Apache-2.0 |
| [Bird ID adapter](providers/birdid/) | PHP, OAuth2, REST | Planned (P6) | AGPL-3.0-or-later |
| [Documentation](docs/) | Markdown, VitePress (planned) | In progress | CC-BY-4.0 |

## Getting started

There is no end-user installation yet. Developers can run the contract checks and the Engine test suite (and the Engine HTTP API in an isolated development environment):

```bash
# Protocol contracts (Node.js >= 22.12, pnpm pinned in packageManager)
cd packages/protocol && pnpm install --frozen-lockfile && pnpm run check

# Engine (uv 0.13.10, managed Python 3.13.18, locked dependencies)
cd apps/engine && uv sync --locked && SIGNPORT_REQUIRE_OPENSSL=1 uv run --locked pytest -ra
```

See [apps/engine/README.md](apps/engine/README.md) for the development HTTP API and the production prerequisites (Linux, process isolation, TLS or a trusted reverse proxy, separate Engine and Hub users, deployment-level resource limits and supervision). Read [SPEC.md](SPEC.md) (v2.3.2), [AGENTS.md](AGENTS.md) and [ROADMAP.md](ROADMAP.md), the canonical implementation order. Release notes draft: [docs/releases/v0.1.0.md](docs/releases/v0.1.0.md); [CHANGELOG.md](CHANGELOG.md); [release gates](docs/release-gates.md).

## Security and independence

Private keys remain with the local certificate provider or cloud HSM, and PINs are not sent to the backend: the Engine only receives a raw signature over the signed-attributes digest and verifies it before assembly. Signing must require explicit authorization bound to the document and certificate; that authorization layer (P1.5) is not built yet. These are design requirements, not independently audited guarantees. No mandatory central service or telemetry is planned. External certificates, cloud APIs and infrastructure may incur costs.

## Governance and licensing

Founded and initially maintained by Lucas Azevedo. SignPort starts as a founder-led project hosted in the founder's personal GitHub account, with an independent organization possible later. See [GOVERNANCE.md](GOVERNANCE.md).

The hybrid license strategy protects improvements to the core while enabling independent commercial integrations. Copyright (c) 2026 Lucas Azevedo for the original SignPort material, licensed per path as listed in [LICENSE](LICENSE): Engine, Hub, Bird ID adapter and core infrastructure AGPL-3.0-or-later; Desktop and Extension GPL-3.0-or-later; Protocol and SDKs Apache-2.0; documentation CC-BY-4.0. Official license texts are in [LICENSES](LICENSES/), and third-party material keeps its own terms ([THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)). Root documents are CC-BY-4.0 and generic repository configuration Apache-2.0; [REUSE.toml](REUSE.toml) maps every path, and the decision record is [ADR-0001](docs/architecture/ADR-0001-license.md). No professional legal review has been performed yet. SignPort is not a registered trademark; see [BRAND.md](BRAND.md) for how to refer to the project.

Contributions are welcome under the Developer Certificate of Origin (`git commit -s`, no CLA); see [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/lucasmazevedo/signport/security/advisories/new) as described in [SECURITY.md](SECURITY.md), never in public issues.
