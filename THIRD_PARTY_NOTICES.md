# Third-party notices

Status: dependency inventory for the v0.1.0 release candidate (not a final SBOM). No SignPort artifact or package is distributed yet; before any distribution, generate an SBOM per artifact and record attribution and corresponding-source obligations (see docs/release-gates.md).

## Engine runtime dependencies (`apps/engine/uv.lock`, `uv export --locked --no-dev`)

Licenses as declared in each package's metadata (License-Expression, classifiers or bundled license file); not a legal review.

| Package | Version | License |
|---|---|---|
| aiohappyeyeballs | 2.7.1 | PSF-2.0 |
| aiohttp | 3.14.5 | Apache-2.0 AND MIT |
| aiosignal | 1.4.0 | Apache-2.0 |
| annotated-doc | 0.0.7 | MIT |
| annotated-types | 0.8.0 | MIT |
| anyio | 4.16.0 | MIT |
| asn1crypto | 1.5.1 | MIT |
| attrs | 26.1.0 | MIT |
| certifi | 2026.11.20 | MPL-2.0 (transitive; never used as a trust source) |
| cffi | 2.1.1 | MIT-0 |
| click | 8.5.1 | BSD-3-Clause |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause |
| fastapi | 0.165.0 | MIT |
| frozenlist | 1.8.0 | Apache-2.0 |
| h11 | 0.16.0 | MIT |
| idna | 3.20 | BSD-3-Clause |
| jsonschema | 4.26.0 | MIT |
| jsonschema-specifications | 2025.9.1 | MIT |
| lxml | 6.1.3 | BSD-3-Clause |
| multidict | 7.2.1 | Apache-2.0 |
| opentelemetry-api | 1.45.2 | Apache-2.0 (API only, no exporter: no telemetry) |
| oscrypto | 1.3.0 | MIT |
| propcache | 0.5.4 | Apache-2.0 |
| pycparser | 3.12 | BSD-3-Clause |
| pydantic | 2.14.4 | MIT |
| pydantic-core | 2.50.5 | MIT |
| pyhanko | 0.38.2 | MIT |
| pyhanko-certvalidator | 0.33.0 | MIT |
| referencing | 0.37.0 | MIT |
| rpds-py | 2026.9.1 | MIT |
| starlette | 1.10.0 | BSD-3-Clause |
| typing-extensions | 4.16.0 | PSF-2.0 |
| typing-inspection | 0.4.5 | MIT |
| tzdata | 2026.6 | Apache-2.0 (Windows only, via tzlocal) |
| tzlocal | 5.4.5 | MIT |
| uritools | 7.0.1 | MIT |
| uvicorn | 0.54.0 | BSD-3-Clause |
| yarl | 1.25.1 | Apache-2.0 |

No third-party GPL or AGPL runtime dependency. Development-only tools (`pytest`, `ruff`, `pyright`, `hypothesis` (MPL-2.0) and `sortedcontainers`) are not distributed.

## Protocol (`packages/protocol`)

No runtime dependencies. Development dependencies (Redocly CLI, Ajv, Vitest and their transitive packages) are not distributed; `lightningcss` (MPL-2.0) arrives transitively through Vitest as a development tool, and the rest are MIT, ISC, BSD-3-Clause or Apache-2.0 (`pnpm licenses list`).

## Extension (`apps/extension`)

Code inside the built extension (P3-D1 candidate and synthetic artifacts):

| Component | Version | Licence | Kind |
|---|---|---|---|
| `wxt` | 0.21.5 | MIT (declared; the package ships no LICENSE file; `package.json` author: Aaron Klinker; the copyright line was **not** verified from a shipped file and is not recorded here) | package code, small runtime parts |
| `@wxt-dev/browser` | 0.3.10 | MIT (LICENSE shipped) | package code |
| `ajv` | 8.20.0 | MIT (Evgeny Poberezkin) | runtime helpers; generated validator code is derived from the SignPort schemas through Ajv |
| `fast-deep-equal` | 3.1.3 | MIT (Evgeny Poberezkin) | package code |
| Rolldown runtime helpers | from `rolldown` 1.3.4 | MIT (Copyright (c) 2024-present VoidZero Inc. & Contributors) | bundler-injected code in every output: the CommonJS wrapper, property copying and ESM interop helpers, derived from esbuild (MIT, Copyright (c) 2020 Evan Wallace, listed in Rolldown's THIRD-PARTY-LICENSE) |

The Rolldown helpers belong to no lockfile package that the source-map scan reports; they are present in `background.js` of every output and the evidence build checks that they are found there. Before any distribution the exact WXT copyright notice must be taken from the upstream LICENSE of the exact version or commit and added here; until then none is asserted. A distributed artifact must carry all of these copyright and permission notices; no extension artifact is distributed and none of this changes a licence grant. `lightningcss` (MPL-2.0) and the other development dependencies are not bundled. Inventory, provenance gaps and the scoped development-only decision: `apps/extension/DEPENDENCIES.md`.

## Normative and trust artifacts

ICP-Brasil root certificates, LPAs and signature policies are obtained by the operator from official ITI channels and are not included in the repository; their redistribution rights are an open gate (L08).
