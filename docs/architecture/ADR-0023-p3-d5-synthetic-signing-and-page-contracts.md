<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0023 — P3-D5: synthetic end-to-end signing and the Hub–page contracts

Status: Accepted (27/12/2026, maintainer decision) as the design direction for development: **option 1B** and the **three additions** of decision 2, with the routes described in the OpenAPI contract. Proposed on 26/12/2026. Nothing here is implemented, and each stage under "Consequences" needs its own authorization. `StageGates.OperationalSigning` stays false and the PKCS#11 allow-list empty. The revocation question named under "Security and licensing impact" stays open.

## Context

The first integrated signature (Hub, page, extension, Desktop, Engine) with synthetic data needs two decisions. Observed on main `ac86b6b3`:

| Step | State |
|---|---|
| Signing selection, page to Desktop to Hub | implemented (ADR-0022; development and testing) |
| `StartAttempt` (Hub domain) | implemented; **no route calls it** |
| Consent over the exact document, `/consent/{attempt}` | implemented |
| `POST /api/v1/local/authorizations` | implemented; the response carries the JWS, not the signing inputs as fields |
| Page to extension `signHash` | contract exists (`bridge/request.schema.json`); the worker answers `DRIVER_UNAVAILABLE` |
| Extension to Desktop `signHash` and its result | contract exists (`native/*.schema.json`) |
| Desktop pipeline (verify, consent, consume, sign) | implemented; the product host composes no signer |
| Admission of the raw signature (`ResultAdmission`) | implemented; **no route calls it** |
| Finalization by the Engine | implemented |

A test-only executable that signs while the product gate is closed already exists: `apps/desktop/tests/SignPort.HardwareHost` (plan P2 D7). It composes the real pipeline under its own host name and data directory, pins one certificate for at most 24 hours and trusts `https://localhost` issuers only. It speaks protocol 1: it composes no trust actions and no selection, so it cannot run the selection step, which needs protocol 2.

## Decision 1: how to sign with synthetic data

Decided: **option 1B**.

A second test-only executable, the synthetic acceptance host, with its own project, host name, data directory and registration script. It composes what `HardwareHost` composes plus the trust actions and the selection service of protocol 2. It keeps every restriction of `HardwareHost` (one pinned certificate, at most 24 hours, localhost issuers only, never referenced by `src/`, never distributed) and additionally refuses a certificate whose subject does not carry a fixed synthetic marker. The marker protects against a mistake by the operator. It is **not** a security control: anyone can write that subject.

`StageGates`, the product host and the product registration scripts do not change. `ArchitectureTests` gains the same guards for the new project that `HardwareHost` has.

The extension must be a development run of the tool: no built artifact accepts the host name `localhost` (P3-Q13).

## Decision 2: what the Hub and the page exchange

Decided: **three additions on the App origin**, session and CSRF, gated as development and testing like the selection routes, plus the forwarding of `signHash` in the extension.

1. **Start the attempt.** The page sends the selected certificate and its intermediates again. The Hub describes them through the Engine and `StartAttempt` refuses any leaf other than the one of the accepted selection. The Hub keeps storing only the leaf SHA-256 of the selection.
2. **Signing inputs.** The response of the issuance gains the four signing inputs (digest, its algorithm, signature algorithm and certificate fingerprint; named in `snake_case` in the REST contract, as its other fields), equal to the claims of the JWS it returns. The Desktop still checks every field against the signed claims, so the fields carry no authority.
3. **Result submission.** A route that calls `ResultAdmission`, with the fields of `SignHashResult`. The bytes stay untrusted until the Engine verifies them against the bound certificate. The route accepts only the bound signer, is bounded in size and rate, and never logs the signature.

The native and bridge schemas do not change. The changes to the REST contract go first to `packages/protocol` (ADR-0007, ADR-0014). Whether the routes of items 1 and 3 belong in `hub-authorization.v1.yaml` or stay App-only routes like the selection ones was part of this decision; decided: in the OpenAPI document, because the signature is a trust boundary.

## Alternatives

- **1A, extend `HardwareHost` to protocol 2.** Less code. It changes the harness whose purpose is the P2 D7 hardware evidence, so evidence collected before and after would not come from the same executable.
- **1C, a build of the product host with the gate open.** Refused here: it creates a switch, which `ArchitectureTests` forbids, and a product binary that signs.
- **1D, stop before the signature.** A synthetic signature produced by a test double proves the Hub and the Engine, not the browser-to-Desktop path.
- **2A, the page decodes the JWS to read the signing inputs.** No contract change, but the page would parse a token meant for the Desktop and depend on its claim names.
- **2B, a separate endpoint for the signing inputs.** One more authenticated read with its own eligibility rules for the same data.

## Security and licensing impact

- The synthetic acceptance host signs with whatever key the pinned certificate has. Against a person who deliberately pins a real certificate with the synthetic marker it offers nothing; neither does `HardwareHost` today.
- Item 1 accepts certificate bytes from the page. The binding to the accepted selection is by leaf SHA-256, server-side.
- Item 3 opens the first route that stores a signature. Tenant isolation, single admission and refusal of different bytes are already in `ResultAdmission`; the route adds authentication, size and rate bounds.
- Revocation of a key does not yet withdraw accepted selections or block consumption for attempts already started (open decision, readiness matrix items 3 and 4). It should be decided before item 3 is exposed outside testing.
- Licences: GPL-3.0-or-later (host, extension), AGPL-3.0-or-later (Hub), Apache-2.0 (Protocol). No new dependency.

## Consequences

Order of work, each stage with its own authorization: Protocol (response fields and routes); Hub (routes and pages); extension (forward `signHash`); Desktop (synthetic acceptance host); end-to-end run on Windows; then Full Milestone CI.

Accepting this record does not open `OperationalSigning`, does not authorize real certificates, hardware or production, and does not replace the physical evidence of the readiness matrix.

## Validation evidence

None yet. Expected: contract tests; Hub tests of refusal (other leaf, other user, other tenant, second different signature, oversized input); extension tests with a fake host; architecture tests of the new host; one recorded end-to-end run on Windows 11 with a synthetic certificate, with the Engine validating the resulting PDF.
