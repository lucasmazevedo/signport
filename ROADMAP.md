# Roadmap — execution backlog
Canonical implementation order (ADR-0013). SPEC.md §§13, 21 and 28 detail gates and releases and must follow this file. No gate is complete without recorded evidence.

- [x] P0 — Protocol: schemas, error taxonomy, native envelope, authorization contracts, OpenAPI (Engine and P1.5 Hub endpoints), fixtures and contract checks. Evidence: PR #1 merged as `d736a88` (27/11/2026), 279 contract tests, 4 CI checks green.
- [ ] P1 — Engine PoC: synthetic certificate, external CMS digest, signed PDF, independent verification and policy report. Plan: `docs/plans/P1-engine-cryptographic-core.md` (approved 27/11/2026).
  - [x] E0–E2 (bootstrap, interrupted signing spike, external RSA flow): PR #2 merged as `6539868`.
  - [x] E3–E4 (secure persistence and finalization): PR #3 merged as `9dfa036` (27/11/2026); 248 Engine tests, 279 Protocol tests, 42 targeted mutations, review REV-01..REV-19.
  - [x] E5 (validation, reports, secure revocation fetching): PR #4 merged as `2575413` (30/11/2026); 635 Engine tests, 279 Protocol tests, 111 targeted mutations detected (2 equivalent documented), review E5-REV-01..04 (`docs/architecture/notes/P1-E5-review.md`).
  - [x] E6 (incremental signatures and PDF modification validation): PR #5 merged as `3b72bcb` (02/12/2026; tree identical to the approved head `f4d1727`, post-merge CI green); 789 Engine tests, 279 Protocol tests, 186 targeted mutations detected (equivalent: C50, original C23, D06; obsolete: B21; no surviving non-equivalent), review E6-REV-01..05 resolved, D26 resolved by fault injection. Notes: `docs/architecture/notes/P1-E6a-incremental-preparation.md`, `P1-E6b-multi-signature-validation.md`, `P1-E6-review.md`.
  - [x] E7a — Normative Foundation and Policy Registry Planning (merged with E7b via PR #6). Plan approved 02/12/2026 (decisions D-01..D-14, errata E-1..E-8; ADR-0015). Plan: `docs/plans/P1-E7-E8-icp-brasil-policy-interoperability.md`; note: `docs/architecture/notes/P1-E7a-icp-brasil-normative-foundation.md`.
  - [x] E7b.1 — Policy Foundation: policy registry, operator provisioning of normative artifacts, LPA authentication and monotonic acceptance, preparation state v2, legacy-state handling; review E7B1-R01..R08 resolved (`docs/architecture/notes/P1-E7b1-review.md`).
  - [x] E7b.2 — AD-RB Signature Generation (PdfCMSEmbedder, PBAD dictionary, policy attribute); review E7B2-R01..R06 and E7B-REV-07 resolved: normative acceptance checkpoint (ADR-0015 amendment, catalog format 4), durable publication authorization and crash reconciliation (ADR-0016, schema v3), normative stability horizon. E7a and E7b merged via PR #6 as `a533a6c` (08/12/2026; tree identical to the approved head `e51a891`, post-merge CI run 48064383555 green); 1040 Engine tests, 279 Protocol tests, 0 skips; cumulative mutations 267 applicable, 263 detected, 4 equivalent (not all re-run on the final head). Evidence: `docs/architecture/notes/P1-E7b-review.md`.
  - [x] E7c — ICP-Brasil Normative Validation: E7c.1 certificate profile, trust anchors and holder identification; E7c.2 normative policy evaluation; E7c.3 validation integration and encrypted evidence. Merged via PR #7 as `0bdc895` (squash, 08/12/2026; tree identical to the approved head `153d7a3`, post-merge CI run 48083538337 green). Engine 1509 passed, Protocol 279, 0 skips; mutations E7c 34/34, R01..R09 + affected 19/19. Review E7C-REV-01..05 resolved. Plan: `docs/plans/P1-E7c-normative-validation.md`; note `docs/architecture/notes/P1-E7c-normative-validation.md` (closure and carried-over pending items in its last section).
  - [x] E8 — Real Certificate Interoperability and VALIDAR Evidence: real ICP-Brasil A1 (legal person, macOS Keychain, key never exported) signed two synthetic PDFs (E8-R01 and incremental E8-R02); OpenSSL, the Engine (every dimension, 10/10 AD-RB 1.3 rules per signature) and the ITI VALIDAR (2.33.2 / 3.5.5) approved every signature, AD-RB 1.3 recognized, no divergence. B-01 resolved by decision A; E8-REV-01/02 resolved. Merged via PR #8 as `add3e83` (squash, 08/12/2026; tree identical to the approved head `bf31f90`; post-merge CI run 48106529048 green). Engine 1534 passed, Protocol 279, 0 skips; targeted mutations 19/19. Evidence: `docs/architecture/notes/P1-E8-interoperability.md`.
  - [ ] E9 — Engine HTTP API (authorized 08/12/2026, `feat/engine-api`; plan `docs/plans/P1-E9-engine-http-api.md`, note `docs/architecture/notes/P1-E9-engine-http-api.md`). The 12 ADR-0014 routes over the E2-E8 services: bearer service token in every profile, production HTTPS (TLS or explicit trusted proxies), P0 schema validation of requests and responses, HttpError from the canonical registry, persistent Idempotency-Key (schema v4), shared-storage delivery of artifacts, bounded concurrency, readiness. `decision_window` made structurally mandatory (E7B-REV-07 carry-over closed). External review E9-REV-01..06 addressed (crash-safe export, HTTPS on every production route, idempotency reserved before effects, owned cancellation, bounded page tree, normative readiness), then the focused round E9-R2-01..03 (staging creation lock and export durability, unresolved idempotency reservations never replaced or purged by age, honest shutdown semantics). Local gate: Engine 1779 passed, Protocol 279, 0 skips; mutations E9 86/90 cumulative (4 equivalent; 34 re-executed in R2, 33 detected), REV-07 affected 5/5. Draft PR pending review; not merged.
  - [ ] E10 — Security Hardening. Backlog from E6-REV-05 (plan `P1-E5-E6-validation-incremental-signatures.md` §19): effective CPU and memory limits, a deadline for the whole processing and isolation of untrusted documents (related to P8).
- [ ] P1.5 — Authorization Foundation (inside `apps/hub`, no new service): Laravel bootstrap, installation identity, JWS issuance/validation, JWKS, authorization persistence, atomic single-use online consumption, expiration, revocation, binding to preparation/digest/algorithm/certificate/user/tenant/attempt, minimal audit, concurrency and replay tests. Also evaluate external reconciliation and anchoring of Engine state in the Hub, which addresses the accepted risk of coordinated rollback (E3–E4 review, REV-02/REV-04).
- [ ] P2 — Desktop: A1/A3 Windows, consent, authorized digest, SoftHSM and real token; VALIDAR evidence.
- [ ] P3 — Extension: Chrome/Edge, Native Messaging, multi-instance trust/revocation and security tests.
- [ ] P4 — SDK JS: independent browser/REST integration.
- [ ] P5 — Hub: expands P1.5 with tenants, documents, workflow, audit, queues and recovery.
- [ ] P6 — Bird ID: contract/credentials gate, OAuth2 and RAW homologation.
- [ ] P7 — SDK PHP: PSR client and external integration example.
- [ ] P8 — Distribution: Compose, WiX/MSI installer, signed artifacts, SBOM, source corresponding to release.
- [ ] P9 — Public beta: docs, legal/security review, supported platform matrix.

## Release mapping (SPEC §21)
| Release | Phases |
|---|---|
| v0.1.0 | P0 + P1 |
| v0.2.0 | P1.5 + P2 + P3 + P4 |
| v0.3.0 | P5 |
| v0.4.0 | P6 |
| v0.5.0 | P7 (+ batches) |
| v0.9.0 | P8 + P9 |
| v1.0.0 | All P0 gates, homologation, operations and documentation |

Each phase is implemented incrementally and reviewed before the next.
