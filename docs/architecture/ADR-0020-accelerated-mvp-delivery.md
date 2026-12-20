# ADR-0020 — Accelerated MVP delivery with controlled overlap of P2 to P5

Status: **Accepted** (19/12/2026, maintainer decisions MD-01 to MD-11, recorded below) for development. Takes effect when this record is merged. This is not formal acceptance of any phase, authorization of operational signing, production, release or real user data. It would amend the sequencing of [ADR-0013](ADR-0013-authorization-foundation-and-sequencing.md) and use the separate assessment that [ADR-0018](ADR-0018-p3-overlap-with-p2-acceptance.md) decision 4 requires for P4–P9. ADR-0019 belongs to P3-D2b and its requirements are preserved.

## Context
ADR-0013 makes `ROADMAP.md` the canonical order, and ADR-0018 allows only P3 to overlap P2. The Hub web application and the external API are in P5, after the JavaScript SDK (P4), so no user can upload a document and no external system can request a signature until P2, P3 and P4 are done. P2 acceptance depends on hardware (Windows 11 campaigns, an A3 token) that does not limit Hub work.

The Hub already has identity, tenancy, immutable document versions, signing requests, consent, Engine dispatch, authorization, audit and reconciliation, with no user-facing product on top. `tests/integration/p2_signing.py` already runs the whole chain (prepare, authorize, consent, consume, sign, complete, verify) with synthetic keys, using test code for the steps P5 will expose.

## Decision
1. **Overlap.** The P4 and P5 components listed in decision 3 may be implemented and integrated on synthetic evidence while P2 and P3 are not formally accepted.
2. **Milestones.** Delivery is organized as MVP-1 to MVP-6 ([delivery plan](../plans/MVP-delivery-plan.md)). A milestone describes product delivery. It never replaces, satisfies or renames a phase gate, and phase and stage identifiers stay in use.
3. **Components brought forward.**
   - From P5: registration and sessions, personal workspaces, document intake and management, integration applications and credentials, the public REST API, hosted signing, finalization and validation in the Hub, outbox and webhooks.
   - From P4: only a page-side bridge client for the SignPort App, internal and unpublished. The definitive SDK design, its publication and P3-Q12 stay in P4.
   - From P8: only a development Compose profile and its documentation. Installer, signed artifacts, SBOM and published images stay in P8.
4. **Single signing origin.** Each installation signs on one origin, the configured issuer. External systems redirect the signer to it. No application origin gains access to the extension or the Desktop, so the MVP does not need P3-Q12.
5. **Authorization per milestone.** Each milestone needs one maintainer authorization, which covers the routine work listed in the delivery plan §7. Stop conditions are listed there too.
6. **P3 dependencies are unchanged.** P3-D3, D4, D5 and D6 keep their own authorizations and order. D5 stays blocked by the D2b implementation and the threat-model decision of ADR-0019. Browser signing in MVP-4 cannot finish before D5.
7. **No gate moves.** Formal acceptance of P2 and P3, physical evidence, normative activation, `StageGates.OperationalSigning = false`, the empty PKCS#11 list, the refusal of production and pre-alpha modes, and release authorization are unchanged. P4 and P5 are not formally accepted before P3.

## Maintainer decisions (19/12/2026)
MD-01 this ADR. MD-02 App is the issuer and signing origin, `/api/v1` kept, configurable domains and a single-domain profile, no Cloud domain chosen. MD-03 invited signers register and verify the invited address; the requesting application pays. MD-04 the direct frontend dependency list of Prompt 40 for development, exact versions, final graph approved by the maintainer before merge. MD-05 `awaiting_signer`. MD-06 dedicated credential table, no Sanctum. MD-07 PostgreSQL outbox. MD-08 name, brand and legal review stay pending; SignPort is the working name, with branding centralized for rebranding. MD-09 expected-holder verification is required before operational signing. MD-10 archiving only; deletion and retention before real data. MD-11 pre-alpha risk assessment before outside real users. P3-Q13 DNS names only in distributed builds.

Amendment A1 (19/12/2026), public API contract: A1-1 `GET /api/v1/application` is accepted; idempotent creation is `201` then `200` with `Idempotent-Replay`; `signing_url` is disclosed once (the token exists only as SHA-256) and a replay returns the request identity without it; a new link only by `POST /signing-requests/{id}/signing-url`. Details in `docs/plans/MVP-product-architecture.md`.

## Alternatives
- Keep the sequence: no new risk, but no usable product until hardware campaigns end.
- A separate web product with its own domain model: rejected, because it duplicates tenancy, documents and authorization.
- Remove phase gates: rejected, because acceleration must not change evidence.
- Microservices for App, Console and API: rejected (ADR-0002, modular monolith).

## Security and licensing impact
The Hub gains public registration, uploads, browser code, machine credentials and outbound webhooks, all new attack surface. Each is reviewed in the milestone that adds it (delivery plan §6). A milestone demonstration uses synthetic certificates in a development installation and must say so in the interface. No license changes. Commercial Cloud code needs legal review before it exists (product architecture §8.4).

## Consequences
- Rework risk: physical findings of P2 or P3 may change the extension or host contracts. Only MVP-4 browser wiring depends on them.
- Several sessions work in parallel, so ownership of migrations, contracts, lockfiles and CI is exclusive (delivery plan §5).
- When accepted, the texts of the delivery plan §9 are applied to `ROADMAP.md`, `SPEC.md` and the ADR index in the same pull request, after the P3-D2b documentation is merged.

The exception lapses, and dependent work stops for a new decision, if a milestone needs operational signing, a real certificate, a weakened P2 or P3 control, an incompatible change to protocol 1, the authorization claims or the consume contract, or a second signing origin.

## Validation evidence
None is required for the decision. Each milestone records its own evidence. Open: every P2 and P3 formal acceptance item, the production and pre-alpha gates of [release gates](../release-gates.md), and the brand decision (L09).
