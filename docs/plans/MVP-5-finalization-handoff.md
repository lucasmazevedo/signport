<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# MVP-5 handoff: result intake, completion, validation and publication

Written by MVP-4a (Prompt 43.1). It records what exists and what MVP-5 has to decide and build. **It authorizes nothing and implements nothing.** Where it disagrees with SPEC.md, the P1.5 plan or an ADR, those win.

## 1. What already exists

| Piece | Where | State |
|---|---|---|
| Attempt states `preparing`, `awaiting_consent`, `awaiting_signature`, `signing`, `reconciliation_required`, `failed`, `cancelled`, `expired` | migration `2026_12_11_000002`, trigger `signing_attempts_guard` | terminal rows never change; a hold is never lifted |
| Attempt creation and preparation | `Engine\StartAttempt`, `Engine\EngineDispatcher`, `Engine\EngineObservations` | the certificate is known before the manifest |
| Consent, authorization issuance, single consumption, revocation | `Consent`, `LocalAuthorization` | `signing` means "an authorization was consumed; a raw signature may exist" |
| Failure, expiry, reconciliation, incidents | `Engine\AttemptOutcomes`, `Reconciliation` | P1.5 resolves reconciliation only to `failed` or `cancelled` |
| Engine completion | `POST /v1/pdf/preparations/{id}/complete` (`engine.v1.yaml`), implemented by the Engine | idempotent for the same preparation, attempt and signature |
| Engine validation | `POST /v1/pdf/validations`, `GET /v1/pdf/validations/{id}` | contract and Engine side |
| Hub Engine client | `Infrastructure\Engine\EngineClient` | has create, get, cancel, inspect, capabilities, readiness. **No complete and no validation call** |

## 2. Responsibilities of MVP-5

**Result intake.** A Hub endpoint receives the raw signature for one attempt. It is not success. Accept only when, under the attempt row lock: status `signing`; the authorization of this attempt was consumed, once; request `open` and the same immutable version; no integrity hold and no uncleared incident; `restore_epoch` and `integrity_generation` current; certificate equal to the bound one. A cancelled, expired, held, revoked or unconsumed attempt is refused (second half of HUB-13, an MVP-4a/MVP-5 obligation that is **not yet implemented**). The signature bytes never enter logs or audit.

**Attempt states.** The plan names one new terminal state, `signed`. Adding it needs a new migration (CHECK and trigger). Allowed origins: `signing`, and `reconciliation_required` only after the Engine's outcome is verified. A held attempt never becomes `signed` by the normal path.

**Engine completion.** Add `completePreparation` to `EngineClient`, with a stable `Idempotency-Key`. A lost response is retried with the same preparation, attempt and signature, never with a new cryptographic operation. The Engine exports the artifact to shared storage before it answers; the answer carries `artifact_ref`, `sha256` and size.

**Publication eligibility.** A completed artifact is not publishable. Publish only after a validation report whose final decision is `valid`. `indeterminate` and `invalid` are never published. HTTP success proves neither. Recheck the eligibility of the attempt in the publishing transaction: a cancellation or hold that happened while the Engine worked wins.

**Failure and ambiguity.** Engine refusal: `failed` with a `failure_code`. Unknown outcome (timeout, lost response, crash): `reconciliation_required`, which the schema couples to the hold. Reconciliation reads the Engine and resolves to `signed`, `failed` or `cancelled`; it never makes the attempt eligible to sign again.

**Artifact ownership.** The signed artifact belongs to the tenant of the request and derives from one immutable document version. The original version is never changed. The Hub copies it into its own private storage, checks SHA-256 and size, and records it with composite tenant keys. A crash at any step leaves one artifact or none.

**Usage.** MVP-3 (PR #98, not merged when this was written) holds a reservation per API request (`signing_usage`, `PublicApi\Entitlements`). Release goes through its `release`, idempotently, on cancellation or definitive failure before a result. Capture happens exactly once, in the publishing transaction. An ambiguous outcome neither captures nor releases until reconciled. Verify these names against the merged code.

**Download authorization.** The signer: only the result of their own assigned request (extend `SignerAccess`; do not open the library). Library members: by `requireLibraryAccess`. Applications: by the public API's ownership rules (MVP-3). Audit downloads; verify bytes before serving.

**Recovery and reconciliation.** Restore advances the epoch and the Engine invalidates non-terminal preparations. Artifacts and publication records must join the restore procedure and its admission fence. Test a crash between result and Engine, Engine and artifact copy, copy and database commit, commit and usage capture.

**Webhooks.** Owned by MVP-5: emitted through the existing outbox after the commit, never before; signed; SSRF-safe delivery (no private addresses, redirects or DNS rebinding); a failed, repeated or late delivery changes nothing else.

## 3. Not decided

- The result endpoint's authentication and contract (who submits: the App page or the desktop path of MVP-4b). It needs a Protocol change.
- How the holder policy of PR #101 (H-1) constrains publication. A verified e-mail does not prove who holds the certificate.
- Retention of artifacts and validation reports.
