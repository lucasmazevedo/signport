<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# MVP-5 handoff: completion, validation and publication

Written by MVP-4a (Prompts 43.1 and 43.2). It records what exists and what MVP-5 has to decide and build. **It authorizes nothing and implements nothing.** Where it disagrees with SPEC.md, the P1.5 plan or an ADR, those win.

## 1. What already exists

| Piece | Where | State |
|---|---|---|
| Attempt states `preparing`, `awaiting_consent`, `awaiting_signature`, `signing`, `reconciliation_required`, `failed`, `cancelled`, `expired` | migration `2026_12_11_000002`, trigger `signing_attempts_guard` | terminal rows never change; a hold is never lifted |
| Attempt creation and preparation | `Engine\StartAttempt`, `Engine\EngineDispatcher`, `Engine\EngineObservations` | the certificate is known before the manifest; an invitation's deadline bounds the attempt |
| Consent, issuance, single consumption, revocation | `Consent`, `LocalAuthorization` | unchanged by MVP-4a; `signing` means "an authorization was consumed; a raw signature may exist" |
| Result admission | `Signatures\ResultAdmission`, table `signing_results` (`2026_12_20_000032`) | implemented, internal, **no route**; exercised only with synthetic bytes |
| Failure, expiry, reconciliation, incidents | `Engine\AttemptOutcomes`, `Reconciliation` | P1.5 resolves reconciliation only to `failed` or `cancelled` |
| Invitations (App and API), acceptance | `Signatures\SentRequests`, `HostedInvitation`, `Invitations`, `PublicApi\SigningRequests` | a claimed request is `open` with the signer's membership |
| Engine completion | `POST /v1/pdf/preparations/{id}/complete` (`engine.v1.yaml`), implemented by the Engine | idempotent for the same preparation, attempt and signature |
| Engine validation | `POST /v1/pdf/validations`, `GET /v1/pdf/validations/{id}` | contract and Engine side |
| Hub Engine client | `Infrastructure\Engine\EngineClient` | create, get, cancel, inspect, capabilities, readiness. **No complete and no validation call** |

## 2. What admission guarantees, and what it does not

Under locks (tenant, user, membership, request, attempt, consent, preparation, authorization, document) and one database instant, a result is received only if: the caller is the bound signer and still active; the attempt is `signing`, unexpired, unheld, of the current `restore_epoch` and `integrity_generation`, with no uncleared incident; its authorization was consumed; the preparation is bound, running and names the same certificate; the request is `open`, within its invitation deadline, its application (if any) active; the document version is the same and not archived; the consent stands and matches the consumed manifest. The same bytes again are accepted as already received; other bytes are refused. Audit: `signature.result_received` / `signature.result_refused` with a reason code, never the bytes.

It is a **receipt**, and the first one wins: it is immutable, so wrong bytes of a plausible length leave the attempt unable to complete (the person starts another). The Hub does not verify the signature, the attempt stays `signing`, and nothing is called signed. A receipt does not stop a later cancellation, expiry or hold: MVP-5 must decide eligibility again.

## 3. Responsibilities of MVP-5

**Engine completion.** Add `completePreparation` to `EngineClient` with a stable `Idempotency-Key`, reading the bytes from `signing_results`. A lost response is retried with the same preparation, attempt and signature, never with a new cryptographic operation. The Engine exports the artifact before it answers (`artifact_ref`, `sha256`, size). Completion must happen while the preparation is live.

**Attempt states.** The plan names one new terminal state, `signed`. It needs a new migration (CHECK and trigger). Allowed origins: `signing`, and `reconciliation_required` only after the Engine's outcome is verified. A held attempt never becomes `signed` by the normal path.

**Publication eligibility.** A completed artifact is not publishable. Publish only after a validation report whose final decision is `valid`; `indeterminate` and `invalid` are never published. HTTP success proves neither. Recheck, in the publishing transaction and under the same locks as admission, everything section 2 lists: a cancellation or hold that happened while the Engine worked wins.

**Failure and ambiguity.** Engine refusal: `failed` with a `failure_code`. Unknown outcome: `reconciliation_required`, which the schema couples to the hold. Reconciliation reads the Engine and resolves to `signed`, `failed` or `cancelled`; it never makes the attempt eligible to sign again.

**Artifact ownership.** The signed artifact belongs to the tenant of the request and derives from one immutable document version. The original is never changed. Copy it into the Hub's private storage, check SHA-256 and size, record it with composite tenant keys. A crash at any step leaves one artifact or none.

**Usage.** `signing_usage` is `reserved` for every App and API request; a request created by `SigningWorkflow::createRequest` without a reservation has no row, so capture must accept zero affected rows. A request of one's own has no deadline: its reservation lasts until it is cancelled or closed (in Cloud it holds a credit). Release is done by the database on cancellation and by `PublicApi\Entitlements::releaseExpired` on expiry with no live attempt. **Capture does not exist yet**: it happens exactly once, in the publishing transaction. An ambiguous outcome neither captures nor releases. A failed attempt keeps the reservation while the request stays `open` (another attempt may follow); MVP-5 decides if a definitive failure ends the request.

**Request state.** `signing_requests.closed` exists and nothing sets it: publication is its natural owner, and closing is what frees the one-open-own-request index (`000030`). A `signed` attempt must also block a new attempt (the one-active index lists only non-terminal states today).

**Download authorization.** The signer: only the result of their own request (extend `SignerAccess`; do not open the library). The sender and library members: `requireLibraryAccess`. Applications: by MVP-3's ownership rules. Audit downloads; verify bytes before serving.

**Recovery.** Restore advances the epoch and holds `signing` attempts (`reconciliation_required`), so admission refuses them. Receipts stay as evidence. Artifacts and publication records must join the restore procedure and its admission fence. Test a crash between receipt and Engine, Engine and artifact copy, copy and commit, commit and capture.

**Who is notified and who manages.** A request invited from the App has no application and no `return_url`, so no webhook target; only its creator (`created_by_user_id`) sees, resends or cancels it.

**Webhooks.** Through the existing outbox after the commit, never before; signed; SSRF-safe delivery; a failed, repeated or late delivery changes nothing else.

## 4. Not decided

- Whether an App invitation should stop when the person who sent it is suspended or loses the library role. Today, as in P1.5, the request belongs to the workspace and stays claimable.

- The contract through which the App or the desktop path (MVP-4b, P3-D5) submits a result to `ResultAdmission`, and how the certificate reaches `StartAttempt` from the browser. Both need a Protocol decision.
- How the holder policy of PR #101 (H-1) constrains publication. A verified e-mail does not prove who holds the certificate.
- Retention of artifacts, received signatures and validation reports.
