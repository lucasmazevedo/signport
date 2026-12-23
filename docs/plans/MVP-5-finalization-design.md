<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# MVP-5: finalization design (implementation record, preparation)

Status: **design and Engine client only.** It authorizes nothing. SPEC.md, the P1.5 plan and accepted ADRs win over this document and over the MVP-4a handoff (`MVP-5-finalization-handoff.md`, PR #100).

## 1. Done in preparation: the Engine client

`EngineClient` has the three operations of the existing contract. No route, job or domain service calls them (`tests/Unit/EngineFinalizationBoundaryTest.php`).

| Operation | Send | Success | Answer bound to the request |
|---|---|---|---|
| `completePreparation` | once | 200 | preparation, attempt, `artifacts/<preparation>/<sha256>.bin` |
| `createValidation` | once | 202 | none (carries only an id and a status) |
| `getValidation` | safe read, bounded retries | 200 | validation id and artifact SHA-256 |

A report that contradicts itself is `Invalid`: a decision without `completed`, `completed` without a decision, or `valid` with no signature, a non-valid signature or a failed or indeterminate dimension.

### Limitations and contract gaps

1. `createValidation` declares no `409`, so an idempotency conflict arrives as `Undeclared`. Declaring it needs a Protocol change.
2. `getPreparation` returns no artifact reference. After a lost completion answer, only repeating `completePreparation` with the **same signature** recovers it. The Hub must therefore keep the raw signature until the artifact is recorded (§7).
3. A real `valid` was not obtained: against the synthetic harness the Engine answers `indeterminate` (`REVOCATION_SOURCE_UNAVAILABLE`, chain and policy trust not evaluated). The `valid` path is tested over the scripted fixture only. **MVP-5 cannot demonstrate publication until a development profile reaches `valid`** (a synthetic revocation source, without relaxing any check).
4. The client checks a report's coherence, not its eligibility: policy, expected signer and attempt state are domain checks (§4).

## 2. Result admission (boundary with MVP-4a)

MVP-4a owns the state up to a consumed authorization: attempt `signing`. PR #100 at `782e6e8` implements no result intake. Admission accepts a raw signature only under the attempt row lock, when: status `signing`; this attempt's authorization consumed once; request `open` on the same immutable version; no integrity hold or uncleared incident; `restore_epoch` and `integrity_generation` current; certificate equal to the bound one. Admission writes, in that transaction, one result record per attempt: the encrypted signature, its SHA-256, and the two Engine idempotency keys. A repeat with the same bytes answers the same; other bytes are refused. Admission is not success.

Because a `422` at completion fails the attempt, unverified bytes can spend a consumed authorization. The endpoint design must either verify the signature against the bound certificate before admission (library primitives only) or allow replacement until completion is first sent.

The result endpoint, its authentication and its Protocol contract are undecided.

## 3. State transitions

`signing_attempts_guard` (migration `2026_12_11_000002`) allows from `signing` only `reconciliation_required`, `cancelled` and `expired`, and from `reconciliation_required` only `failed` and `cancelled`. MVP-5 needs a new migration (number after MVP-4a's `000030`) with:

- new terminal state `signed`;
- `signing → signed` and `signing → failed`. Neither edge is in the P1.5 §10 graph; both belong to D1.

`signing → signed` must be guarded in the database, not only in admission: no integrity hold, a result record, an artifact row and a `valid` report. Today a row can be `signing` and held.

Existing code names the terminal states explicitly, so `signed` must be added everywhere: `signing_attempts_guard` and the request-material cleanup (migration `000002`), `RestoreRecovery` (otherwise `--finish` refuses forever once one attempt is `signed`), `SigningRequests`, `SigningWorkflow`, `DocumentLibrary` and `Reconciler`. `RequestStatus` reports `closed` as `validation_indeterminate` today and must be revised.

**Proposed, needs a maintainer decision (D1).** A lost answer or a crash does not move the attempt: it stays `signing` while the result record drives identical, bounded retries. No new cryptographic operation is possible, so nothing is ambiguous about what was signed. `reconciliation_required` (and its permanent hold) stays for contradictions, restore and an exhausted retry window, and resolves only to `failed` or `cancelled`. The handoff instead allows `reconciliation_required → signed`, which would publish from a held attempt.

**Deadline (part of D1).** Today `AttemptOutcomes::expireDue`, run by the `Reconciler`, moves a `signing` attempt past `expires_at` (the Engine preparation deadline) to held `reconciliation_required` (`result_deadline`). Left as is, any finalization or indeterminate retry that passes that instant can only fail. The result record needs an immutable `finalization_deadline`, within the Engine's artifact, report and idempotency retentions, and `expireDue` must skip a `signing` attempt that has a result record until then. Admission requires `now < expires_at`. A declared restore loses results still in flight.

## 4. Completion, validation and publication

A worker, outside any database transaction for Engine calls. Before each Engine mutation it rechecks the attempt under its lock: a signer may cancel a consumed `signing` attempt, which also cancels the preparation. A cancelled attempt is never completed, and finalization stops.

1. `completePreparation` with the stored key and bytes.
2. Copy the artifact into Hub-private storage and check size and SHA-256.
3. `createValidation` with `expected_sha256`, `expected_policy` and `expected_certificate_sha256` of the attempt; store the validation id.
4. `getValidation` until the execution ends.
5. Publish in one transaction.

| Engine answer to completion | Meaning | Action |
|---|---|---|
| success | artifact exists | continue |
| `422`, `410` | definitive refusal | `failed` with a code |
| `409 CONFLICT` | the Engine uses it both for a terminal preparation (for example cancelled) and for another completed signature | if the Hub cancelled, nothing; other terminal preparation: `failed`; another signature: incident, held `reconciliation_required`. Telling them apart needs a `getPreparation` read or a distinct code in the Protocol |
| `409 IDEMPOTENCY_CONFLICT` | Hub defect or tampering | stop and alert |
| `401`, `403` | Hub or Engine configuration | keep state, retry later, alert |
| `404` | preparation or artifact gone | `reconciliation_required` |
| `500`, `503`, `Invalid`, `Undeclared`, any transport failure | unknown | repeat the same bytes and key, bounded; then `reconciliation_required` |

**Lock order.** Admission and publication take the P1.5 decision prefix (L0 shared, L1, L4, L7, L8, L10). Publication changes the request, so it takes L7 `FOR NO KEY UPDATE` from the start: upgrading a shared lock deadlocks with the `Reconciler`. The result, artifact, report and `signing_usage` tables need levels after these; cancellation already locks the request before usage.

**Publication criteria, all rechecked in the publishing transaction:** report `completed` and `valid`; artifact SHA-256 equal to the stored file; the stored validation request behind that validation id carried both `expected_policy` and `expected_certificate_sha256`; a valid signature by the attempt's certificate whose `policy` check `passed`. The report's `policy` field only echoes the request and the expected certificate is not echoed, so neither proves anything alone. Further: attempt still `signing`, not held; request still `open`; epoch and generation current. HTTP success is never enough.

| Decision | Artifact | Attempt |
|---|---|---|
| `valid` | published | `signed`, request `closed` |
| `invalid` | kept private, never served | `failed` (`validation_invalid`) |
| `indeterminate` | kept private, never served | stays `signing`; new validation (new key) with backoff until a deadline, then `failed` (`validation_indeterminate`) |
| execution `failed` | kept private | new validation, same bound |

Invalid and indeterminate stay distinct in the data, the audit and the public status (`validation_indeterminate`).

## 5. Storage and integrity

- The original version is immutable and never rewritten.
- The signed artifact is a new file under a Hub-private root the Engine cannot write, keyed by tenant and attempt, published write-once (temporary file, `fsync`, `link(2)`, as `OriginalStorage`).
- `signed_artifacts` and `validation_reports` carry composite tenant keys and a unique attempt.
- The publisher holds the attempt lock (L8) from the `link(2)` to the commit, and the orphan sweeper acts only under that lock, never on a `signing` attempt. Otherwise it can delete a file whose row is about to commit.
- Order: file durable, then database commit. A file without a row is an orphan that reconciliation adopts only for the same attempt and hash, or removes. A row without a matching file is an integrity incident.
- Copy before the Engine's retention removes the artifact.
- Bytes are verified against the recorded SHA-256 before every download.

## 6. Crash recovery and reconciliation

| Crash after | Recovery |
|---|---|
| admission | the result record is the work item |
| Engine completion, before the answer is stored | repeat completion (same bytes and key) |
| file copy, before commit | repeat; the write-once name makes the copy idempotent |
| `createValidation`, before the id is stored | repeat with the same key: same validation id while the Engine retains the idempotency record. Store each retry round's key before the call |
| publishing commit | nothing: state, capture, audit and outbox rows are one commit |

A restore turns non-terminal attempts into held `reconciliation_required` (P1.5) and the Engine invalidates non-terminal preparations. Result records, artifacts and reports join the restore procedure and its admission fence. An undeclared rollback remains the accepted P1.5 residual.

## 7. Secrets

The raw signature is encrypted at rest with a Hub key, never enters logs, audit, outbox payloads or exceptions, and is wiped when the artifact reference and hash are recorded or the attempt ends. Reconciliation does not need it after that. Webhook secrets are encrypted and shown once.

## 8. Usage: the handoff is obsolete here

The handoff releases through `Entitlements::release`. Merged MVP-3 has no such method: the trigger `signing_requests_cancelled` releases the reservation when a request becomes `cancelled`.

- **Release has one owner, the database.** MVP-5 application code never writes `released`. A new terminal request state is added to that trigger, not handled beside it.
- A failed attempt does not release: the request stays open and a new attempt uses the same reservation.
- **Capture** is one statement in the publishing transaction: `UPDATE signing_usage SET state = 'captured', settled_at = clock_timestamp() WHERE request_id = ? AND state = 'reserved'`. An application request that does not update exactly one row rolls the publication back. App requests have no reservation.
- A cancellation that commits first releases and makes publication fail its `open` check. A publication that commits first closes the request, so it cannot be cancelled.
- `signing_usage` forbids rewriting `settled_at` but not `state` alone. The MVP-5 migration should allow only `reserved → captured` and `reserved → released`.
- **Gap (D2):** an accepted application request that expires stays `reserved` and counted. MVP-5 needs a terminal expiry transition that releases.
- A missing reservation must never withhold a valid PDF forever (§8.3): the expiry release of D2 locks the request and refuses while an attempt is running.
- Architecture §8.3 drives settlement through the outbox. The local counter is one row, so it is captured in the publishing commit; a later commercial provider settles from the outbox.

## 9. Download authorization

| Who | Rule |
|---|---|
| signer | only the published result of their own assigned request, through `SignerAccess`; no library access |
| library member | `requireLibraryAccess` in the artifact's tenant |
| application | scope `artifacts:read`, same tenant and application that created the request |

Anything else is "not found". Only published artifacts are served, with the headers of original downloads. Every download is audited.

## 10. Audit, webhooks and delivery

- Audit, in the transaction of the change: result admitted, completion refused, validation decided, published, failed, reconciliation, download. Ids and codes only.
- `signature.signed|failed|expired|cancelled` rows are written to the outbox in the same transaction as the state change and delivered after it. `expired` and `cancelled` also come from paths outside the worker.
- Delivery: at least once, dedupe by `event_id`, exponential backoff, final failed state, manual retry. HMAC-SHA-256 over `timestamp.body`, both secrets during rotation.
- Client: HTTPS only, resolved address checked and pinned, private, loopback, link-local and metadata ranges refused, no redirects, short timeouts, small response limit.
- Delivery never touches signing, publication or usage.

## 11. Retention

Archive only (MD-10). Published, invalid and indeterminate artifacts and reports are not deleted by the MVP; retention, erasure and legal hold are decided before real data. The Engine's own retention stays as configured.

## 12. Implementation plan (after PR #100 is merged and authorized)

| Step | Content | Exit evidence |
|---|---|---|
| 0 | decide D1, D2, result endpoint auth, holder policy (MD-09); a development profile that reaches `valid` | real `valid` in an integration test |
| 1 | migration: states, result, artifact, report tables, usage guard | constraint and trigger tests |
| 2 | Protocol: result endpoint, `409` on validations; admission | contract, race and refusal tests |
| 3 | finalization worker, private artifact storage, publication, capture | real Engine flow; crash at every row of §6; OpenSSL verifies the artifact |
| 4 | reconciliation, expiry, restore integration | restore and expiry tests |
| 5 | downloads (App and public API), retry, public status | tenant and signer negative tests |
| 6 | webhooks | SSRF, redirect, rebinding, repeat and late delivery tests |
| 7 | security and architecture review, Full Milestone CI | no open blocking finding |

`OperationalSigning` stays `false` and the PKCS#11 allow-list stays empty throughout.
