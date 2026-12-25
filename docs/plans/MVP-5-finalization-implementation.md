<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# MVP-5: finalization, publication and recovery (implementation record, part A)

Status: **Implemented in the Hub. The real Engine adapter is bound only in the synthetic laboratory test.** Prompts 44.2 and 44.2.3. SPEC.md, the P1.5 plan and the accepted ADRs win over this record. It follows the design of PR #107 (`MVP-5-finalization-design.md`) and the maintainer decisions D1 to D4 of Prompt 44.2. `OperationalSigning` stays `false`, the PKCS#11 allow-list stays empty, and the application provider keeps the worker inert.

## 1. What exists

| Piece | Where |
|---|---|
| Durable work item per admitted result | `signing_finalizations` (migration `2026_12_21_000040`) |
| Sealed raw signature, wiped when the artifact is recorded or the attempt fails, is cancelled or expires | `signing_results.signature_enc`, `wiped_at` |
| Report of each validation round | `validation_reports` |
| Signed artifact: derived, private, published once | `signed_artifacts`, `SignedArtifactStorage` |
| The worker | `Domain\Finalization\Finalizer`, run by `signport:outbox:work` |
| The publishing transaction | `Domain\Finalization\Publication` |
| Port to the Engine | `Domain\Finalization\FinalizationEngine` (bound to `UnconfiguredFinalizationEngine` by default) |
| Request expiry | `Entitlements::releaseExpired` ends the request; the database releases the use |
| Webhook handoff | `outbox_events` rows `signature.signed` and `signature.failed`, held (`available_at = infinity`) |

## 2. States

Attempt: `signing -> signed` and `signing -> failed` are new edges. `signed` is terminal. `reconciliation_required` still resolves only to `failed` or `cancelled`; there is no `reconciliation_required -> signed`.

Finalization: `admitted -> completed -> validating -> published`, and `failed` or `held` from any of the three. `published`, `failed` and `held` never change.

Request: `closed` only by a signed attempt, `expired` only past its deadline with no attempt in flight.

## 3. What the database refuses

Publication is `UPDATE signed_artifacts SET published_at, validation_report_id`. The trigger refuses it unless: the attempt is `signing`, not held, in the current restore epoch and integrity generation; the request is `open`; no global or attempt incident is uncleared; the latest report of the artifact is `completed` and `valid` with a valid signature, the certificate bound and the policy passed; the report's digest equals the artifact's and its expected policy and certificate equal the attempt's; and the finalization is `validating` on that digest. Then `signing -> signed` needs the published artifact, `closed` needs a signed attempt, `captured` needs a closed request with a signed attempt, and `released` needs a cancelled or expired request. Usage settles once. The publication trigger also checks the database clock against the immutable deadline inside the final transaction. Equality is already too late.

## 4. D1: lost answers and deadlines

The finalization has an immutable `finalization_deadline` (default one hour, at most half of the Engine's idempotency retention, hard limit 24 h after the result). It does not extend admission (the attempt's own deadline still decides that) and does not revive a cancelled operation. `AttemptOutcomes::expireDue` skips a `signing` attempt whose finalization is live; afterwards the normal `result_deadline` hold applies.

A lost completion answer is repeated with the same key `fin-<attempt>` and the same sealed signature until the artifact is recorded; then the signature is wiped. No path asks the Engine for a second operation. A contradiction, a missing signature, a copy that cannot be verified, a refused validation request, eight unknown repeats or the end of the window hold the attempt (`reconciliation_required`, permanent hold) and the finalization (`held`).

| Outcome | Result |
|---|---|
| completion refused | attempt `failed` (`completion_refused`), request open, use stays reserved |
| validation `invalid` | attempt `failed` (`validation_invalid`), artifact private |
| `indeterminate` or run failed | up to 3 rounds within the window, each with its own stored key, then `failed` (`validation_indeterminate`), or hold if the window closes |
| `valid` | publish only within the window. A late result stays private for reconciliation, with evidence preserved and no usage capture |

The worker checks the database clock again after an unknown answer. If the window closed during the call, it holds the attempt in the same pass and retains the original failure code.

A failed attempt does not release the use: the request stays open and another attempt may follow.

## 5. D2: expiry

`releaseExpired` selects requests past their deadline with no attempt that has not ended, locks the request and sets `expired`. The database trigger releases the reservation and revokes unclaimed invitations in that statement; application code never writes a release. A request whose attempt is still `signing` keeps its use.

## 6. Dependencies and open points

- **Engine adapter.** `EngineFinalizationAdapter` uses the client integrated in #107. It binds each call to the remaining lease and window. It matches the expected certificate to a single signature entry and checks the policy reported for that entry. The default provider still uses `UnconfiguredFinalizationEngine`.
- **Laboratory.** `FinalizationLabTest` explicitly binds the adapter to the synthetic development profile from #115. It exercises admission, completion, a real Engine decision of `valid` under that profile and publication. This does not establish ICP-Brasil compliance or authorize operational signing.
- **Holder identity.** #101 records H-1 as technical direction. `UnimplementedHolderPolicy` permits sandbox results in eligible development and testing modes only. Operational publication still requires an approved holder check and contract. No real personal data is authorized.
- **Result endpoint (D3).** `ResultAdmission` is still without a route. The authenticated App signing origin is its intended boundary; the contract is decided with MVP-4b.
- **Retention.** MD-10 preserves artifacts and reports for the synthetic MVP. Migration 000044 wipes a remaining sealed signature on failure, cancellation or expiry. Migration 000041 permits request-material and consent-manifest cleanup for signed attempts too. The reconciler selects terminal request material after the 30-day checks and excludes open incidents. Permission to clean a manifest does not schedule its removal. A hold without an artifact can still retain a sealed signature. The reconciliation retention limit, disposition of unresolved evidence and restore safeguards remain open. Never infer permission to discard evidence or publish from the passage of time.
- **Invitation ownership.** The workspace-owned model is kept. A sender who loses membership loses management access at once; a request stays claimable. A future administrator capability for abandoned invitations and incidents needs its own decision and must not open document contents.
- **Webhooks.** Events are durable with their cause and held; delivery, secrets and SSRF-safe sending belong to the webhook milestone.
