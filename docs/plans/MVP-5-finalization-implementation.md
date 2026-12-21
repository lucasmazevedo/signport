<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# MVP-5: finalization, publication and recovery (implementation record, part A)

Status: **implemented in the Hub, not wired to the real Engine.** Prompt 44.2. SPEC.md, the P1.5 plan and the accepted ADRs win over this record. It follows the design of PR #107 (`MVP-5-finalization-design.md`) and the maintainer decisions D1 to D4 of Prompt 44.2. `OperationalSigning` stays `false`, the PKCS#11 allow-list stays empty, and nothing here signs.

## 1. What exists

| Piece | Where |
|---|---|
| Durable work item per admitted result | `signing_finalizations` (migration `2026_12_21_000040`) |
| Sealed raw signature, wiped once the artifact is recorded | `signing_results.signature_enc`, `wiped_at` |
| Report of each validation round | `validation_reports` |
| Signed artifact: derived, private, published once | `signed_artifacts`, `SignedArtifactStorage` |
| The worker | `Domain\Finalization\Finalizer`, run by `signport:outbox:work` |
| The publishing transaction | `Domain\Finalization\Publication` |
| Port to the Engine | `Domain\Finalization\FinalizationEngine` (bound to `UnconfiguredFinalizationEngine` until the adapter exists) |
| Request expiry | `Entitlements::releaseExpired` ends the request; the database releases the use |
| Webhook handoff | `outbox_events` rows `signature.signed` and `signature.failed`, held (`available_at = infinity`) |

## 2. States

Attempt: `signing -> signed` and `signing -> failed` are new edges. `signed` is terminal. `reconciliation_required` still resolves only to `failed` or `cancelled`; there is no `reconciliation_required -> signed`.

Finalization: `admitted -> completed -> validating -> published`, and `failed` or `held` from any of the three. `published`, `failed` and `held` never change.

Request: `closed` only by a signed attempt, `expired` only past its deadline with no attempt in flight.

## 3. What the database refuses

Publication is `UPDATE signed_artifacts SET published_at, validation_report_id`. The trigger refuses it unless: the attempt is `signing`, not held, in the current restore epoch and integrity generation; the request is `open`; no global or attempt incident is uncleared; the latest report of the artifact is `completed` and `valid` with a valid signature, the certificate bound and the policy passed; the report's digest equals the artifact's and its expected policy and certificate equal the attempt's; and the finalization is `validating` on that digest. Then `signing -> signed` needs the published artifact, `closed` needs a signed attempt, `captured` needs a closed request with a signed attempt, and `released` needs a cancelled or expired request. Usage settles once.

## 4. D1: lost answers and deadlines

The finalization has an immutable `finalization_deadline` (default one hour, at most half of the Engine's idempotency retention, hard limit 24 h after the result). It does not extend admission (the attempt's own deadline still decides that) and does not revive a cancelled operation. `AttemptOutcomes::expireDue` skips a `signing` attempt whose finalization is live; afterwards the normal `result_deadline` hold applies.

A lost completion answer is repeated with the same key `fin-<attempt>` and the same sealed signature until the artifact is recorded; then the signature is wiped. No path asks the Engine for a second operation. A contradiction, a missing signature, a copy that cannot be verified, a refused validation request, eight unknown repeats or the end of the window hold the attempt (`reconciliation_required`, permanent hold) and the finalization (`held`).

| Outcome | Result |
|---|---|
| completion refused | attempt `failed` (`completion_refused`), request open, use stays reserved |
| validation `invalid` | attempt `failed` (`validation_invalid`), artifact private |
| `indeterminate` or run failed | up to 3 rounds, each with its own stored key, then `failed` (`validation_indeterminate`) |
| `valid` | publication transaction |

A failed attempt does not release the use: the request stays open and another attempt may follow.

## 5. D2: expiry

`releaseExpired` selects requests past their deadline with no attempt that has not ended, locks the request and sets `expired`. The database trigger releases the reservation and revokes unclaimed invitations in that statement; application code never writes a release. A request whose attempt is still `signing` keeps its use.

## 6. Dependencies and open points

- **Adapter over PR #107.** `EngineClient::completePreparation`, `createValidation`, `getValidation` are not in `main`. Once #107 is integrated, an adapter implements `FinalizationEngine` over them: it sorts replies (`Success`, `Rejected`, `Undeclared`, transport) into the port's outcomes, and it sets `certificateBound` and `policyPassed` from the report's own signature entries (`signer_certificate_sha256`, `checks.policy`), never from echoed request fields. Until then the worker waits without counting.
- **A real `valid`.** The synthetic harness answers `indeterminate` (no revocation source). The `valid` path is covered by fixtures only. The 44.1 profile owns a development source that reaches `valid` without relaxing a check.
- **Holder identity (D4).** No holder policy exists in `main` (H-1, PR #101, is not integrated), so publication does not check the holder; the sandbox does not claim it. Before any operational use, the policy (`expected_cpf` for natural persons, synthetic values only here) must be a publication condition and a Protocol field of the validation request.
- **Result endpoint (D3).** `ResultAdmission` is still without a route. The authenticated App signing origin is its intended boundary; the contract is decided with MVP-4b.
- **Retention.** Archive only. Material of `signed` attempts (manifest, request material) is not cleaned up by the terminal-state cleanup yet.
- **Invitation ownership.** The workspace-owned model is kept. A sender who loses membership loses management access at once; a request stays claimable. A future administrator capability for abandoned invitations and incidents needs its own decision and must not open document contents.
- **Webhooks.** Events are durable with their cause and held; delivery, secrets and SSRF-safe sending belong to the webhook milestone.
