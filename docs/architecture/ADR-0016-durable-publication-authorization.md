# ADR-0016 — Durable publication authorization and crash reconciliation

Status: Accepted (06/12/2026, maintainer decision on review finding E7B2-R04). Clarified 07/12/2026 by review verification E7B-REV-07 (normative time at the linearization point, point 3a). Implementation awaiting external review in the E7b Draft PR.

## Context

Since E4 the Engine publishes a signed artifact in three steps: verify everything, write the encrypted artifact durably, then commit `completed` with a compare-and-set fenced by the lease (REV-06, REV-19). A process that dies between the durable write and the commit leaves a `completing` preparation and an unreferenced artifact; `recover_stale` adopts it after re-verifying the CMS and the binding (REV-05), within the deadline `expires_at + grace` (REV-09).

E7b.2 made AD-RB generation depend on the normative context (accepted, authenticated LPA; active policy). Review finding E7B2-R03 moved the last normative check to the instant before the write. Recovery also re-decided the normative context at the instant of recovery. Finding E7B2-R04 showed the consequence: after a crash between the durable write and the commit, an LPA that expired (or a revocation accepted) in the meantime made recovery refuse the adoption. When the E4 deadline passed, the preparation failed and cleanup removed the artifact as an orphan. A legitimate publication decided under a valid normative context was destroyed because of a later, unrelated change.

The opposite shortcut is not acceptable either: adopting any verified artifact without normative evidence would let a publication that was never decided under a valid context, or one decided under a context later shown to be stale, become `completed`.

## Decision

1. **Separate decisions.** The Engine distinguishes:
   - authorization to produce a new signature (preparation and completion: the normative context must be usable *now*);
   - authorization to publish the exact artifact produced (decided once, recorded durably);
   - reconciliation of a durably published artifact after a crash (no normative re-decision, never a new signature);
   - consultation of a completed preparation (unchanged since E4: no normative condition).
2. **Publication authorization record.** Schema migration v3 adds `publication_authorizations` (one row per preparation, `ON DELETE CASCADE`). The row holds a canonical JSON document with:
   - preparation, attempt, completion binding (which covers the external signature hash, certificate and algorithms), lease owner and the state version of the authorization transition;
   - artifact reference, SHA-256 and size;
   - external signature SHA-256 and the frozen signed-attributes digest;
   - policy internal id, generation profile and registry hash of the preparation state v2;
   - LPA SHA-256, accepted sequence and `nextUpdate` of the context authenticated at the decision;
   - `decided_at`, the Engine clock at the decision (operational only).

   The row is authenticated with HMAC-SHA256 under the metadata subkey of the active key, with its own label (`publication-authorization\0v1\0`) and the installation id.
3. **Linearization point.** Under the shared maintenance lock held since the claim, after the CMS was assembled and verified independently:
   1. the normative context is re-authenticated at `decided_at` (E7B2-R03);
   2. one fenced transaction (live lease, exact version, before the deadline, time read after the write lock) records the transition `completing → completing` with the authenticated event `publication_authorized` (version + 1) **and** the authorization row;
   3. the artifact is written durably (temporary file, fsync, link, directory fsync);
   4. `completed` is committed by the same holder, fenced, and only for the artifact named by the latest authorization of the same completion.

   The commit of step 2 is the linearization point. LPA acceptance needs the exclusive lock, so the normative state cannot change between steps 1 and 4 of a live process. A process that dies releases the lock; it can no longer write. An artifact named by an authorization can therefore only have been written under that decision.

3a. **Normative time at the linearization point (E7B-REV-07).** The lock fixes the normative *state*, not *time*. Before this clarification, an LPA, a certificate, revocation evidence or a policy period could end between the re-authentication (step 1) and the authorization transaction (step 2): during the wait for the SQLite write lock, a slow evaluation or a suspended process. The authorization was then recorded at an instant when the context was no longer available. The failure was reproduced with an injected clock.

   **Instants:**

   | Instant | What happens |
   |---|---|
   | `decided_at` | the normative context is evaluated |
   | lock acquisition | `BEGIN IMMEDIATE` returns |
   | authorization instant | Engine clock read **under the write lock**; the same instant used for fencing, lease and deadline (REV-19) |
   | linearization point | commit of that transaction |
   | durable write | the artifact is written durably afterwards |
   | `completed` | committed last |

   **Stability horizon.** After evaluating the context, the Engine computes its stability horizon: the earliest instant ≥ `decided_at` at which any temporal predicate of the evaluation may change value. Each predicate compares the evaluation instant with a constant of the inputs:
   - LPA: `nextUpdate`, `signingTime` and the 90-day cycle;
   - every policy entry: period start, period end and revocation;
   - every certificate that may enter the LPA signer's path (bundle, LPA signature, OCSP responses, anchors): validity;
   - every CRL and OCSP item: `thisUpdate`, `nextUpdate`, revocation and invalidity dates, `producedAt`.

   Evidence instants are also compared by pyhanko-certvalidator, shifted by its default 1 s tolerance, so each counts as three boundaries. Unreadable evidence fails closed (empty window). Over-inclusion only makes the horizon earlier.

   **Check under the write lock.** The authorization transaction requires the authorization instant to lie in `[decided_at, horizon)`. Otherwise it writes nothing (`DecisionWindowElapsed`), and the service reports the current normative refusal (or `SERVICE_UNAVAILABLE`, retry). No PKIX evaluation runs inside the write transaction; the check is a comparison.

   **Semantics adopted:**
   - **Proven:** a context available at `decided_at` stays available at every instant of `[decided_at, horizon)`, because no compared constant is crossed and the state is fixed by the lock. The authorization therefore holds at the authorization instant read under the write lock.
   - **Operational decision:** that instant is the authorization's linearization instant. The commit that follows (microseconds to the fsync, or longer if the process is suspended) only makes it durable. The same convention as the fencing of REV-19.
   - **Limitations:** no guarantee is given about the wall-clock instant of the commit itself, nor about the Engine clock being correct. A clock that goes backwards is refused (`instant < decided_at`). `decided_at` and the window are Engine-clock values, never a trusted timestamp.
   - **Recovery is unchanged:** a durably authorized artifact is reconciled without a new normative decision.
4. **Cross-check with the event chain.** The authorization row must be the one recorded by the **last** `publication_authorized` event of the authenticated chain:
   - a row without the event, or the event without the row, fails closed;
   - an earlier row replayed over a later one fails closed;
   - a row moved to another preparation fails closed.

   Later events (a lease takeover, recovery's own takeover, a rewrap) do not invalidate it. A new completion attempt after a takeover decides again and replaces it.
5. **Recovery matrix.**

   | Case | Behaviour |
   |---|---|
   | A. pending preparation, no artifact | a completion needs the normative context now |
   | B. incomplete artifact (temporary file) | never published nor adopted; removed by age |
   | C. authorization without artifact | nothing signed again; the deadline fails it |
   | D. artifact without matching authorization | never adopted; kept while `completing`, discardable after the deadline |
   | E. durable artifact + matching authorization | reconciled within the E4 deadline, even if the LPA expired afterwards |
   | F. policy revoked after durable publication | only that artifact is reconciled; new completions are refused |
   | G. policy revoked before publication | a retry needs the context now and is refused; no publication under the earlier decision |
   | H. tampered artifact | AEAD, hash, CMS, binding or authorization mismatch: refused, nothing destroyed before the deadline |
   | I. completed preparation | consultation unchanged |
   | J. idempotent retry of a completed operation | returns the exact artifact; no normative condition |

   Reconciliation also refuses an accepted normative state older than the authorization (lower LPA sequence, or same sequence with another hash): a rollback behind the decision.
6. **Retention and cleanup.** No additional reconciliation window is introduced: the E4 deadline `expires_at + grace` stays the only limit, and reconciliation never extends a lease or the deadline. Normative unavailability no longer prevents reconciliation, so it no longer causes the loss of a legitimate artifact. Artifact classes:
   - *recoverable*: `completing`, before the deadline, matching authorization and durable artifact;
   - *awaiting reconciliation*: the same while a lease is live or recovery has not run;
   - *insufficient evidence*: no matching authorization, failed verification — kept while `completing`, never adopted;
   - *provably discardable*: after the preparation became terminal without referencing it (deadline, invalidation after restore); removed by the existing orphan cleanup under the write lock.

   The authorization row is removed with its preparation (purge). Rewrap re-authenticates it with the active key in the same transaction as the event chain. Key retirement counts its MAC key as in use.
7. **Not a timestamp, not normative evidence.** The authorization records an operational decision of this installation. `decided_at` is the Engine clock. It is not a trusted timestamp, not proof of the signing time and not historical evidence of conformance towards third parties.

## Alternatives

- **Keep re-authenticating at recovery and quarantine the artifact after the deadline** (option 1 of the E7b review): rejected. It needs a new retention state and protection of keys against early retirement, and it still cannot reconcile the original operation.
- **Adopt any verified artifact without normative evidence:** rejected (it would accept publications never decided under a valid context).
- **Store the authorization in existing columns** (`artifact_*` during `completing`, event reasons): rejected. It overloads semantics that cleanup, retention, purge and the P0 view rely on, and there is no authenticated place for the normative identity.
- **Encrypted side file next to the artifact:** rejected (no transactional ordering with the fenced state).
- **Additional reconciliation window after the deadline:** not needed once reconciliation no longer depends on the normative context; rejected to keep REV-09.

## Security and licensing impact

- No new dependency. P0 contracts, OpenAPI and JSON Schemas are unchanged (the authorization is internal; `completed` keeps its meaning).
- Schema v3 is refused by the E6 Engine ("schema newer"); the E3–E4 Engine refuses the catalog format 4 label. Every earlier Engine is excluded from an upgraded directory.
- The completed version gains one event (`publication_authorized`). The event chain, row MAC, fencing, compare-and-set and deadlines are unchanged.
- Residual risks:
  - a coordinated restore of the database (rows, chain, authorization and catalog together) is not detected (REV-02/REV-04);
  - recovery must run at least once per E4 grace window, or the preparation fails at the deadline (unchanged since E4);
  - the lock invariant of point 3 assumes the single-host local filesystem of E3–E4.

## Consequences

- Recovery no longer needs the policy bundle. It needs the keys, the preparation state and the artifact.
- Repository-level callers must authorize a publication before `mark_completed`.
- External anchoring of Engine state (P1.5) remains the mitigation for coordinated rollback.

## Validation evidence

- Tests: `apps/engine/tests/integration/test_e7b2_rollback_publication.py` (matrix A–J, crash points, rewrap and retirement, concurrent recovery and cleanup, retention); regressions in `test_e7b2_adrb.py` (`test_durable_artifact_survives_lpa_expiry_before_recovery`, `test_revocation_after_durable_publication_allows_only_reconciliation`).
- E7B-REV-07: regressions `test_lpa_expiring_between_reauthentication_and_authorization_is_refused`, revocation evidence, LPA signer certificate and policy revocation variants, `test_repository_checks_the_decision_window_under_the_write_lock`, horizon unit tests.
- Targeted mutations: battery `mutate_e7b2r.py` (series A, T).
- Review record: `docs/architecture/notes/P1-E7b-review.md`.
