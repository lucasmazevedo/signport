# P3-D2b — implementation record

**Status: IMPLEMENTED on branch `feat/p3-d2b-release-gate` (PR #89, draft), development-validated on synthetic evidence, one independent security review done. NOT integrated: it stays unmerged until the maintainer's decision. Not formally accepted. Not an operational risk acceptance.** Controlling documents: [ADR-0019](../architecture/ADR-0019-p3-d2b-release-gate-and-trust-store-format-2.md), [design and decisions M1 to M9](P3-D2b-revocation-design.md), plan P3 §6.4 and §7 D2b. Base: `main` `8017cc8`.

Preserved: `StageGates.OperationalSigning` is `false`; the operational PKCS#11 list is empty; protocol 1 and 2 and every schema are unchanged; no protocol error code was added (a refused release is `INSTANCE_UNTRUSTED`); P2 formal acceptance counts are unchanged; no D3, D4 or D5 work.

## 1. What was implemented

| Piece | Where |
|---|---|
| Trust store format 2: store identity, generation, a random pin per key, strict closed parse | `SignPort.Security/TrustStore.cs` |
| `trust.anchor` (store identity, highest generation, migration mark): written second, read first, by temporary file and rename | `TrustAnchor.cs`, `TrustStore.cs` |
| Reconciliation rules of store and anchor (design §5, §6), second look at the pair before refusing | `TrustStore.Reconcile`, `ReadSnapshot` |
| Pin carry-over by the store itself (same installation, issuer and key), never from a change | `TrustStore.WithPins` |
| Binding of an operation to the pin that verified its authorization | `Verification.Binding`, `TrustSnapshot.BindingFor/Holds` |
| Second verification must return the same pin before consumption; two reads without the lock after consumption and before signing | `SigningPipeline.Run`, `Revoked` |
| Release gate: the last step of `Run`, `trust.lock` held for one read, total deadline 3 s, checks neither the signing deadline nor expiry | `ReleaseGate.cs`, `TrustStore.Authorize` |
| `trust migrate [--wait n]` (signing turn, then store lock; no change if the turn is not obtained) and `trust recover --confirm` (empty store, nothing restored) | `TrustCommandLine.cs`, `TrustStore.Migrate/Recover` |
| `removeTrust` compares the pins of the confirmed record | `TrustActions.cs` |
| Format 1 stays readable and writable as format 1, with no pin identity: nothing is signed under it | `TrustStore.Update`, `SigningPipeline.Verify` |

## 2. What is guaranteed, and what is not

**G1.** A removal committed before the release decision prevents the release of a result bound to the removed pin, including a removal followed by enrollment of the same key (a new pin). The decision is taken under the same lock every writer holds for its rename, so a removal and a release are ordered by lock acquisition.

Distinguished events: the signature is **produced** (in memory), its **release is authorized** (the gate; the only thing decided here), it is **handed off** (the frame is written, outside every lock, for an unbounded time if the browser stops reading) and **received**. A removal committed after the decision does not recall the frame; a lock cannot guarantee delivery. Single consumption is unchanged: an authorization is consumed at most once, also when its result is discarded, and is never reusable.

**Outside the initial guarantee (decision M4, ADR-0019).** Malicious rollback by software of the same OS user (it can edit the anchor too), restore of a whole directory (profile backup, folder copy), machine or VM snapshots, and the crash residual between the store rename and the anchor write. Hosts built before this stage have no gate, ignore the anchor and fail closed on format 2; processes already running that are past their second trust check finish as before. `trust migrate` covers this logon session only. No TPM, privileged service, remote anchor or commercial dependency was introduced. **A separate threat-model decision is mandatory before D5.**

## 3. Deviations from the design text, recorded

- The generation fast path of the gate (equal store identity and generation: release without comparing) was **not** implemented: the gate always compares the pin, which is the correct and simpler check; the generation is used for the anchor only.
- An anchor write that fails after a committed store write is swallowed (the store is the commit); the anchor lags by one generation, the residual above. The design said an ordinary write that dies between its two files has that residual; this makes a failed write the same case instead of reporting a taken removal as failed (review L3).
- The browser host (gate and removal) may create the empty `trust.lock` file and, in `Update`, the data directory, with `OpenOrCreate`: the one write outside removal that a browser-launched host performs. It holds no trust data.
- A pair of store and anchor that does not match is read once more before it is refused (review L1, N1).

## 4. Validation (candidate `b56dd0b` and its predecessors)

Evidence is read from the CI logs, not inferred from a green job; the verbose test reporter names every test.

- Quick CI of the review-fix commit `2306147`: 10 jobs, all success (`protocol`, `integration`, `check`, `hub`, `engine`, both `desktop` jobs).
- **Desktop Core tests 531 on Linux and on Windows, 0 failed** (Linux 2 skipped: the Windows ACL test and the Windows-only anchor test; Windows 11 skipped: SoftHSM). Windows tests 62, 0 failed. Per class on both runners: `RevocationTests` 30, `TrustStoreFormat2Tests` 46, `TrustMigrationCommandTests` 15, `TrustActionTests` 24, `TrustStoreTests` 22, `ProvisioningTests` 33, `VerifierTests` 30, `PipelineTests` 52, `ConsumeTests` 38, `ProtocolTests` 65, `CallerPolicyTests` 22, `SchemaParityTests` 15, `ArchitectureTests` 10, `SessionTests` 5; on Windows also `NativeHostTests` 6, `TrustRemovalWindowTests` 5, `FocusSpikeTests` 2.
- The matrix of the design: removal and removal plus identical re-enrollment before and during consent, during and after consumption, during key opening, during `SignHash` and after it; the gate waiting for a removal that holds the lock and a removal waiting for a gate that holds it (barriers, no sleeps); cancellation while the gate waits; the deadline; a store that turns inconsistent, rolled back, loses its anchor or its file; a format 1 store; a signature slower than the signing deadline and the expiry; a consumed authorization that stays consumed; concurrent writers (8 processes); a lock holder that is killed; interrupted migration at each step; recovery to an empty store; stray temporary files; old-format behaviour against a frozen copy of the old reader; storage failures.
- `negative-controls.sh`: 3 controls ran on each runner and failed as required. `tests/integration/p2_signing.py run`: the product pipeline with the new store and the real gate against the real Hub and Engine released 5 operations (`OK`) and refused replay, expiry, revocation, a declined consent and removed trust as before.
- Mutation campaign (Linux only: the workflow's mutation step runs on Linux; **no Windows mutation campaign exists**, so none is claimed): see the PR for the final run. 25 mutants are new in this stage (gate refusal ignored, gate without the lock, signing deadline at the gate, second verification not compared, checks omitted, incomplete binding, pin by key id, pin regenerated or kept for other material, reader order, missing anchor accepted, generation and store identity not compared, format 1 beside a plain anchor, migration mark, recovery stray copies and generation, migration without the turn, recovery without confirmation, pins in the removal re-match, second look, duplicate pin identifier, generation lower bound, gate failure log). One D2 mutant (`key coordinates not re-matched`) became redundant for format 2 stores (the pin changes with the key material) and is kept killed by a format 1 test.

## 5. Independent security review (one, focused, read-only)

Verdict **accept with changes**; no blocker, nothing material. Release linearization, cross-process synchronization, pin identity, single consumption and the browser path were found sound. Findings and disposition:

| ID | Finding | Disposition |
|---|---|---|
| L1 / N1 | a migration between a reader's two reads looked like a rollback and the CLI pointed at the destructive recovery; the guard could never succeed | fixed: the pair is read once more on any mismatch; test with the read seam |
| L2 | the migration failure message said nothing was changed after a partial write | fixed: it says the store may be partly migrated and to run the migration again |
| L3 | a removal reported failed after its store write was committed (anchor write failed) | fixed: the store is the commit; see section 3 |
| L4 | a gate failure (busy lock, inconsistent store) was logged like a revocation | fixed: logged as a store rejection; the code to the browser is unchanged |
| L5 | the gate deadline used the wall clock | fixed: monotonic clock; documented overshoot of one pause |
| L6 | no negative tests for the format 2 only parse rules or the gate without a data directory | fixed: nine corruption cases (kind of refusal checked), the missing directory case and mutants |
| N2 | the browser host creates `trust.lock` (and the directory in `Update`) | documented (section 3) |
| N3 | the data directory is not flushed after a rename (hypothesis: a power loss could persist the anchor but not the store, a false lockout, fail closed) | not reproduced; recovery is the way out; open |

No delta review was done: the corrections after the review read the files again, change a message and a log, move a clock and make an anchor failure not fatal after a committed store; none changes the gate, the binding or a trust boundary.

## 6. Remaining obligations

- **Not integrated:** the maintainer decides on PR #89.
- **Physical and operational:** the real PIN and provider windows and A3 behaviour (cancellability, protected authentication path) with the gate; Windows 11 evidence of the removal window; neither was run. No hardware campaign was repeated.
- **Before D5:** the separate threat-model decision (decision M4); D2b implemented and validated.
- **Open:** the directory flush (N3); a Windows mutation campaign would be a CI change; the optional cancellation observer is deferred (decision M5).
- Hosts of earlier builds that are already past their second trust check, and other logon sessions, are not covered by `trust migrate`.
