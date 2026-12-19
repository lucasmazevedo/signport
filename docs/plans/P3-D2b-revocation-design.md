# P3-D2b — revocation of in-flight operations: design recommendation

**Status: APPROVED for development implementation by the maintainer on 19/12/2026, with decisions M1 to M9 recorded in section 11 and in [ADR-0019](../architecture/ADR-0019-p3-d2b-release-gate-and-trust-store-format-2.md). Not implemented by this document; not operational risk acceptance; not formal acceptance.** Revised after one independent security review (section 12). Base `main` `ea417f4`. Scope: plan P3 §6.4 and P3-Q9. `OperationalSigning` stays `false`, the PKCS#11 list stays empty, single consumption is unchanged. Implementation is a separate stage (branch and PR), not merged before its own security review and the maintainer's decision.

## 1. Facts verified in the code (not assumed)

- `SigningPipeline.Run` verifies trust (reads the store) **before consent** and again **after consent, before consumption**, and never again. After the second read it runs: consumption (network, up to 10 s), certificate re-read, key opening, `SignHash` (5 s budget), `VerifyHash`, and returns the signature. Nothing re-reads trust after the second read.
- The result is returned through `Dispatcher` to `HostSession`, which writes it to stdout with `Frame.Write`. The write can block while the browser does not read.
- The signing turn is `Local\SignPort.Signing`: a named mutex **per logon session**. It does not serialize two sessions of the same user, while the trust store is per user. The turn is released when `Run` returns, before the result is written.
- `TrustStore.Update` serializes writers with `trust.lock` opened `FileShare.None`, loads, writes `trust.json.<guid>.tmp`, and renames it over `trust.json` (atomic). Readers (`Load`) take no lock and see the old or the new file. An unreadable store makes `Update` throw before any write.
- Store format 1 is `{"version":1,"instances":[...]}`. `Parse` accepts exactly the members `version` and `instances` and exactly `version == 1`. Any other shape throws `TrustStoreException`; the pipeline maps that to `INSTANCE_UNTRUSTED` (nothing is signed).
- Writers of the store today: `TrustProvisioner` (the `trust` command) and `TrustActions.Remove` (browser, D2). Pinned by `ArchitectureTests`.
- No signer is composed in a product host (`StageGates.OperationalSigning` is `false`), so none of the paths below runs operationally yet.

## 2. Vocabulary and the guarantee

| Event | Meaning |
|---|---|
| **S** produced | the key signed; bytes exist only in the host's memory |
| **R** release decision | one atomic decision, taken under the release gate (section 3), that the bytes may be handed off |
| **D** hand-off | the host writes the frame to stdout; the bytes now belong to the browser |
| **E** delivery | the extension, the page and the Hub receive and use them |

**G1 (the promise).** No result is *authorized for hand-off* (R) for an operation whose verified key pin was removed by a removal that committed before R's linearization point. Such an operation ends with no result; its authorization, if already consumed, stays consumed.

**What G1 does not promise:**
- A removal that commits **after** R does not stop the hand-off or the use of the result. `removeTrust` returning success means "no further release decision will be taken by a host that implements this design for this pin", not "no signature is on its way". Hosts built before this design have no gate (section 6), and a store in the legacy format (section 6) gives them no promise either.
- R is not D. After R the host writes the frame, outside any lock. A lock cannot make the write happen, cannot make the browser read it, and cannot revoke bytes already handed off. The path R to D includes serialization, framing and a pipe write whose duration is **unbounded** (the browser may stop reading), so a hand-off can happen minutes after `removeTrust` reported success; the host may also crash or the pipe may close between them, and then the result is lost (the authorization is consumed: the Hub reconciles, as today).
- Changes to the store that do not go through `TrustStore.Update` (editing or deleting the files by hand, restoring a copy) are not ordered by the lock. The operator commands `trust migrate`, `trust recover` and `trust reset` must take `trust.lock` like any writer.
- Nothing here stops a signature the hardware is already producing; it is discarded at R.
- A signature delivered (E) cannot be revoked.

## 3. Linearization point and the release gate

**One cross-process lock, no new mechanism: `trust.lock`.** The release gate takes the same writer lock that removals take, reads the store, decides, and releases. Both the removal commit (the rename) and the gate's read run under it, so they are totally ordered by lock acquisition:

```
gate:   acquire trust.lock → Load → compare binding → set released=true (in memory) → release lock
remove: acquire trust.lock → Load → filter → write temp → rename → release lock → report success
```

- If the removal holds the lock first, the gate's `Load` sees the post-removal file: R is refused.
- If the gate holds the lock first, R is taken before the removal commits; the removal commits later.
- **Linearization point of R = the instant the gate's `Load` completes under the lock**; of a removal = its rename. After the gate returns, the host takes no further revocation check on that result.
- Without the lock a read at t1 and the hand-off at t4 can straddle a removal committed and reported at t2 < t4; holding the lock from the read through the in-memory release flag is what closes that gap.
- The lock is held for one bounded store read (milliseconds), **never** during consent, network, PIN, key opening, `SignHash`, `VerifyHash` or the stdout write. A new `ArchitectureTests` check pins that the gate is called only after `SignHash` returns.
- The gate has **one total deadline** (proposal: 3 s) covering the lock wait, the store read and its retries; it does not use `Load`'s 10 s sharing-violation retry loop (an antivirus scan can hold the file). On timeout, I/O error, unreadable store or an anchor violation (section 5) it **fails closed**: the result is discarded and the operation ends with `INSTANCE_UNTRUSTED` (the code the pipeline already uses for store failures; no new code, no contract change).
- No lock ordering problem: the gate holds only `trust.lock`; `removeTrust` never takes the signing turn; the turn is acquired before the gate and released after it.
- Why not the signing turn or a named mutex: the turn is per session and is not waited on by `removeTrust` (a plan P3 §6.4 requirement); `Local\` mutexes do not span sessions, `Global\` ones need privileges. The file lock spans sessions and is released by the OS when a process dies.

**Placement.** The gate is the last step of `Run`, after the existing `VerifyHash` and while the turn is still held. A variant that runs the gate in `HostSession` immediately before `Frame.Write` shrinks the R to D window by the serialization time only (microseconds) and costs plumbing through `Dispatcher`; recommendation: keep it in `Run`, and document the window honestly.

**What the gate checks, and what it must not.** The binding (section 4) and the store's consistency (section 5), plus `Withdrawn` and cancellation, which the pipeline already checks after `SignHash` (`SigningPipeline.cs:183`). It must **not** run the existing `Stop` check: `Stop` refuses when more than 5 s have passed since consumption, and the PIN is collected *inside* `SignHash` (the PKCS#11 login and the CNG provider window), so `Stop` at the gate would discard every signature whose PIN took longer than 5 s and burn its authorization. `SignDeadline` limits when signing may **start**, not when the result may be released. Decision M8: no new expiry check after signing; the existing authorization expiry semantics are preserved (the authorization was consumed before the key was opened).

**Earlier checks (defence in depth, not guarantees).** Add non-locking reads after consumption, before key opening, and before `SignHash`, using the same binding comparison: they avoid prompting for a PIN or using a key for a pin that is already gone. A removal that commits between any such check and the gate is caught by the gate. These checks read without the lock, so they follow the reader order of section 5.

**Boundary table (what a committed removal does, by where it commits):**

| Removal commits | Result |
|---|---|
| before validation or during consent | refused at the first two reads (unchanged); nothing consumed |
| after the second read, before or during consumption | the authorization **may be consumed** (network call, no lock); the post-consume check or the gate refuses the result; the consumed authorization stays consumed. A removal followed by re-enrollment before the second read is refused **before** consumption (section 4) |
| before key opening, during provider or PIN interaction | the post-consume check refuses before the key opens; a PIN window already open cannot be cancelled by this guarantee (optional watcher below) |
| during `SignHash` | the hardware finishes; the bytes are discarded at the gate |
| after `SignHash`, before the gate | refused at the gate |
| after the gate (R taken) | the result is released; removal cannot stop it |
| after D | nothing: a delivered signature cannot be revoked |

**Optional, outside the guarantee:** a `FileSystemWatcher` (or poll) on `trust.json` per in-flight operation that cancels the consent or PIN window when the pin disappears. It can only improve responsiveness; it is never relied upon. Decision M5: deferred; it may be evaluated later as a usability enhancement.

## 4. Entry identity: `pin_id` and `generation`

**Problem.** The operation verified a JWS with key K of installation I. If I is removed and re-enrolled with the same issuer, instance id and key, a comparison by content (kid, key, thumbprint) would find the pin again and revive an operation started before the removal.

**Proposal (store format 2, to be approved before implementation):**

```
{ "version": 2, "store_id": "<uuid>", "generation": <uint64>,
  "instances": [ { "instance_id", "issuer",
                   "keys": [ { "jwk": {...}, "thumbprint": "...", "pin_id": "<uuid>" } ] } ] }
```

- `pin_id`: a random 128-bit identifier (CSPRNG, no custom primitive) created by whoever creates the pin (`trust add`, `trust add-key`, migration). Removal of the instance or of the key removes the pin; re-enrollment creates **new** pin ids. An operation binds to `(store_id, instance_id, issuer, pin_id)` taken from the record that verified its JWS; the verifier's `Verification` carries it (today it carries the instance and the claims). **Which verification binds:** `Run` verifies twice (`SigningPipeline.cs:61`, the record shown in the consent window, and `:114`, which authorizes consumption). The binding is taken from the **first**, and the second must return the same `pin_id` and `store_id`, otherwise the operation is refused **before consumption**: otherwise a removal and re-enrollment while the consent window is open would pass the second read with a new `pin_id` and the gate would refuse only after the authorization was burnt (or, if the binding came from the second read, the operation would go ahead on a pin the user never confirmed). The binding and the generation come from the same snapshot.
- `generation`: incremented by every successful `Update`. Used (a) as a fast path in the gate (equal `store_id` **and** generation: unchanged, release) and (b) for rollback detection (section 5). Correctness of G1 does **not** depend on it: the gate also accepts a changed generation if the same `pin_id` is still present in the same installation.
- `store_id`: random, created when the store is created or migrated; detects replacement of the whole store.
- Every code path that rebuilds a record (rotation in `TrustProvisioner`, the removal filter, `Serialize`) must carry existing `pin_id`s through unchanged; a `pin_id` is never derived from the key content and never regenerated on write.
- `removeTrust` (D2) re-checks the stored record under the lock by content (issuer, instance id, key set). In format 2 the comparison also includes the `pin_id`s: a removal that was confirmed on a record that was since removed and re-enrolled is abandoned (`INSTANCE_UNTRUSTED`), never applied to the new enrollment the user did not see (plan §6.2).
- An unrelated change (another installation added or removed, a rotation that adds a key) does not abort an in-flight operation. Removal of the pin, of its installation, or of its key does.
- Rejected alternatives: binding by content only (revivable); a store-wide generation as the only binding (aborts every in-flight operation on any unrelated change: safe, but an availability cost with several installations); an in-flight operations registry file (stale entries after a crash, a new write surface for the browser path).

## 5. Rollback

Three different threats, three different answers:

| Threat | Covered? |
|---|---|
| Removal followed by re-enrollment | **Yes**: new `pin_id`s (section 4) |
| Accidental rollback of the store **file alone** (a copied older `trust.json`) | **Detected, fail closed**, by a high-water record |
| Restore of the **whole directory** (profile backup, VM snapshot, folder copy): the anchor goes back with the store and still matches | **Not detected.** Needs a stronger anchor (below) |
| Deliberate rollback by software running as the same OS user (it can also edit the high-water record) | **Not prevented.** Requires a stronger anchor |

**High-water record.** A second file, `trust.anchor`, in the same directory: `{store_id, generation, migrating}`, written only by writers, under the same lock, **by temporary file, flush and rename** (never in place: a torn anchor would read as unreadable and lock out every reader), **after** the store rename. Rule at every read that matters (the gate, the pipeline reads, `getTrustStatus`): `store.store_id == anchor.store_id && store.generation >= anchor.generation`, otherwise the store is **inconsistent** and nothing in it is used. Readers never write the anchor (the browser path keeps writing only for removal).

**Reader order (readers take no lock).** A reader must read the **anchor first, then the store**. A writer renames the store and then the anchor, so a reader that read the anchor at g-1 finds the store at g or later (accepted); a reader in the opposite order could see store g-1 and anchor g, a false "inconsistent" that would burn an authorization when it happens at the post-consumption check. As a second guard a reader that sees the store behind the anchor re-reads the anchor once before failing.

**Residual of the ordinary write.** A crash between the store rename and the anchor write leaves the anchor at g-1. If the store is then rolled back to g-1, the next writer produces g from the rolled-back content and moves the anchor to g: the lost change is never detected. Writing the anchor before the rename would instead produce a false lockout after a crash and the reader race above. Decision M4 accepts this residual for the initial guarantee: it is listed with the whole-directory restore under "needs a stronger anchor".

**Recovery is explicit and never restores trust.** `trust recover` (operator command, new binary, under `trust.lock`) **deletes** the offending store, anchor and stray temporary files (a moved-aside copy would be exactly the backup that can hold revoked pins; a stray `trust.json.<guid>.tmp` is one too, and today only `Update`'s own temporary file is removed: cleaning stray ones under the lock is new behaviour with its own test), creates an **empty** store with a new `store_id` and a generation above the anchor, and the operator re-enrolls out of band (`trust add`, with the issuer verification that already exists). It never offers to keep or merge the rolled-back content.

**A missing anchor is not completed from the store.** A format 2 store with no anchor is **inconsistent** and goes to `trust recover`: it may be a mature store whose anchor was deleted next to an older restored store, and completing it from whatever store is on disk would accept the rollback. The only exception is the marked state of an interrupted migration (section 6).

**Guarantees that need a stronger trust anchor (stated, not provided):**
- "A revoked pin never reappears" and G1 itself hold against faults and against a process that does not edit the store files, **not** against a hostile process of the same user, a restore of the whole directory, or the ordinary-write crash residual above.
- A stronger anchor means a place the user's own software cannot write: a value written by an elevated installer or service (machine scope), a TPM NV counter, or an online signed revocation epoch from the Hub. Each has cost, a new trust root, or a Hub dependency (SPEC says no central server required). None is proposed for this stage; the maintainer should decide whether the threat is in scope for P3 before D5.

## 6. Migration, old hosts, interrupted migration, downgrade

**Old binaries fail closed on format 2.** The current `Parse` rejects version 2 and the new members, so an old host or an old `trust` command that finds a format 2 store cannot read it, cannot sign, and (because `Update` loads before it writes) cannot overwrite it. This is a property of the code already shipped; the design needs the new lock behaviour to be **compatible**: format 2 keeps `trust.lock`, `FileShare.None`, and the load-before-write rule, so an old writer racing a migration is serialized and either finishes first (and is carried over) or finds format 2 and refuses.

**Who migrates (decision M1, recommendation):** an explicit operator command `trust migrate`. The browser-launched host **never migrates** and never writes except for removal. A new host that finds format 1 treats it as read-only legacy: `getTrustStatus` works, `removeTrust` removes from the format 1 file keeping format 1, signing is refused with `INSTANCE_UNTRUSTED` until the operator migrates. Rationale: the guarantee needs `pin_id`s from the start of an operation; migrating from the browser path adds a writer and a surface for no gain while no operational deployment exists. The alternative (lazy migration by the first browser host) is simpler for users and widens the browser write surface; rejected here, but a legitimate maintainer choice.

**`trust migrate` steps.** First the operator command takes the signing turn `Local\SignPort.Signing` with a bounded wait (section below), then `trust.lock`, in that order (the order the gate uses, so no lock cycle; the rule that `removeTrust` never waits on the turn does not apply to this operator command). Under the lock: load format 1 (unreadable: stop, change nothing); build format 2 in memory with random `pin_id`s, `store_id` S and generation 1; **verify the round trip** (the set of instance id, issuer, kid, x, y, thumbprint is identical); write the anchor `{S, 1, migrating: true}` (temporary file, flush, rename); write the store temporary file and flush; rename it; rewrite the anchor with `migrating: false`. No automatic backup of the format 1 file is left behind, because a backup may hold pins revoked later and restoring it would silently restore revoked trust; an operator who wants one copies it by hand. Stray temporary files are removed under the lock.

**Crash points.**

| Crash after | State | Behaviour |
|---|---|---|
| temp file written | format 1 intact, stray `*.tmp` | nothing changes; the stray file is ignored and deleted by the next writer |
| the migrating anchor written, store still format 1 | format 1 intact plus an anchor marked `migrating` | format 1 is the pre-migration truth: legacy read-only mode; `trust migrate` runs again from the start |
| store renamed, before the final anchor rewrite | format 2 store plus an anchor `{S, 1, migrating: true}` with the same `store_id` | readers accept it (the rule of section 5); `trust migrate` clears the mark. A rollback to the old format 1 file inside this narrow window would be taken for an interrupted migration: a residual of the same class as the others in section 5 |
| anchor rewritten | complete | normal |
| any other format 2 store without an anchor, or an anchor that does not match | inconsistent | `trust recover` only, never completed from the store |

**Already-running old host processes.**

| Old process state when the store becomes format 2 | Effect |
|---|---|
| before its first trust read | the read fails closed: nothing consumed |
| between its two reads | the second read fails closed |
| after its second read (consuming, key open, signing) | **not covered**: the code already running has no later check; it finishes and delivers as it does today |
| an old `trust add/remove` racing the migration | serialized by `trust.lock`: carried over, or refused |
| an old `trust remove` after the migration | refused (cannot read format 2): revocation needs the new binary |

What is bounded is the **start of signing**: the turn wait and the consent window end by `min(exp, now + 300 s + 30 s skew)` from when the host began the request, then up to 10 s for consumption and 5 s for the checks before `SignHash` (about 345 s, to be confirmed by a test). **Completion and hand-off are not bounded**: `SignHash` has no time limit because the PIN window or protected path is inside it, and the stdout write can block indefinitely. The time figure alone therefore does not make the migration safe. Mitigation: `trust migrate` takes the **signing turn** with a bounded wait before the lock. An old process holds the turn from before consent until `Run` returns, so the migration starts only when no old process **of this logon session** is between those points; it is an operator command, it does not change `removeTrust`. Not covered, and documented in the command's output: other logon sessions of the same user (the turn is `Local\`), and the window between `Run` returning and the frame being written. G1 applies fully to operations that start after the migration. A process that never exits keeps failing closed for new requests (its next read fails), so it can only finish what it had already started.

An old binary also ignores the anchor: a format 1 file restored from before the migration can be read and used for signing by any old binary still installed or running. New hosts are safe (format 1 next to an anchor is inconsistent), the old ones are the exposure of this paragraph.

**Downgrade.** Unsupported after migration. A supported way back is `trust reset` plus re-enrollment in the old binary. Never "restore the format 1 backup": it can contain revoked pins. If a format 1 file appears next to a format 2 anchor (`store_id` or generation mismatch), the store is inconsistent and fails closed until `trust recover`.

## 7. Failure behaviour

- **Store unreadable, lock timeout, anchor mismatch at any check or at the gate:** fail closed, result discarded, `INSTANCE_UNTRUSTED`. The consumed authorization stays consumed.
- **Write failure in a removal:** the old store remains (temp plus rename), the removal reports `INTERNAL_ERROR` (D2 behaviour); nothing is half removed. The anchor write failing after the rename leaves the store ahead of the anchor (safe).
- **Crash of a host between R and D:** the result is lost; the authorization is consumed; the Hub reconciles. A lost result is never re-signed in the same attempt.
- **Cancellation:** the existing `CancellationToken` (the end of the pipe) is checked before the gate; a cancellation after R does not recall the frame.
- **Time bounds:** a bounded store read must fit the 5 s `SignDeadline`: the gate's 3 s lock wait plus one read must not push a result past it; the gate checks cancellation and `Withdrawn` only, with the single total deadline of section 3, and never the 5 s `SignDeadline` (section 3).

## 8. Single consumption

Unchanged. Consumption has no lock and happens before key use; a removal that commits after the second read can burn an authorization whose result is then discarded. That is accepted: a consumed authorization is never reusable and never re-consumed, and the user retries with a new authorization. The Hub's state for the attempt (consumed, no completion) is the Hub's reconciliation case that exists today. No change to the Hub, the claims or the consume contract.

## 9. Deterministic tests and mutations (proposal)

Seams already exist as interfaces (`IConsentPrompt`, `IAuthorizationConsumer`, `ISigningKeys`, `ISigningKey`, `OperationTurn`); the design adds one, `IReleaseGate`, with a decorator that exposes barriers before the lock, inside it and after it. No sleeps as synchronization: each case uses explicit barriers (a semaphore the test opens).

- Removal committed: before consent; during consent; after the second read and before consumption; during consumption; after consumption; before key opening; during key opening; during `SignHash`; after `SignHash` before the gate; **inside the gate window** (the removal must block until the gate leaves); after the gate. Expected result per row of the table in section 3.
- Removal then re-enrollment of the same issuer, instance id and key: the old operation is refused.
- Two operations on different installations: removing one does not abort the other.
- Two processes: one holds the gate (a mode of a **test executable**, never of the product `NativeHost`, that takes the lock and waits for a signal), the other removes: the removal waits and commits after the release; and the reverse.
- Concurrent removals and a rotation; store write failure (read-only directory) during removal; crash between rename and anchor (kill a test host); migration crash points (kill at each point); format 1 store with a new host; format 2 store with the current build (old parser) fails closed and is not overwritten; anchor behind, anchor ahead, `store_id` mismatch, rollback of generation; `trust recover` leaves an empty store; no authorization reuse after an abort; no result bytes in the response of an operation refused at the gate.
- Further cases from the review: a fake `ISigningKey` that takes longer than 5 s inside `SignHash`: the result is still released; removal and re-enrollment while consent is open: nothing is consumed; an unrelated write between a reader's anchor read and its store read: the reader does not fail; a torn or deleted anchor; format 2 at generation 5 with no anchor refused by `trust migrate` (goes to `recover`); stray temporary files cleaned under the lock; `trust migrate` waits for an old-format pipeline stopped at a barrier inside `SignHash`; `removeTrust` abandoned when the record was re-enrolled during its window; a whole-directory restore recorded as a **known residual** test (it passes the check, by design); rotation keeps every `pin_id`.
- Architecture tests: the gate is called only after `SignHash`; no store lock, `Update` or gate inside the provider and PIN scopes; only the provisioner, `TrustActions` and the migration write the store; the browser host never calls migration.
- Mutants (one per material check): the full `Stop` run at the gate; the binding taken from the second verification without the equality check; the reader reads the store before the anchor; the anchor written in place; a missing anchor completed from the store; `pin_id` derived from the key content or regenerated on `Serialize`; the fast path comparing generation without `store_id`; `trust migrate` without the turn; gate omitted; gate reads without the lock; binding by kid only; binding by generation only; `pin_id` reused on re-enrollment; check placed after release; lock held across `SignHash`; anchor floor ignored; anchor raised before the store rename; migration skipping the round trip; format 1 accepted for signing by the new host; recovery keeping old content.
- Hardware-only (pending, unchanged): real PIN and provider windows, A3 cancellability, protected authentication path.
- Affected P2 evidence to re-establish: D2 (trust store, provisioning, pipeline: accepted, so the rerun matters), D4 (consent, consume, final checks) and D6 (cross-process replay) integrated and not accepted, D5 where the PKCS#11 path is involved. Rerun: `TrustStoreTests`, `ProvisioningTests`, `VerifierTests`, `PipelineTests`, `ArchitectureTests`, `SessionTests`, `ConsumeTests`, `p2_signing.py`, `negative-controls.sh`, the mutation entries of the store, provisioner, verifier and pipeline, plus the new ones.

## 10. Can D3 proceed before D2b is implemented?

**Yes, after this design is approved, under conditions.** D3 (onboarding and revocation in the options page) uses `getTrustStatus` and `removeTrust` of protocol 2, whose contract does not change with the store format (the target is issuer and instance id, the answers are the same). D3 must: not promise that revocation stops operations in progress or revokes a delivered signature (copy: removal affects future operations); not relay `signHash`; not depend on `pin_id` or `generation`; treat a store that fails closed (`INTERNAL_ERROR` from the status) as an error, never as "untrusted"; map the new store states (inconsistent, migration incomplete, format 1 legacy) to "the operator must run `trust migrate` or `trust recover`"; and never offer migration, recovery or re-enrollment from the browser.

**D5 stays blocked until D2b is implemented and validated, and until the separate threat-model decision that decision M4 requires (the stronger-anchor question) is made.** D5 is the first stage that carries `signHash` from a page and so the first that can sign operationally; G1 is its revocation guarantee, and the gate, the identity and the migration must exist and pass the tests above first. D4 (bridge without signing) is also independent of D2b.

## 11. Maintainer decisions (19/12/2026)

| ID | Decision |
|---|---|
| M1 | Explicit migration through `trust migrate`. No automatic migration from a browser-launched host. |
| M2 | Trust store format 2 with `pin_id`, `generation`, `store_id` and `trust.anchor` (section 4 and 5). |
| M3 | A refusal by the gate reuses `INSTANCE_UNTRUSTED`; no new protocol error code and no registry change. |
| M4 | Malicious rollback by the same OS user, restore of a complete directory and machine snapshots remain **outside the initial G1 guarantee**. These limits are documented in section 5 and in ADR-0019. No TPM requirement, privileged service, remote trust anchor or external commercial dependency is introduced. This is **not** an operational risk acceptance; a separate threat-model decision is mandatory before D5. |
| M5 | The optional cancellation observer is deferred; it may be evaluated later as a usability enhancement, and correctness must not depend on it. |
| M6 | The bounded three-second release gate is approved. Migration messaging must stay accurate: the existing signing-start deadline does not bound completion or delivery. |
| M7 | The gate sits in `Run`, with coverage of every signing result path (the single path through `ISigner.Execute`). |
| M8 | No new expiration check after `SignHash`; the existing authorization expiry semantics are preserved. |
| M9 | `trust migrate` acquires the signing turn before the trust writer lock. If the migration deadline expires it refuses and changes no persistent state. |

## 12. Independent review

One focused review (`security-reviewer`, read only, base `ea417f4`): **ACCEPT WITH CHANGES**. The core held (the writer lock orders a release decision against a removal commit; old binaries fail closed on format 2; `pin_id` closes revival by removal and re-enrollment; there is no lock cycle; the gate at the end of `Run` covers the only path through which a signature leaves the process). Requirements R1 to R7 were met or partly met before the changes below, and the changes were made in this revision. This is one model's reading, not an approval.

| Review ID | Finding | Disposition |
|---|---|---|
| SR-M1 | `Stop` at the gate would discard every signature whose PIN took more than 5 s (the PIN is collected inside `SignHash`) | fixed: the gate checks the binding, consistency, `Withdrawn` and cancellation only; `SignDeadline` bounds the start of signing (section 3); decision M8 keeps no expiry check after signing |
| SR-M2 | readers without the lock could read the store before the anchor and fail falsely, burning an authorization; anchor write not atomic | fixed: anchor read first, then the store, one re-read; anchor by temporary file and rename (section 5) |
| SR-M3 | rollback detection overstated (a whole-directory restore passes) | fixed: claim narrowed to the store file alone; directory restores and snapshots listed under the stronger anchor |
| SR-M4 | a missing anchor completed from the store would accept a rollback | fixed: only an anchor marked `migrating` with a matching `store_id` is completed; every other missing or mismatching anchor goes to `trust recover` (sections 5 and 6) |
| SR-M5 | the ~345 s old-process bound covers the start of signing, not completion or hand-off | fixed: the claim is corrected and `trust migrate` takes the signing turn first (turn, then lock); the remaining exposure (other logon sessions, R to D) is stated |
| SR-M6 | the design did not say which verification supplies the `pin_id` | fixed: the first binds, the second must return the same `pin_id` and `store_id` before consumption (section 4) |
| SR-L1 | crash residual misdescribed | fixed: section 5 states it and lists it as needing a stronger anchor |
| SR-L2 | stray temporary files and moved-aside files are backups | fixed: `recover` deletes; stray temporary files cleaned under the lock, with a test |
| SR-L3 | the gate's read can exceed 3 s through `Load`'s retries | fixed: one total deadline |
| SR-L4 | old binaries ignore the anchor; a restored format 1 file is usable by them | stated in section 6; `removeTrust` success semantics qualified in section 2 |
| SR-L5 | non-promises incomplete | fixed (section 2) |
| SR-L6 | `removeTrust` re-check in format 2 | fixed: `pin_id` takes part (section 4) |
| SR-L7 | fast path must compare `store_id` and generation; rotation must carry `pin_id`s | fixed, with mutants |
| SR-N1, SR-N2 | test host outside the product; D3 conditions | fixed (sections 9 and 10) |

Not reviewed by the reviewer: the CNG key internals beyond where the PIN is collected, the Hub's reconciliation, the test files, and the behaviour of `FileShare.None` on non-Windows systems (advisory `flock`; the product is Windows-only, CI also runs it on Linux).
