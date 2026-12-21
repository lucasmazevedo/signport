# ADR-0019 — P3-D2b: serialized release gate and trust store format 2

Status: Accepted (19/12/2026, maintainer decision) for development implementation of stage P3-D2b. This is not an operational risk acceptance, not formal acceptance of P3 or P2, and not authorization of `OperationalSigning` or of any later stage. Takes effect in the repository when this record is merged.

## Context
Plan P3 §6.4 and P3-Q9: the Desktop host reads trust before consent and again before consumption and never afterwards. A removal committed by another process after the second read does not stop a signature from being produced and delivered, and a removal followed by re-enrollment of the same issuer and key cannot be told apart from an unchanged record. P3-D2 (ADR-0018 decision 6, integrated 19/12/2026) added a confirmed browser removal, which makes the gap reachable from the browser. The stage design is [`docs/plans/P3-D2b-revocation-design.md`](../plans/P3-D2b-revocation-design.md) (one independent security review, accept with changes, changes made).

## Decision
1. **Guarantee G1.** A removal committed before the release decision prevents the release of a result bound to the removed pin. Signature production, authorization to release, delivery (hand-off to the pipe) and receipt are distinct events. G1 covers the release authorization only: a lock cannot guarantee delivery or revoke bytes already handed off, and a removal committed after the decision does not stop the hand-off.
2. **Release gate in `Run`**, after the last signing step and for the single path through which a result leaves the process. It takes the existing `trust.lock`, reads the store, compares the operation's binding and releases the lock, with one total deadline of three seconds. It is never held during consent, network, key acquisition, PIN entry, `SignHash` or the output write. It checks the binding, store consistency, `Withdrawn` and cancellation; it adds no expiry check after `SignHash` and does not apply the 5 s signing-start deadline. It fails closed with `INSTANCE_UNTRUSTED`; no protocol error code and no registry change.
3. **Trust store format 2** with a random `pin_id` per key pin, a store `generation` and a `store_id`, plus `trust.anchor` (`store_id`, `generation`, migration mark), written by temporary file and rename after the store, read before the store. An operation binds to the pin of its first verification; the second verification, before consumption, must return the same pin and store.
4. **Explicit migration** by `trust migrate` and **explicit recovery** by `trust recover`, which deletes the inconsistent files and creates an **empty** store. A browser-launched host never migrates, never recovers and never restores trust; it reads format 1 in a legacy read-only mode in which signing is refused. A missing or mismatching anchor is never completed from the store. `trust migrate` takes the signing turn before the writer lock and, if its deadline expires, refuses and changes nothing.
5. Single consumption is unchanged: a consumed authorization is never reusable, also when its result is discarded.
6. The optional cancellation observer is deferred; correctness never depends on it.

## Alternatives
- Binding by key content (revivable after re-enrollment); a store-wide generation as the only binding (aborts unrelated operations); an in-flight operations registry (stale entries, a browser write surface); lazy migration by the first browser host (wider browser write surface); a gate in `HostSession` (smaller window by microseconds, more plumbing); a new protocol error code; a TPM counter, a privileged service, a Hub-signed revocation epoch or any external dependency as trust anchor (not adopted).

## Security and licensing impact
**Limits of the initial guarantee, stated and accepted for development only.** Malicious rollback by software of the same OS user (it can edit `trust.anchor` too), restore of a complete directory (profile backup, folder copy), machine or VM snapshots, and the crash residual between the store rename and the anchor write are **outside G1**; they need a stronger trust anchor that is not introduced here (no TPM requirement, privileged service, remote anchor or commercial dependency). Hosts built before this record have no gate, ignore the anchor and fail closed on format 2; processes already running after their second trust read finish as they do today. `trust migrate` protects only against old processes of the same logon session (the signing turn is per session) and not against the window between `Run` returning and the frame being written; its messages must say that the signing-start deadline does not bound completion or delivery. **A separate threat-model decision is mandatory before D5**, and D5 stays blocked until D2b is implemented and validated. No new dependency; GPL-3.0-or-later like the Desktop.

## Consequences
Format 2 is a Desktop-internal store format (no contract, schema or protocol change; protocol 1 and 2 are unchanged). Operators must run `trust migrate` once; a store that fails closed is reported as an error, never as "untrusted". Affected P2 evidence (D2 accepted; D4, D6 and D5 integrated, not accepted) is re-established as the stage records.

## Validation evidence
Design: independent security review of the design (accept with changes; all findings resolved in the document). Implementation validation is recorded by the P3-D2b stage; none is claimed here.

## Amendment 20/12/2026: threat-model decision M4 (accepted for development)
The maintainer accepted, as the development threat-model limitation of this ADR, that the following remain **outside the G1 guarantee** and that the product never claims resistance to them:
1. malicious rollback of the trust store or `trust.anchor` by software running as the same operating-system user (it can edit the anchor as well);
2. restoration of the complete trust directory (profile backup, file-history restore, synchronization client), whether deliberate or accidental: `trust.json` and `trust.anchor` return together and are consistent;
3. machine and virtual-machine snapshots;
4. an administrator or any process acting deliberately with the user's privileges;
5. a rollback of the store after a crash between the store rename and the anchor write (design section 5), which is likewise not detected.

What is kept, and what is not:
- **Detected:** a rollback of the store file **alone** (an older `trust.json` next to the current anchor) fails closed. This is a safety net against accidents, not a defense against the same user.
- **G1:** a removal committed before the release decision prevents the release of a result bound to the removed pin. Bytes already delivered are not recalled.
- **Re-enrollment, for G1 and separately for the disclosure gate (which is not G1):** an operation, signing or selection, whose first verification came before a removal is refused if the record was removed and re-enrolled since, because the `pin_id`s change. A fresh presentation of an unexpired authorization after the same key is re-enrolled is verified again and is bounded only by Hub-side single consumption (signing) or single receipt acceptance (selection). None of this holds against a same-user rollback.

The limits of the bound that the Hub gives (the Hub issues every authorization, bound to attempt, document, certificate and digest, short-lived and consumed atomically online for signing) are stated in `docs/plans/P3-D5-prerequisites.md`: they apply to signing against an honest Hub; a selection authorization is not consumed before the disclosure; a planted record may name another issuer and its consume endpoint; outstanding authorizations survive a Hub-side stop of issuing unless consumption and receipts are also refused; and no offline or deferred consumption mode may exist.

The mandatory operational controls before D5 and before production are listed there as well (directory and file ACLs checked at every read, no roaming or sync of the trust directory, binary and update integrity including the host manifest registration, Hub revocation and key rotation that also refuse retired `kid`s, a documented propagation bound, Hub-side tamper-evident audit and alerting, per-user isolation on shared machines, and reporting a store that fails closed as a possible tampering). This amendment is **not** an operational risk acceptance, does not authorize production or real signing, and leaves `OperationalSigning` false and the PKCS#11 allow-list empty.
