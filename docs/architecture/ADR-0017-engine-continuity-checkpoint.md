# ADR-0017 — Engine-exported monotonic checkpoint and Hub continuity protocol (alternative B)

Status: **Proposed**. Not an approved architecture decision and not authorization to implement anything. Written for P1.5 stage A8 (plan §17.4 B, decision D-A12 item 2) and submitted for maintainer review. Issues #36 and #37 stay open.

## Context

The Engine protects its own state with row MACs, authenticated per-preparation event chains, an authenticated key catalog with a generation number, MACed nonce counters and a normative checkpoint (plan §17.1). All of these live in the Engine's own storage. A restore that rewinds that storage consistently passes every one of them. The Engine API exposes no independently verifiable state version (finding F-15).

### Current architecture: alternative A (implemented in A7a and A7b)

The Hub records each state-returning Engine answer with an observation interval taken from its own database sequence, keeps a lossless per-state summary, and opens incidents when two real-time ordered observations contradict the Engine's transition graph, when an immutable binding changes, or when a preparation is unexplainably absent or reappears (plan §17.3). Uncleared incidents gate issuance, replay, consumption and `StartAttempt` inside the decision transactions; a global incident advances `integrity_generation`, which permanently disqualifies older attempts. The reconciliation pass (`signport:reconcile`) observes every live binding.

What A guarantees: a rollback of a preparation **behind a state the Hub actually observed before the rollback**, within one Hub database history and one restore epoch, is detected at the next observation and stops further authorizations in scope.

What A does not guarantee:

| Case | Why A misses it |
|---|---|
| Engine rollback behind states the Hub never observed (for example, completion and publication never read) | there is no earlier observation to contradict |
| Catalog and nonce-counter rollback | counters are not observable; nonce reuse under the same key is possible |
| Normative checkpoint (LPA) rollback | not part of any Hub observation |
| Controlled Hub restore | §13.2 fences and holds every non-terminal attempt, but it relies on the operator **declaring** the restore; observations made after the snapshot are forgotten |
| Undeclared Hub database rollback | the Hub cannot know it forgot anything; consumed authorizations can become consumable again (I-7 holds only within one database history) |
| Simultaneous or whole-installation rollback | both sides agree |

## Decision (proposed)

Add an Engine-exported monotonic checkpoint and a two-sided continuity protocol.

1. **Checkpoint.** A new authenticated Engine operation (contract item C-14) returns `engine_instance_id`, the catalog generation, the per-(key, purpose) nonce counter high-water marks, the accepted LPA sequence and a monotonic Engine event counter. Transport and authentication are those of the existing Engine API (TLS and service token).
2. **Continuity counters.** Each exchange carries a Hub exchange counter `h`, monotonic in the Hub database, and the Hub's last stored Engine checkpoint. The Engine durably records the highest `h` it has seen, authenticated in its catalog, and returns it.
3. **Verdicts.**
   - Engine checkpoint **behind** the Hub's stored maximum: Engine rollback.
   - Engine's recorded `h` **greater** than the Hub's current counter: Hub rollback (the Hub forgot exchanges).
   - Engine checkpoint **ahead** of the Hub's last stored one: normal progress. It is not evidence of anything.
4. **Effect.** A rollback verdict opens a global integrity incident through the existing mechanism (same gate, same `integrity_generation`, same operator lifecycle). No new gate is introduced.
5. **Restore re-baselining.** After a declared restore of either side, both sides require an explicit operator acknowledgement before a new baseline is accepted. An unacknowledged mismatch keeps the gate closed.

## Alternatives

| Alternative | Summary | Disposition |
|---|---|---|
| A only | current behaviour | keeps the residuals above |
| C — synchronous external reservation | the Engine asks an independent store before using a nonce block; the only option that **prevents** nonce reuse after an Engine-only rollback | deferred: inverts the dependency, couples availability, adds latency |
| D — independent append-only or external anchoring | WORM storage, TPM/HSM monotonic counter or self-hosted transparency log, operator chosen | future evaluation (P8 deployment option); the only class that detects a simultaneous restore, if its medium lies outside the restore scope |

C and D are not implemented and not proposed here.

## Security and licensing impact

**Trust boundaries.** The Engine remains private and the Hub its only client. B adds no new party: each side gains a claim about the other's past, carried over the already authenticated channel. It does not defend against an Engine or Hub that is compromised, only against storage moved back in time. A service token holder can submit a large `h` and force a false Hub-rollback verdict (a denial of service); the protocol needs a bound on accepted increments and an operator recovery path.

**Operational implications.** Engine schema and catalog format change; a new API operation and contract version; a Hub table for checkpoints and the exchange counter; extra writes on the Engine for every exchange (catalog rewrite cost must be measured); restore runbooks on both sides must include re-baselining; upgrades must define behaviour between a Hub and an Engine that do not both support C-14 (proposed: fail closed once a baseline exists).

**Trade-offs and unresolved risks.**

- Detection is after the fact. Nonce reuse may already have happened when the regression is seen.
- A simultaneous rollback of both stores is still undetected.
- Detection needs an exchange; an idle installation detects nothing until the next one.
- A false positive closes the whole installation; recovery depends on a disciplined operator procedure.
- The restore acknowledgement is itself an operator action that can be performed carelessly and erase the evidence.
- Concurrency between exchanges needs a defined ordering so that reordered responses are not read as regressions.

No licensing impact: no new dependency; Engine and Hub changes stay AGPL-3.0-or-later and the contract in `packages/protocol` stays Apache-2.0.

## Consequences

If accepted later, B becomes its own authorized stage with a review gate: contract change (ADR-0007, ADR-0014), Engine persistence, Hub persistence, restore procedures and tests. Until then nothing changes: A is the only detection, the documented residuals stand (plan §24), and no full coordinated-rollback protection is claimed.

## Validation evidence

None for B: nothing is implemented. Required research before any implementation decision:

1. cost and atomicity of persisting `h` and the event counter in the Engine catalog under its existing transaction and lock model;
2. which counters can be exported without weakening the key catalog's guarantees or leaking usage information;
3. behaviour under concurrency, retries, lost responses and crashes on either side without false regression;
4. the re-baselining procedure for each restore combination, including a repeated restore of one snapshot;
5. whether detection after the fact justifies the cost, compared with C or D for the nonce risk;
6. durable assignment of `h` before each exchange (as a dispatch claim does), so that a Hub transaction aborted after a send is not read as Hub rollback;
7. comparison of counters per key identity across key rotation and `recover_after_restore`, so that a new key starting low is not read as a regression.

Required acceptance criteria for an implementation: every rollback class of plan §17.2 column B reproduced without the protocol and detected with it, on the real Engine and PostgreSQL; no false incident across concurrent, delayed and retried exchanges; normal progress never classified as rollback; fail-closed behaviour on missing, malformed or unauthenticated checkpoints; re-baselining impossible without explicit acknowledgement on both sides; and evidence criteria for closing #36 and #37 approved separately (D-A12 item 5).
