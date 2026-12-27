<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# P3-D5: revocation per instance (decided, not implemented)

## What the requirement says and what exists

The prerequisites ask that the Hub can stop issuing for an instance **and** refuse consumption and receipts for outstanding tokens. An "instance" in the contracts and in the Desktop trust store is a Hub installation (`instance_id`); there is one per Hub. There is no identity of a Desktop or device anywhere in the protocol.

Today: key revocation (#124, #130) refuses everything issued under a `kid` and withdraws selections; `installation.service_state` is `serving` or `recovering`; suspension acts on users, tenants and memberships.

## Decision (maintainer, 27/12/2026)

For the current scope an **instance is a Hub installation** (`instance_id`). Revoking it is a durable Hub state, set by one operator command and audited.

The guarantees the implementation must give:

- **Lifecycle.** One way; only the restore-recovery procedure may bring an installation back, with new keys.
- **Related authorizations.** From the commit on, no selection or authorization is issued, no receipt or consumption is accepted and no attempt starts, including for tokens already issued.
- **Operations in flight.** Decided in the same transaction and lock order as issuance and consumption, so none slips between check and effect. An accepted selection is withdrawn and an attempt not yet consumed is cancelled, as key revocation does. An authorization already consumed is not undone: its result is held for reconciliation, never published silently.

**Limits.** It stops the whole installation, not one computer or one user. A signature already produced stays cryptographically valid. It does nothing at a Desktop: removing the pinned trust there is a separate action. It does not reach an installation the operator no longer controls.

**Future requirement.** Revoking one Desktop computer needs a device identity, enrollment and changes to the native and authorization contracts: a new ADR, not part of this scope.

It belongs to D5-OPERACIONAL; D5-LAB does not depend on it.

## Stages

1. ADR: states, who may set it, what it does to outstanding tokens and to attempts already consumed.
2. Migration: the new value in the `service_state` constraint and in the triggers that test `serving`.
3. Command, checks at the decision points (selection, authorization, receipt, consumption, attempt start), audit event.
4. Tests: each point refuses; concurrency with issuance and consumption; other states unaffected. Mutants.
5. Operator procedure.
