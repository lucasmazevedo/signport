<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# P3-D5: revocation per instance (plan, not authorized)

## What the requirement says and what exists

The prerequisites ask that the Hub can stop issuing for an instance **and** refuse consumption and receipts for outstanding tokens. An "instance" in the contracts and in the Desktop trust store is a Hub installation (`instance_id`); there is one per Hub. There is no identity of a Desktop or device anywhere in the protocol.

Today: key revocation (#124, #130) refuses everything issued under a `kid` and withdraws selections; `installation.service_state` is `serving` or `recovering`; suspension acts on users, tenants and memberships.

## Decision needed first

- **A (recommended): revoke the Hub installation.** A durable state checked where `serving` already is (issuance of selections and authorizations, receipt, consumption, attempt start), set by one operator command, one-way except through restore recovery, audited. No contract change.
- **B: revoke one Desktop installation.** Needs a device identity, enrollment and a change of the native and authorization contracts. It is a new design with its own ADR, and privacy implications.

## Stages for A

1. ADR: states, who may set it, what it does to outstanding tokens and to attempts already consumed (not undone).
2. Migration: the new value in the `service_state` constraint and in the triggers that test `serving`.
3. Command, checks at the five decision points, audit event.
4. Tests: each point refuses; concurrency with issuance and consumption; other states unaffected. Mutants.
5. Operator procedure.
