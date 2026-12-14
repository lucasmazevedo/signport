# ADR-0018 — P3 implementation may overlap outstanding P2 physical acceptance

Status: Accepted (14/12/2026, maintainer decision; the maintainer ratified the amended direction, including decision 6). Takes effect in the repository when this record is merged. This is not acceptance of the P3-D0 plan, authorization to implement trust changes or acceptance of P3. Amends the sequencing of [ADR-0013](ADR-0013-authorization-foundation-and-sequencing.md) for P3 only.

## Context
ADR-0013 (decision 1) makes `ROADMAP.md` the canonical implementation order, with P3 after P2, and `ROADMAP.md` states that "Each phase is implemented incrementally and reviewed before the next." SPEC §13 and §28 list the exit evidence of each phase and follow that order.

P2 is not complete: 5 of 10 stages are formally accepted and 8 of 10 are integrated. D3, D4, D6 and D7 lack physical evidence (Windows 11 x64 and an ICP-Brasil A3 token, `docs/plans/P2-desktop-agent.md` §12). The maintainer deferred the remaining physical campaigns until that environment is available. The amendment of P2 plan §11.0 and §14.1 already allows later P2 stages to be integrated on synthetic evidence, but only inside P2. No text expressly forbade starting P3, and none allowed it; this record removes the ambiguity.

The host already implements protocol 1 as far as `getVersion`, `getCapabilities`, certificate reading and a gated `signHash`, so extension work can proceed against canonical contracts without real hardware.

## Decision
1. P3 may be implemented and integrated on synthetic evidence while P2 physical acceptance is outstanding.
2. Each P3 implementation stage needs its own maintainer authorization. An authorization names every component the stage may change; this record alone authorizes no change to contracts, the Desktop host, the Hub or the Engine.
3. P3 is not formally accepted, as a phase or stage by stage, before P2 is formally accepted.
4. The exception covers P3 only. Overlap of P4–P9 needs a separate assessment and approval.
5. The decision changes the permitted order of work. It waives, weakens, replaces and satisfies no security, hardware, interoperability, operational or release requirement.
6. **P2-D6 browser-launched trust restriction.** P2-D6 (plan P2 §6.5) allows trust to be changed only from the command line; a browser-launched host cannot. **That control is in force and no behaviour change is authorized.** The maintainer approves only *designing* a narrow exception: removal of one exact trusted installation, confirmed in a native window. Implementing it needs its own authorization, which must state the replacement security properties (plan P3 §6.2) and re-establish the affected accepted evidence. Enrollment stays command-line only; arbitrary key registration or replacement stays prohibited; no general trust administration is permitted. Only this exception, once so authorized, is outside the "weakened P2 control" condition below; it waives no other control or condition.

Stages and their gates: [plan P3](../plans/P3-browser-extension.md).

## Alternatives
- Wait for P2 acceptance: no sequencing risk, but no progress until hardware arrives.
- Start P3 on the reading that no text forbids it: leaves an unrecorded departure from the canonical order.
- Open a general overlap rule for all phases: removes the per-phase assessment that protects the gates.
- Accept P3 on synthetic evidence: rejected; SPEC §13 and §27 require Chrome/Edge and security evidence against the real host.

## Security and licensing impact
No gate moves. `StageGates.OperationalSigning` stays `false`; the operational PKCS#11 module allow-list stays empty; no operational extension ID exists; production and pre-alpha distribution of new components stay prohibited. A browser extension adds an attack surface (plan P3 §9), reviewed stage by stage before it can reach any signing path. The extension is `GPL-3.0-or-later`; contracts stay `Apache-2.0`.

## Consequences
- Risks: physical findings (window focus, a `--parent-window=0` caller, provider windows, latency, timeouts, error codes) may force rework in the extension or the contracts.
- Compensating controls: canonical contracts only; no `signHash` path before its own stage; no store publication; hardware-dependent assumptions listed in plan P3 §12 and re-tested after the campaigns.
- Restrictions: no release, tag, deployment or store publication; no M2 rerun or M3 caused by this record.
- Reintegration: when the P2 campaigns run, their findings are applied to P3, and the affected P3 tests are repeated before any P3 acceptance.

The exception lapses, and dependent P3 work stops for a new maintainer decision, if:
- a P2 finding, or P3 work itself, requires an incompatible change to protocol 1, the authorization contracts or the host trust model;
- a P3 stage would need operational signing, a listed module, a real certificate or a weakened P2 control;
- P3 work introduces a security regression, or a replacement property required by decision 6 cannot be met;
- P2 is abandoned or its architecture is replaced.

## Validation evidence
None required for the decision itself. Open: P2 D3, D4, D6, D7, the D1 focus spike and D8/M3; every P3 acceptance criterion (plan P3 §8).

References: SPEC §§8.4, 13, 21, 27, 28; `ROADMAP.md`; ADR-0013; `docs/plans/P2-desktop-agent.md` §§11.0, 12, 14.1.
