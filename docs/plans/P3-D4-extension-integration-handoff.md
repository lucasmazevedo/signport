<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# P3-D4 stage 4 and the Desktop dispatcher wiring: consolidated implementation handoff

Status: a handoff for a future authorization (20/12/2026). **It activates nothing.** The Desktop selection service (ADR-0021, ADR-0022 stages 2 and 3 and their hardening, all merged) stays disconnected from the production dispatcher; the extension runtime is not touched (D3, PR #90, is frozen for its Windows campaign); the Hub, the public API and D5 are out of scope. Related: ADR-0021, ADR-0022, `docs/plans/P3-D4-signing-selection-contracts.md` (sections 4 and 5), `docs/plans/P3-D4-o1-host-verification-plan.md`, `docs/plans/P3-H1-holder-identity-policy.md`, `docs/plans/P3-D5-prerequisites.md`.

## 1. Prerequisites that gate the runtime
| Prerequisite | State | Blocks |
|---|---|---|
| ADR-0021, ADR-0022 accepted; contracts merged | done | none |
| Desktop typed verifier, service, disclosure gate, native window | merged, hardening included (`f60ffe4`) | nothing further on the Desktop side except the dispatcher wiring itself |
| D3 candidate integrated (needs the Windows human campaign of PR #90) | open | **any extension runtime** |
| O-1 (PR #105) decided | open, separate behavior change | the extension may not call `listCertificates` or `readCertificate` once it merges |
| H-1 technical direction | approved (`expected_cpf`), not legal approval | Hub stage 5 and any real CPF |
| M4 limitation | accepted for development (ADR-0019 amendment) | D5, not selection |
| Issuer-origin equality in the signing verifier | draft PR, not merged | D5 |
| Hub stage 5 (typed selection signer, receipt, Console-origin refusal) | owned by the MVP-4b session | end-to-end integration only; the Desktop and the extension use synthetic issuers until then |

## 2. Desktop dispatcher composition (one reviewable PR, after its own authorization)
- **Composition root only.** `SignPort.NativeHost/Program.cs` constructs the `SelectionService` (`TrustStore`, `CatalogSelectionProvider` over the product certificate store, `WpfSelectionPrompt`, `SigningTurn.Named(SigningTurn.SessionName)`, `HostLog`) and passes it to the `Dispatcher` through a new optional parameter. The default is none, so every other composition (test host, probes, hardware host) keeps answering `DRIVER_UNAVAILABLE` as today. No flag, file, argument or environment variable chooses it (the rule of O-1).
- **Protocol 2 only.** Protocol 1 is frozen and never lists the action. The service is reachable only after the session's caller policy and origin checks; the sender origin comes from the extension's report.
- **Capability advertisement.** `selectCertificate` is listed by `getCapabilities` (protocol 2) only when a service is composed. The existing name announces both purposes; a host without the signing runtime must refuse the signing purpose (runtime rule already in the contracts record). Architecture tests that pin "not advertised, not wired" (`SelectionArchitectureTests`, `ProtocolTests`) are changed in the same PR, deliberately and visibly, to pin the new composition instead: only `Program.cs` names the service; the dispatcher holds an interface.
- **Purpose-specific validation.** `RequestValidator2` already accepts exactly two closed shapes; the dispatcher derives the purpose from the presence of `authorization` (never from a client-supplied purpose that disagrees), builds a `SelectionCommand(purpose, senderOrigin, authorization)`, and maps `SelectionOutcome.Code` to the existing vocabulary unchanged (D-2: `INTERNAL_ERROR` covers a busy turn and a store failure; a UI must not read it as "busy"). A malformed shape never reaches the service.
- **Cancellation.** The session's connection token (disconnect, shutdown) is passed as `cancel`; the service already re-checks it before the gate and under the lock. Nothing is written to stdout except the protocol frame; logs stay on stderr and never contain the authorization, the DER or titles.
- **Tests:** dispatcher goldens for both purposes and for each refusal code; a real-host Windows test (registered build output) that selects through a synthetic provider and window double; mutants for the composition (service omitted, purpose taken from the payload, action listed without a service).

## 3. Extension stage (stage 4), after D3 is integrated
Builds on the D3 worker and options page; it does not touch the Hub or the Desktop.
- **Transport.** Page bridge `selectCertificate` (payload empty for identification, `authorization` only for the Hub's JWS) to the worker, to Native Messaging protocol 2 with the sender origin taken from the browser, never from the page. Result objects are the two closed shapes with disjoint members; the worker validates them against the schemas before returning anything to the page and drops everything else.
- **Selection authorization identity (maintainer decision 22/12/2026: alternative A).** The worker cannot verify the JWS (it has no key) and receives no extra trust key. It may use the digest of the compact JWS **only** for in-flight management (one selection per origin and tab), operational deduplication of a repeated identical call and cooldown bookkeeping. Limits:
  - The digest is not a replay control and is never presented as one (RS-08). No claim read from an unverified JWS (`jti`, `exp`, `origin`, `kid`) is treated as authenticated or used for any decision beyond routing the worker's own bookkeeping; the worker does not parse the JWS for security purposes.
  - The Desktop remains responsible for the whole validation (typed verifier, strict `exp`, origin, issuer, trust store, gate). The Hub is responsible for the persistent control: one receipt per issued authorization in the correct namespace (§4). Absolute strict `exp` stays authoritative in the Desktop and the Hub.
  - The 5-second cooldown and the one-in-flight rule are also keyed by origin and tab, independent of the digest: changing a byte of the JWS (or sending a different one) does not bypass them.
  - Restarting the service worker clears the bookkeeping. A restart is therefore never described as preserving single use: single use is a Hub property (receipt), not a worker property.
  - Alternative (b) (host-returned verified `jti`) is not adopted; it can be revisited only with a new protocol decision.
  - **Negative tests (stage 4):** (1) a second call with the same JWS while one is open is refused locally; (2) the same call with a different JWS from the same origin and tab inside the cooldown is refused; (3) a JWS with one altered byte does not reset a cooldown or open a second window; (4) a worker restart clears the state and the test asserts that nothing claims one-time use afterwards (the Desktop and Hub still decide); (5) no code path reads a claim of the unverified JWS for an authentication, authorization or replay decision (static scan test of the worker module); (6) another tab of the same origin is bounded by the origin rule; (7) an expired JWS is still sent to the Desktop, which refuses it with `AUTHORIZATION_EXPIRED` (the worker does not guess expiry from unverified claims).
  - **Limitations of the choice:** the digest-keyed deduplication can be bypassed by an attacker who controls the page by modifying the JWS, which the Desktop then refuses as a signature failure; the per-origin and per-tab limits are the bound that does not depend on the digest. A page may replay a valid JWS after a worker restart until its `exp` (at most 180 s) if the Hub has not yet recorded a receipt; the Hub receipt and the Desktop selection checks, not the worker, decide whether anything is disclosed again. This follows the residual limits (a) to (d) of the M4 decision in `P3-D5-prerequisites.md` §1.
- **One selection in flight per origin and tab; cooldown.** A second request while one is open is refused locally. After a cancel, a decline or a timeout the worker refuses the same origin for 5 seconds (the cooldown lives in the worker; the host holds no cooldown state).
- **Deadline.** The operation deadline must cover the turn wait (5 s), the enumeration, the window (120 s, never past `exp`) and the gate lock wait (3 s), plus margin: at least about 135 s, and it must not be a value measured from the page's call time alone. The worker's deadline expiring does not cancel a window by itself; closing the port does (the host cancels on disconnect).
- **Lifecycle.** Cancellation on navigation, tab close, worker suspension and native disconnect; no result is delivered to a page that is gone; no state is kept across a service-worker restart that could be replayed.
- **Permissions and approval.** Only the issuer origin of an approved instance may use the action; Console and API pages never talk to the extension. No new host permission, no new dependency.
- **No log** of the authorization or the DER; errors surface as the protocol's codes.
- **Synthetic Native Messaging host.** The D3 synthetic host is extended for protocol 2 `selectCertificate`: closed results for both purposes, scripted outcomes (chosen, declined, timeout, disconnect, `INSTANCE_UNTRUSTED`, `AUTHORIZATION_EXPIRED`, `INTERNAL_ERROR`), controllable delays for the deadline and cooldown tests, and a check that a result with extra members is dropped by the worker. It never contains a real certificate, key or PIN.

## 4. Browser-to-Hub contract dependencies (stage 5, owned by the MVP-4b session)
- The Hub issues the selection JWS (own `typ`, disjoint closed claims, lifetime at most 180 s, `origin == iss`) only for an authenticated signer and an eligible request with an immutable document version; the page receives it and passes it unchanged. The page cannot alter it.
- The Hub accepts one receipt per issued `jti` (its own namespace), binds at most one certificate per request, derives the hash from the DER, treats the DER as untrusted input, applies the H-1 `expected_cpf` policy through the Engine, and refuses when the Console shares the App origin.
- No change to `hub-public.v1.yaml` or `schemas/v1/hub` is needed by stages 2 to 4; any browser-facing endpoint for the receipt is a Hub contract and belongs to the MVP session. Until it exists, stage 6 uses a synthetic Hub.

## 5. Minimum physical Windows 11 verification (separate authorization; none is run)
1. The native window in front of a real Chrome with the installed host: initial focus on Cancel, keyboard-only operation, no focus theft, closing by Esc and by the window button, the expiry close.
2. The screen reader (Narrator) reads the question, the recipient, the disclosure, the offers (holder, issuer, date, short fingerprint) and the buttons, in Portuguese.
3. The real provider with a synthetic or dedicated test certificate (no maintainer certificate): the offer list, the chain, the size limits with a large certificate.
4. Two simultaneous requests (the one-window rule) and a selection while a signing consent window is open.
5. Removal of the trust record while the window is open: the gate refuses and nothing is disclosed.
6. The signed, installed distribution binary refuses `listCertificates` and `readCertificate` (O-1, items A5 and A6).
No hardware token and no real customer certificate are involved.

## 6. Sequencing and non-goals
Order: Desktop hardening merged, then the D3 integration, then in parallel the Desktop dispatcher composition (section 2) and the extension stage (section 3), then Hub stage 5 (MVP-4b), then integration on synthetic data, then the physical evidence of section 5. D5 and the issuer-origin PR are independent of this chain except that D5 follows it. Not part of this handoff: D5, signing relay, any real signing or CPF collection, release, deployment, M2 or M3.
