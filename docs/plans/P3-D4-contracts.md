<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# P3-D4: certificate selection contracts (decisions O-1 to O-3, disclosure gate, MVP-4b)

Stage: contracts only (maintainer authorization, Prompt 38.7). No runtime of the Desktop or the extension changes here, the bridge is not activated and no certificate is read. ADR-0021 is the design; this record resolves its open decisions O-1 to O-3 and defines what the schemas and the runtime must each guarantee. Contracts: `packages/protocol/schemas/v1/native/protocol-2/` and `schemas/v1/bridge/`, fixtures under `fixtures/v1/`, tests in `packages/protocol/tests/select-certificate.test.mjs`.

## 1. What the contracts define
- **Protocol 2 action `selectCertificate`** (additive; listed in `getCapabilities.capabilities`). Request payload: `origin` (canonical HTTPS origin the extension took from the browser) and `purpose: "identify"`. Result: `selectionId`, `keyAlgorithm`, `expiresOn` (date only) and `label` (at most 64 characters, document number masked by the host). Closed objects: there is no member for a fingerprint, DER, chain, serial number, issuer or holder name, and no member with which a requester asks for one.
- **Bridge operation `selectCertificate`** (envelope version 1). Empty payload; the page chooses nothing. The result is the native result unchanged. `listCertificates` and `readCertificate` leave the bridge `Operation` enum and `bridge/results`. They were never exposed by any stage and no released client could send them, so the envelope version does not change; this is a deliberate contract change, not a silent one.
- **No new error code** (the v1 `NativeErrorCode` enum is frozen). Mapping: window cancelled, closed or expired -> `CONSENT_DECLINED`; connection ended -> `NATIVE_DISCONNECTED`; no trust record for the origin, or removed or replaced before release -> `INSTANCE_UNTRUSTED`; nothing eligible to offer -> `CERT_NOT_FOUND`; request outside the contract -> `INVALID_MESSAGE`; caller or origin not permitted -> `ORIGIN_DENIED`; store or provider failure, or another native window being shown -> `INTERNAL_ERROR`; extension bound (per origin, tab, frame) -> `RATE_LIMITED` on the bridge only. **Gap, for the maintainer (D-2):** a host-side "busy" has no code of its own; `INTERNAL_ERROR` with retry left to the user is used because a new code means changing the frozen v1 enum.

### Guaranteed by the schemas
Shape, closed members, the single purpose value, canonical origin, UUID, date-only expiry, label length and control characters, a backstop against digit runs of seven or more and a formatted CPF in the label, the capability negotiation (an unlisted action is never emulated), the bridge operation list, the empty bridge payload, and that every refusal is an existing code.

### Runtime-only properties (no schema enforces them, and none is claimed)
consent window shown for every new selection and naming the origin; masking applied to the label; the disclosure gate (section 4); one window at a time; the 120-second window and the 5-minute selection lifetime; that the origin is the browser's and not the page's; that the answer reaches only the requesting tab and document; the cooldown after a cancel; that nothing is returned without a user choice; that no PIN or key is touched; that a refused or cancelled selection leaves no state. These need Desktop and extension tests and, for the window itself, physical evidence.

## 2. O-1: legacy enumeration (alternative A, normative)
**Decision.** A host launched by a browser refuses `listCertificates` and `readCertificate` in every protocol version in which they exist. The extension and the commercial page use only `selectCertificate`.
- **Observable behavior change, not full compatibility.** In protocol 1 (frozen files unchanged) the host answers either action with `ORIGIN_DENIED` (retryable false) and omits both from `getVersion.capabilities` (the frozen v1 schema allows any non-empty subset). In protocol 2 it omits them from `getCapabilities.capabilities`; a client that sends one anyway gets `ORIGIN_DENIED`. A client that enumerates today breaks: that is the intent.
- **Old clients.** An earlier extension build negotiates normally; the list actions it may use are not listed and it never gets `selectCertificate` (a listed name it does not know enables nothing). Its enumeration calls fail with `ORIGIN_DENIED`. A new extension against an earlier Desktop sees `selectCertificate` unlisted and reports it unavailable (`DRIVER_UNAVAILABLE`); it never falls back to enumeration.
- **Browser-launched** means launched with the browser's `chrome-extension://<id>/` origin argument (the existing caller policy). The protocol 2 schema keeps the two actions only so that the recorded answers of non-browser callers validate until the runtime stage removes them from protocol 2; that removal is a Desktop-side change in the same stage and is not done here.
- **Internal paths that stay.** The Desktop's own code (`CertificateCatalog`, the signing pipeline resolving a fingerprint, the selection window listing eligible certificates) and non-browser callers (the test host and probes started by a person or CI) keep using the same functions; only the browser-launched dispatch refuses.
- **No disguised route.** The hardware acceptance extension uses a separate host registration (`org.signport.hardwareacceptance`). It must remain a separately built, non-operational test host that is not part of any distribution artifact, with no run-time switch (flag, environment variable, file) in the distribution host that re-enables enumeration.
- **Impact, precisely.** P2 D7 and D7b: the evidence for A1-02 (enumeration) and A1-03 (fingerprint and DER) was gathered by calling these actions from the hardware acceptance extension and a probe; the evidence stays what it was, **it is not revalidated by this change**, and a rerun that needs enumeration must use the separate test host. `SignPort.HardwareExtension` (`page.js`, protocol 1) keeps working only against that test host. Campaigns A1 and A3: any step that reads the inventory through a browser against the distribution host breaks; the probe path is unaffected. Desktop tests: `ProtocolTests`, `CertificateTests`, `NativeHostTests` and the goldens `responses.jsonl` and `responses.protocol-2.jsonl` assert list and read answers and need a browser-launched-caller variant at runtime. Extension: `tests/browser/fixtures.mjs` and `tests/unit/host.test.mjs` use the actions against the synthetic host; they are D1 harness content and are unaffected until the runtime stage. D3 (PR #90) is not touched.
- **Tests prepared (contract level).** The negotiation tests in `select-certificate.test.mjs` show that a browser-launched capability list enables neither action and that the refusal is a valid envelope in both versions. A refusal test **by negotiated version** against the real host belongs to the runtime stage.

## 3. O-2: origin, instance and authorization
- **Signing surface.** Only the App origin configured and authorized for the instance; Cloud and self-hosted alike. Console, the public API and integrating applications never receive the inventory: an external application asks the Hub for a signature and the signer works in the App.
- **Rules kept.** Exact, canonical, HTTPS, no wildcard, the port part of the identity; the origin comes from the browser, never from the page; an `instanceId` supplied by the extension is not proof; a trust record does not authorize disclosure by itself; the browser grants no trust.
- **No new store.** Disclosure permission is not persisted. It is the trust record that already exists plus explicit consent for each operation.
- **What the host does with `origin` in a selection.** It selects the stored trust record by exact equality with the issuer, the same equality `getTrustStatus` uses (D3 onboarding relies on it). This **does not decide P3-Q12 nor the issuer-origin question of §6.1**: if the App origin differs from the issuer, the selection is unavailable for it until that is decided. The origin is shown in the native window, in A-label form, and the user's consent for that request is the authority. A compromised extension could name a false origin in the window; the residual risk is recorded and is closed for signing by decision D-1, not by this contract.
- **Binding a disclosure to a request, researched.** The existing authorization (JWS claims: issuer, origin, instance, attempt, certificate hash, nonce, expiry, audience) already binds a signature request cryptographically, with the pinned keys of the trust store. It cannot bind a selection that precedes it, because its claims carry `certificate_sha256`, which the Hub does not have before the disclosure. A binding of origin, issuer, instance, purpose, request context and the trust identity in force would need a new claims type verified by the existing verifier. That is a new cryptographic authorization of the product and is **not defined here**.
- **D-1 (decision for the maintainer, before any disclosure of fingerprint, DER or chain).** Options: (A) a Hub-issued, short-lived `selection` JWS (issuer, origin, instance, purpose, attempt context, nonce, expiry, audience = host) verified by the existing verifier with the pinned keys, replay-protected by the same single-consumption idea; (B) rely only on the native consent naming the origin (weaker: the origin is extension-asserted); (C) none, and no browser signing. Recommendation: A. Until D-1 exists the contract does not express the disclosure (`purpose` has one value), the host must refuse any other, and MVP-4b browser signing is unavailable; MVP-4a is unaffected.

## 4. Disclosure gate (revised from "a selection releases nothing")
Returning a label, a fingerprint or a DER is a disclosure of personal data, so the final decision is serialized against a concurrent trust removal. It is a **disclosure gate**, separate from and not changing G1 (signature release).
**Critical section (host, in the one process of the request).** (1) Show the window with no lock held; the trust record R and its set of `pin_id` were read when it opened. (2) After the user chooses, take `trust.lock` with a bounded wait (the same bounded deadline as the release gate). (3) Read the store (the whole pair, as `Authorize` does) and require: the same issuer and instance id, and the same set of `pin_id` as at opening; the request not cancelled, the connection alive, the window not past 120 seconds. (4) Mark the in-process decision "disclose". (5) Release the lock. (6) Write the answer. No lock is held during the window, certificate access, hardware, a PIN, network or the pipe write.

| Event | Outcome | Reason |
|---|---|---|
| Removal commits before the window opens | `INSTANCE_UNTRUSTED`, no window | the open-time check fails |
| Removal commits during the window, before step 2 | `INSTANCE_UNTRUSTED` | step 3 finds no matching record |
| Removal and re-enrolment during the window | `INSTANCE_UNTRUSTED` | new `pin_id`: the old selection is not revived |
| Removal waits for the lock while the gate holds it | label disclosed, removal then applies | the writers serialize on the lock: the decision was first |
| Removal commits after step 5 and before the write | label disclosed | bytes in flight are not recalled; no promise is made |
| Store unreadable, inconsistent or behind its anchor | `INTERNAL_ERROR`, no disclosure | fail closed, no recovery |
| Lock not obtained in time | `INTERNAL_ERROR` (busy), no disclosure | bounded |
| Cancel, close or window expiry | `CONSENT_DECLINED` | no store access needed |
| Connection ends before step 6 | `NATIVE_DISCONNECTED`, nothing written | the decision is discarded with the process |
| Second selection at the same time | waits for the signing turn, bounded, else `INTERNAL_ERROR` | one native window at a time |
| `trust migrate` while a window is open | migration waits for the turn (bounded) | the turn is held for the window only |
| Selection while a `signHash` is in consent | waits for the turn | no window over a window |
| `removeTrust` window over a selection window | allowed; the selection is then refused at step 3 | it does not wait for the turn |

**Deterministic tests proposed (runtime stage, no sleeps).** A test seam called between step 1 and step 3, as `betweenReads` is for the reader: in it, remove the record; remove and re-enrol; corrupt the anchor; hold the lock from another stream; cancel; end the connection. Each asserts the row above and that nothing was written. A concurrency test that holds the lock from the removal side across the gate asserts the "decision first" row. Mutants: gate skipped; `pin_id` set not compared; lock released before the read; lock held across the write; disclosure marked before the check.

## 5. `selectionId` states (worker memory only)
A random correlation handle created by the host in the request's process and echoed in the result. It is not a credential, authorizes nothing, proves no identity, represents no reusable consent and is validated by no component. The worker keeps an entry (selection id, tab, document id, origin) for at most 5 minutes only to match the answer to the request and for the audit trail.

| Situation | State |
|---|---|
| Navigation of the document, tab closed, origin changes | entry dropped |
| Switch to another tab and back | unchanged (bound to the tab and document, not to focus) |
| Port disconnected, worker restarted or terminated | entry lost; fail closed, the page selects again |
| Trust removed (the worker learns of it or the next check fails) | entry dropped; no answer is delivered afterwards |
| Cancel or timeout | no `selectionId` exists |
| 5 minutes elapse | entry dropped |
| The identifier is presented again | not accepted anywhere: a new selection always opens a new window and needs new consent |

Single use is not cryptographically enforced across processes and is not claimed.

## 6. Disclosure policy
Always: `selectionId`, key algorithm, expiry as a date, a minimized masked label. Never by default: holder name, CPF or CNPJ in the clear, serial number, issuer, subject alternative names, fingerprint, DER, chain. Fingerprint, DER and chain only for a signing selection under decision D-1 and with the origin, instance and purpose guarantees; the native window must say that the site receives the whole certificate; a page cannot ask for it (`includeDer` does not exist). The DER identifies the holder and allows correlation: nothing here presents it as anonymized and masking of a field does not protect a holder whose DER is disclosed. No private key, PIN or password in any message, ever. No silent or background enumeration.

## 7. O-3: DER and chain (synthetic, existing Engine, no clock change)
Method: `assess_certificate` of the Engine with the synthetic lab PKI (root, intermediate, signer), `SYNTHETIC_PROFILE`, CRLs of the lab, the real current time, no network. The Engine takes `certificate_der_b64` and `chain_der_b64` (an auxiliary pool: "trust is decided server-side against the trust bundle") and AIA issuer fetching is disabled (decision D12). A synthetic success is not ICP-Brasil validation.

| Case | chain | validity | revocation | decision |
|---|---|---|---|---|
| leaf only, intermediate not in the bundle | CHAIN_NOT_FOUND | not evaluated | source unavailable | INDETERMINATE |
| leaf + intermediate supplied, CRLs ok | passed | passed | passed | VALID |
| leaf + intermediate + the root (already in the bundle) | passed | passed | passed | VALID |
| unknown root, full client chain including that root | CHAIN_NOT_FOUND | not evaluated | unavailable | INDETERMINATE |
| leaf + intermediate, no revocation evidence | not evaluated | passed | source unavailable | INDETERMINATE |
| expired (evaluated far in the future) | not evaluated | CERT_EXPIRED | evidence not current | INVALID |

- **Identify the certificate:** the SHA-256 of the DER (the Engine computes it from the DER; the host's fingerprint is the same value). **PAdES attributes:** the whole leaf DER (the signing-certificate attribute hashes it and carries issuer and serial) before the digest exists. **CMS assembly:** the leaf, and the intermediates when embedded. **Chain validation:** the intermediates must be supplied (or be in the bundle); a root supplied by the client never becomes an anchor (rows 3 and 4: a foreign root yields no path). **Revocation and long-term evidence:** supplied or collected by the Hub and Engine, never produced by the host.
- **Recommendation (smallest contract that keeps the Engine's properties):** a signing selection, once D-1 exists, returns the leaf `certificateDerB64` and `chainDerB64` of intermediates only (at most 10, the existing `CertificateChain` limit; a self-signed root is neither needed nor used and, if sent, is auxiliary and ignored), plus the derived `certificateSha256`. Nothing about revocation. The Hub passes them to the Engine as untrusted input. The minimal selection above is enough only for the UI label.

## 8. MVP-4b interface
- MVP-4a (server signing) does not use any of this.
- MVP-4b browser signing needs: (1) `detect` and `selectCertificate` (minimal) for the signer's journey and the label; (2) after D-1, a signing selection returning leaf DER and intermediates, which the App sends to the Hub to start the attempt (`certificate_der_b64`, `chain_der_b64` of the Engine preparation); (3) `signHash` (D5, blocked by M4) bound by the Hub authorization to the certificate hash. Until D-1 and D5, the App can show the selection but cannot sign in the browser. The App never receives an inventory, and no API credential reaches a workstation certificate.

## 9. Decisions still pending
D-1 (selection proof for fingerprint, DER and chain), D-2 (a code or convention for a host-side busy), and the runtime-stage items: the Desktop change of O-1 (a Desktop PR with its own review and a rerun policy for the P2 evidence that used the enumeration), the test seam of the disclosure gate, and the cooldown value after a cancel. P3-Q12 and the issuer-origin question stay open.
