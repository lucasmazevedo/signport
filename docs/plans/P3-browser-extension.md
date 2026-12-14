# P3 — Browser Extension: technical plan

**Status: draft (P3-D0).** Nothing here is implemented or authorized for implementation. The sequencing exception is [ADR-0018](../architecture/ADR-0018-p3-overlap-with-p2-acceptance.md). §13 separates what the maintainer approved on 14/12/2026, what is approved only as a direction, and what is pending. Items marked *proposal* are not decisions. A bare `Dn` in this plan is a P3 stage; P2 stages and decisions are written `P2 Dn` or `P2-Dn`.

## 1. Requirements and scope

Normative: SPEC §8.4 (Native Messaging v1), §27 (multi-instance trust), EXT-01..EXT-07, SEC-01, REL-01, §13 and §28 (exit evidence: Native Messaging and multi-instance flow in Chrome and Edge, security tests of §27); contracts in `packages/protocol` (ADR-0007); `apps/extension/AGENTS.md`.

In scope: the WXT/Manifest V3 extension for Chrome and Edge; its page bridge contract; onboarding and revocation; the minimum contract and host support they need, if approved. Out of scope: the SDK (P4), Hub workflow (P5), batches (`signBatch`), installer and operational host registration (P8), store publication, Firefox, operational signing.

## 2. Current state

| Item | State |
|---|---|
| Protocol 1 schemas, fixtures, error registry | exist (`0.1.0-draft.3`) |
| Host `getVersion`, `getCapabilities`, certificate reading | implemented; P2 D1/D2 accepted, P2 D3 not |
| Host `signHash` | integrated, closed by `StageGates.OperationalSigning = false` |
| Host trust | operator CLI only (`trust add/add-key/remove/remove-key/list`), no browser-facing action |
| `apps/extension` | scaffold |
| `tests/SignPort.HardwareExtension` | test driver only |

**Reuse of the test driver.** Not product code: it relays any message from an extension page to the host, which is what P3 must not do. Reusable ideas only: the development key that fixes the extension ID (`apps/desktop/dev/extension-key.pub.b64`, P2-D10) and the shape of per-user host registration. Its host name is test-only; the development host name is `org.signport.nativehost`.

## 3. Components and boundaries

| Component | Role | Trust |
|---|---|---|
| Web page | asks for operations through the bridge | untrusted, including on an approved origin |
| Content script (main frame, isolated world) | relays validated envelopes | untrusted by the worker |
| Service worker | sole owner of the native port and of policy | trusted computing base of the extension |
| Options page | onboarding and revocation by user gesture | extension page |
| Popup | diagnostics: host, versions, errors | extension page |
| Native host | verifies authorization, asks consent, holds key access | final local authority |
| Hub | issues and consumes single-use authorizations | source of truth |

The extension transports and restricts. It never authorizes a signature, holds no key, PIN or persistent authorization, and cannot replace the host's verification, native consent or online consumption.

## 4. Technical architecture

**Connection and negotiation.** The host keeps no negotiation state: it requires no `getVersion` before another command, and each `runtime.connectNative` port starts a new host process, possibly a newly installed version. Negotiation is therefore **per connection**. The worker opens one port per operation (`getVersion`, then the command, then disconnect). This follows the host lifecycle: closing a port cancels only that operation's pending consent, a caller that outruns the queue ends only its own session, and no state crosses operations. One message is in flight per port; `signHash` is serialized; other operations have a small fixed concurrency and the excess is refused, not queued. Chrome keeps a worker alive while a native port is open.

`getVersion` uses `protocol: 1`. Choose the highest common value of `supportedProtocolVersions`; none means `VERSION_UNSUPPORTED` with both lists. An action absent from `capabilities` is not sent, and a capability string never enables an operation by itself.

**Side effects of the first two commands.** In the current host, `getVersion` and `getCapabilities` answer from constants. Process start-up sets the error-reporting mode, reads `host.json`, constructs the certificate and key providers without enumerating or opening anything, and writes one log record to stderr. No certificate store, key, trust store or PKCS#11 module is accessed while the signing gate is closed and no module is listed. D1 does not rely on more than this.

**Correlation.** The worker creates the native `requestId` (UUID); a page identifier is never forwarded as such. Each pending request is **settled exactly once**, by the matching valid response, a disconnect or its deadline; settlement clears the timer and removes the port listeners. A response is accepted only if it matches the pending ID and passes the schema of that action's result. An unexpected, mismatched, malformed or duplicate message closes the port; anything arriving after settlement is ignored.

**Errors.** Only codes of `errors/registry.json`, with fixed messages; host or browser text is never forwarded to a page.

| Condition | Code |
|---|---|
| host not found or not registered | `HOST_MISSING` |
| host forbids this extension | `ORIGIN_DENIED` |
| port closed, host exited, unrecognized browser error | `NATIVE_DISCONNECTED` |
| malformed, unsolicited or mismatched response | `INVALID_MESSAGE` |
| no common protocol | `VERSION_UNSUPPORTED` |
| deadline passed | `TIMEOUT` |

Chrome's error strings are not a contract, so unknown text falls to `NATIVE_DISCONNECTED`.

**Timeouts** (*proposal*, revisited after hardware): 10 s for `getVersion` and `getCapabilities`; 150 s for `signHash`, above the observed 2-minute authorization window. A timeout disconnects the port, which cancels a pending consent. A `signHash` without a response has an **unknown** result: never retried, reconciled at the Hub (SPEC §8.4).

**Worker lifecycle.** No operation is persisted or resumed. After termination, restart, update or host crash, pending requests fail and nothing is replayed.

**Validators.** Ajv standalone code generated at build time from the canonical schemas, not committed. No runtime compilation, `eval` or `new Function`. Runtime helpers of Ajv and `ajv-formats` are bundled. The browser delivers parsed objects, so duplicate JSON members can only be refused by the host.

**Storage.** `storage.local` holds only approved origin, instance ID and approval time. No authorization, digest, signature or certificate is persisted. Tampered storage cannot create trust: the host checks its own store and `claims.origin`.

**Logging.** Event codes, action names and durations. No payloads, origins, certificate data or identifiers.

**Identity.** Development builds carry the P2-D10 key, hence a fixed ID. Production-mode builds carry no `key`; store IDs are assigned at publication (P8) and never inherit the development one.

**Permissions by stage.**

| Stage | Manifest permissions |
|---|---|
| P3-D1 | `nativeMessaging` only |
| P3-D3 | adds `storage`, `scripting`, `optional_host_permissions: ["https://*/*"]` |
| never without new approval | `externally_connectable`, `host_permissions`, `<all_urls>`, static `content_scripts`, `web_accessible_resources`, `tabs` |

**Optional host permission model.** The manifest entry only declares what may be requested; nothing is granted at install. The options page requests one pattern, from a user gesture, never because of a page message. Rules and limitations (Chrome documentation, read 14/12/2026; none verified in a browser yet):

- An omitted port in a match pattern means **every** port. A default-port origin is therefore requested as `https://host:443/*`, another as `https://host:port/*`; no `*.` host. That Chrome and Edge enforce port-scoped grants and content-script matches this way is verified first in P3-D3. **If they do not, P3-D3 stops and reports before implementing.**
- The grant is a browser capability (scripting and requests toward that host), not an approval. Page access needs both a stored approval created by the user **and** the live permission; native trust is a third, separate fact that no grant creates.
- The worker compares `sender.origin` exactly, so it does not depend on the browser's granularity.
- After `permissions.remove`, a later request usually restores the grant without a prompt: the extension asks for its own confirmation.
- Unregistering a content script does not remove one already injected: revocation is enforced in the worker.
- The user inspects and revokes approvals in the options page, and can also change site access in the browser; the extension reacts to permission changes and never treats a broader browser grant as more approvals.
- Scripts are registered for the main frame only; a frame inherits nothing.

**Browser versions** (pending, P3-Q8). Four different statements:

| Statement | Value |
|---|---|
| API-compatible floor | 106 (`sender.documentId`, `documentLifecycle`); native-port keepalive 105, optional host permissions 102, dynamic content scripts 96 |
| Manifest `minimum_chrome_version` (*proposal*) | 111: Vite 8's default build target is `chrome111`/`edge111`; P3-D1 confirms what WXT actually emits |
| Officially supported (*proposal*) | Chrome and Edge Stable and Extended Stable that still receive vendor security updates at the time of a release |
| Tested | only the exact versions recorded in evidence |

A version that can run the extension is not thereby supported. Edge parity is assumed from the shared engine and not yet verified.

**Chrome and Edge.** Separate build targets from one source. Native host registration differs per browser (registry keys on Windows). Edge behaviour is unverified on this Linux workstation.

## 5. Page bridge (*proposal*, contract in P3-D2)

Envelope, in `packages/protocol` so that the Apache-2.0 SDK never imports extension code: `{ channel: "signport", version: 1, direction: "request" | "response", requestId, operation, payload }`; a response carries `success` with `result`, or `error` `{code, message, retryable}`. The correlation identifier is the page's `requestId`; the worker maps it to its own native ID.

| Operation | Exposed | Note |
|---|---|---|
| `detect` | P3-D4 | extension and host presence, versions; no certificate data |
| `listCertificates`, `readCertificate` | P3-D4 | off by default; see below |
| `signHash` | P3-D5 | the page does not supply `origin` |
| trust operations | never | options page only |

**Certificate disclosure** (approved direction). Off by default, enabled per origin by explicit user approval. Only the minimum metadata, with the existing masking; enumeration opens no private key and raises no provider or PIN prompt; no browsing of the certificate store; DER only for a certificate the user selected for that origin, never arbitrary reads; rate and concurrency limits. The field-level disclosure and selection policy is reviewed before P3-D4 is implemented.

**Request limits** (approved direction). Bounds per origin, per tab and frame, on outstanding requests overall and on native ports; a payload of at most the protocol's 256 KiB; a deadline per request; cancellation on navigation, tab close and disconnect; excess refused at once; no queue without a bound and no automatic retry. Worker termination discards all counters and pending requests. P3-D2 defines the error code and its semantics and compatibility; numbers are set in the stage that implements each limit.

**Checks at each boundary.**
- Page to content script: `event.source === window`, `event.origin === location.origin`, closed schema, size limit, known operation; replies use the exact `targetOrigin`.
- Content script to worker: a `runtime` port; the worker takes `sender.id`, `sender.origin`, `sender.tab.id`, `sender.frameId === 0` and the document ID from the browser, never from the message; the origin must be approved **and** its permission still granted; schema validated again; only validated fields are copied.
- Worker to host: canonical request schema; `origin` set from the sender.
- Host: as in P2; `origin` must equal `claims.origin`.

**Binding and cancellation.** A request belongs to one tab, frame and document. Navigation, tab close, port loss or revocation disconnects the native port. A response goes only to the port that asked.

Origin checks do not protect against script running on the approved origin (XSS or a compromised dependency). Such script can send any permitted message. What stops a silent signature is the signed single-use authorization, the native consent and the online consumption.

## 6. Onboarding, revocation and the protocol gap

**Existing enrollment.** The operator reads issuer, `instance_id`, `kid` and thumbprint on the Hub server and runs `trust add`; the host fetches instance data and JWKS from that issuer only and stores keys only if everything matches. No trust on first use. A browser-launched host cannot change trust (P2 §6.5, P2-D6).

**Origin binding.** The Hub sets `claims.origin` to the installation's issuer origin and the host requires equality, so the approved web origin of an installation is its pinned issuer origin. A client application on another origin cannot request a signature under the current contracts; changing that is not part of P3.

**Gap.**
1. The extension cannot ask whether an origin belongs to a trusted installation (SPEC §27.1.1).
2. Revocation cannot remove native trust (SPEC §27.1.4 requires removal of permission, script **and** native trust, and end of pending operations).

| Option | Content | Assessment |
|---|---|---|
| A | no contract change; native trust only by CLI | does not meet §27.1.4 without a manual step |
| **B (approved direction)** | two protocol 1 actions: `getTrustStatus {origin}` and `removeTrust {origin, instanceId}` with native confirmation; enrollment stays CLI | meets §27.1; only reduces trust; narrow exception to P2-D6 |
| C | B plus enrollment from the browser | rejected: no browser enrollment, key registration or replacement, store editing or first-use trust |
| D | separate onboarding protocol or protocol 2 | protocol 2 stays open until the P3-D2 compatibility analysis |

The approval covers the direction only. Implementation and its review need P3-D2 authorization.

### 6.1 Requirements and positions for P3-D2

| Subject | Requirement |
|---|---|
| Target | exactly one record whose issuer equals `origin` **and** whose `instance_id` matches; whole instance only, never a key |
| Requesting origin | asserted by the extension and **not authenticated by the host**, as in `signHash`; offered only from the options page |
| Extension identity | the existing caller allow-list; unlisted callers get nothing |
| Status disclosure | trusted or not, and `instance_id` when trusted; no listing, keys or thumbprints |
| Confirmation | native window naming the issuer and `instance_id`, cancel by default |
| Cancel, close, disconnect | no change (`CONSENT_DECLINED` or `NATIVE_DISCONNECTED`) |
| Replay | every removal needs a new confirmation; a repeat on an absent record changes nothing |
| Concurrency, atomicity | under the existing writer lock, re-matching the target inside it; existing temporary-file-and-rename write; an unreadable store is never overwritten |
| Audit | event and result code only |
| Confused deputy, cross-origin | pages cannot reach the actions; the native window is the enforcement point |
| Administration | only these two actions; the `trust` command line stays unreachable from a browser launch |

**In-flight authorizations.** The pipeline reads trust before consent and again before consumption, so a removal before consumption refuses the operation without consuming it. It does **not** re-read trust afterwards: a removal between consumption and signing would not stop that signature. Disconnecting the pending port cancels it. P3-D2 decides whether to add a re-check before key use, which changes the signing pipeline (P3-Q9). After removal, every new request for the instance is refused; re-enrollment is CLI only.

**Revocation order.** Stop new requests, disconnect pending ports, unregister the script and remove the permission, call `removeTrust`. If the host is unreachable or the user declines, the extension side stays revoked and says that the native record remains.

### 6.2 What the exception touches

P2-D6 stays in force except as follows.

| P2-D6 invariant (P2 §6.5) | Effect |
|---|---|
| No trust on first use; operator supplies issuer, instance, `kid`, thumbprint | unchanged |
| Provisioning verbs only in command-line mode; a browser launch cannot change trust | **narrowed** to permit one confirmed removal of one instance |
| Rotation continuity (`add-key`), host never fetches keys during `signHash` | unchanged |
| Revocation by `trust remove` / `remove-key` | a second path to instance removal |
| Unreadable store fails closed and is never overwritten | unchanged; now also required of the new path |

Also changed: a browser-launched process would read the trust store even while signing is closed, and would be able to show a window.

**Evidence to re-establish.** Formally accepted evidence affected: P2-D1 (dispatcher, strict validation), CA-1 (contracts), P2-D2 (trust store, provisioning, pipeline). P2 stage D6 is **not** formally accepted, so it has no acceptance to carry over; its integration run is M2 technical validation only. Rerun: Protocol suite; Desktop `TrustStoreTests`, `ProvisioningTests`, `PipelineTests`, `ArchitectureTests`, `CallerPolicyTests`, `SessionTests`, `ProtocolTests`, `SchemaParityTests`; the `eng/mutate.py` entries on the trust store, provisioner, dispatcher and caller policy; `tests/integration/p2_signing.py` (including its trust-removal case); Hub and Engine only if shared schemas change. New negative tests and mutations: confirmation bypass, issuer match, instance match, re-match under the lock. Previous acceptance does not cover the new mutation path.

### 6.3 Compatibility (preliminary; final in P3-D2)

`capabilities` is a closed, unique list of at most 16 known actions, so this is **not** automatically backward compatible. Approved direction: clients ignore unknown capability names, hosts still refuse unknown operations, known commands and responses stay strictly validated.

| Case | Expected |
|---|---|
| existing host, existing client | works as today |
| existing host, new client | trust actions not advertised, so not sent; feature reported unavailable; if sent, the host answers `INVALID_MESSAGE` |
| new host, existing client (draft.3 schema) | `getVersion` carries unknown names and **fails** strict validation: incompatible |
| new host, new client | works |
| unknown capability | ignored; enables nothing |
| unknown operation | client does not send; host refuses with `INVALID_MESSAGE` |
| missing required capability | not sent; error code defined in P3-D2 |
| malformed capability values | `INVALID_MESSAGE`, port closed |
| duplicate capabilities | rejected |
| unsupported protocol version | host answers `VERSION_UNSUPPORTED` with its versions; the client stops |

No extension or host is distributed, which limits who is affected but does not make the change compatible. P3-D2 justifies additive protocol 1 evolution or a new negotiated version from this analysis. A P3-D1 build regenerates validators from the repository schemas, so it follows the contract when rebuilt.

## 7. Stages

States, never conflated: **implemented** (code and tests exist), **integrated** (merged), **synthetically validated** (stage gates met on synthetic evidence), **formally accepted** (all gates including physical, recorded by the maintainer), **operationally enabled** (no P3 stage does this).

Common to all stages, unless a stage says otherwise: own authorization; CI is the `extension` job (§10) plus the Protocol and Desktop jobs when those components change; no integration test before D5; negative tests; mutations for new controls only; one focused independent security review where a control changes; acceptance requires P2 formally accepted; synthetic data only.

| Stage | Objective | Depends on |
|---|---|---|
| D0 | this plan and ADR-0018 | — |
| D1 | scaffold and native transport | D0 |
| D2 | contracts: page envelope; onboarding actions and host support | D1, P3-Q1/Q2 |
| D3 | onboarding and revocation | D2 |
| D4 | page bridge and content script, no signing | D3 |
| D5 | authorized signing relay | D4 |
| D6 | lifecycle resilience and browser security validation | D5 |
| D7 | formal acceptance | D6, P2 accepted |

CI for the extension (§10) reaches `main` with or before D1.

### D1 — scaffold and native transport
- **Scope:** WXT/MV3 project; Chrome and Edge builds; `nativeMessaging` only; transport abstraction with one port per operation and per-connection negotiation; `getVersion`, `getCapabilities`; generated validators; correlation, single settlement, timers and listener disposal, disconnect, host-absent, version-incompatible and malformed-response handling; minimal popup showing status.
- **Excludes:** content scripts, page bridge, certificate access, `signHash`, `signBatch`, trust query or mutation, real certificates, any operational extension identity, publication, host permissions.
- **Files:** `apps/extension/**`, the CI workflows. **Protocol:** read-only input.
- **Invariants:** unvalidated data is never used; fail closed; no retry of an unanswered command; no runtime code evaluation.
- **Unit/negative:** fake port replaying `fixtures/v1/native` valid and invalid cases; wrong ID; unexpected, late and duplicate responses; oversize; timeout; disconnect at each step; exactly one settlement and no listener left; each browser error string and an unknown one; no common version.
- **Integration:** none; a real host is not a prerequisite. **Mutations:** correlation match, validator call, version selection, timeout handling.
- **Review:** one focused security review of the diff.
- **Accept when:** CI green on both builds; artifact checks pass with their negative controls; the dependency verification of §11 is complete and its licence report approved; P3-Q8 is decided.
- **Hardware:** none.

### D2 — contracts
- **Scope:** page envelope schema and fixtures; the two trust actions of §6, tolerant capability handling, registry codes, host implementation with native confirmation; the final compatibility analysis.
- **Excludes:** extension UI, any change to authorization claims or signing.
- **Files:** `packages/protocol/**`, `apps/desktop/**` limited to the trust contract work and its tests (named in the authorization).
- **Invariants:** §6.1; strict validation of known commands and responses; browser mode can only reduce trust; no key material in output; no change to Local Authorization, consent, enrollment, JWS validation, replay protection, consumption or `OperationalSigning`.
- **Tests:** the matrix of §6.3; the reruns and new negatives and mutations of §6.2.
- **Review:** security review required. **Accept when:** Protocol and Desktop suites green on Windows and Linux.
- **Hardware:** confirmation window behaviour on Windows 11.

### D3 — onboarding and revocation
- **Scope:** options page; exact HTTPS origin entry and normalization; permission request on gesture; dynamic content script registration (inert); storage; revocation sequence of §6.
- **Excludes:** page operations. **Files:** `apps/extension/**`. **Protocol:** D2 actions.
- **Invariants:** exact origin; no wildcard, credentials or redirect; denial enables nothing; localhost only in development builds.
- **Tests:** EXT-05 (two installations), EXT-06 origin cases, permission removed outside the extension, host unreachable during revocation; browser test of the permission flow where automatable. **Mutations:** origin equality including port, revocation order.
- **Review:** required. **Accept when:** those cases pass. **Hardware:** none beyond Chrome/Edge.

### D4 — page bridge
- **Scope:** content script; worker sender policy; `detect` and certificate disclosure as in §5 (its field policy reviewed first); limits.
- **Excludes:** `signHash`. **Files:** `apps/extension/**`. **Protocol:** page envelope.
- **Invariants:** §5 checks; page never supplies origin; no generic forwarding.
- **Tests:** forged, replayed and cross-origin messages, iframes, lookalike origins, redirects, two tabs, navigation mid-request, prototype keys, oversize, flood; SEC-01 extension part. **Mutations:** each sender check, response routing.
- **Review:** required. **Accept when:** EXT-02, EXT-03, EXT-06 cases pass in Chromium. **Hardware:** certificate reading on Windows 11 (inherits D3 of P2).

### D5 — signing relay
- **Scope:** `signHash` relay, cancellation, unknown-result handling.
- **Excludes:** enabling operational signing, issuing or consuming authorizations.
- **Files:** `apps/extension/**`, `tests/**`. **Protocol:** `signHash`.
- **Invariants:** one in flight; never retried; fields copied unchanged; `origin` from the sender.
- **Tests:** fake port for every error code; end to end with a test host built from the product pipeline, real Hub and Engine, synthetic keys (needs .NET; feasibility on Linux to be confirmed in D5). The product host refuses `signHash` while the gate is closed, and that refusal is tested. **Mutations:** retry, origin source, serialization.
- **Review:** required. **Accept when:** replay, expiry, revocation and origin mismatch are refused end to end.
- **Hardware:** consent focus with `--parent-window=0` (a service worker caller), provider windows, latency.

### D6 — resilience and browser security
- **Scope:** worker termination, update, host absent or crashing, revocation mid-operation (EXT-07); automated browser suite; consolidated security review.
- **Excludes:** new features. **Files:** `apps/extension/**`, `tests/**`, CI.
- **Tests:** real Chromium with the unpacked extension against the test host; full negative matrix of §9. **Mutations:** the accumulated extension list once.
- **Accept when:** no open Critical or High finding; residual risks recorded. **Hardware:** Edge and Windows runs.

### D7 — formal acceptance
- **Scope:** Chrome and Edge on Windows 11 with the accepted host: EXT-01..07, SEC-01, two independent installations; acceptance report.
- **Excludes:** store publication (REL-01 stays open until P8/P9).
- **Accept when:** P2 is formally accepted and every case has recorded evidence.

**Integration milestones** (*proposal*): P3-M1 after D4, P3-M2 after D6, final at D7.

## 8. Phase acceptance

EXT-01..EXT-07, SEC-01 and the SPEC §13/§28 evidence, in Chrome and Edge against the real host; P2 formally accepted. Synthetic or Linux results never replace physical evidence.

## 9. Threat model

Assets: signing authority, authorization JWS, digest, certificate identity data, trust records, user consent. Actors: malicious site, script on an approved origin, another extension, local software of the same user, compromised dependency or build. Assumptions: the browser reports sender data correctly; the user profile is not compromised; host verification and native consent hold. Entry points: page messages, extension pages, native port, storage, build pipeline.

| ID | Threat | Mitigation (stage) | Residual | Test |
|---|---|---|---|---|
| T-01 | malicious or lookalike site | per-origin permission, exact match (D3, D4) | user approves a hostile origin; host still needs a pinned issuer | EXT-06 |
| T-02 | cross-origin or nested frame | main frame only, sender checks (D4) | — | iframe cases |
| T-03 | XSS or compromised same-origin script | no generic command; authorization, consent, consume (D4, D5) | can request, spam consent or read certificate data if exposed | SEC-01 |
| T-04 | confused deputy, request substitution | origin from the browser; fields bound by JWS, checked by host (D5) | — | altered-field cases |
| T-05 | forged or unsolicited messages | schema, source and correlation checks (D1, D4) | — | negatives |
| T-06 | replay | no retry; online single-use consume (D5) | — | replay case |
| T-07 | cross-tab or cross-frame mix-up | binding per port and document (D4) | — | two-tab cases |
| T-08 | worker restart, host reconnect | nothing resumed (D1, D6) | unknown result needs Hub reconciliation | EXT-07 |
| T-09 | storage tampering | storage creates no trust (D3) | local software of the user can also edit `trust.json` (P2) | tamper case |
| T-10 | flooding, oversize | limits and refusal (D4) | consent fatigue | flood case |
| T-11 | prototype pollution, schema bypass | closed schemas, field copy, no object merge (D1, D4) | — | fuzz cases |
| T-12 | data leakage | code-only logs, fixed errors, minimal exposure (all) | approved origin receives what is exposed | log tests |
| T-13 | compromised dependency or remote code | pins, lockfile, artifact inspection (D1) | publisher provenance partly unverified (D-R13 is limited to v0.1.0) | artifact checks |
| T-14 | another extension | no `externally_connectable`; host allow-list (D1) | — | manifest check |
| T-15 | hostile site asks for trust removal | options page only, native confirmation (D2, D3) | — | page-call negative |

**Review material for D0:** this plan, ADR-0018, §6 options and the P3-Q list. Stage reviews: one independent reviewer (Opus High) per consolidated diff; implementation on Sonnet High; at most 3 reviews at once, delegation depth 1.

## 10. CI and validation

- New `extension` job in `scaffold.yml`; Quick CI runs it when `apps/extension/`, `packages/protocol/` or the workflows change; new Targeted scope `extension`; included in full mode. The `desktop` and `integration` jobs keep their own triggers. No unrelated Hub, Engine or Desktop suite is rerun on purpose.
- Steps: frozen install; `tsc --noEmit`; Biome; Vitest; Chrome build; Edge build; artifact checks; licence report.
- **Artifact checks** on the generated output, not the source config: exact permission set for the stage; no unexpected `host_permissions`, `content_scripts`, `externally_connectable` or `web_accessible_resources`; CSP absent or no weaker than the Manifest V3 default; no `eval`, `new Function`, remote script or remote import; no development `key` in production mode. Each check has a fixture that must fail it.
- Protocol compatibility: validators are regenerated and every native fixture is run.
- Browser integration (D6): Chromium on Linux. Windows 11 Chrome and Edge only for formal evidence (D7).
- A new workflow scope must be on `main` before it is dispatched (P2 rule, P2 §9.1).
- Reports list jobs run and jobs skipped.

## 11. Dependencies (approved for planning; installation needs P3-D1)

Direct versions approved on 14/12/2026. Metadata read from the npm registry that day; nothing installed. New `apps/extension/package.json` and its own `pnpm-lock.yaml`, `"packageManager": "pnpm@12.4.2"`, Node 22.19.0, exact versions; a version changes only with a justification.

| Package | Version | Licence | Kind | Purpose | Node | npm provenance |
|---|---|---|---|---|---|---|
| `wxt` | 0.21.5 | MIT | direct, dev | MV3 build, manifest, Chrome/Edge targets | >=22 | yes |
| `vite` | 8.4.0 | MIT | direct, dev (peer of WXT and Vitest) | bundler; same version as the Protocol lockfile | ^20.19 or >=22.12 | yes |
| `typescript` | 6.0.3 | Apache-2.0 | direct, dev | type check; 7.x is a new native line, not needed here | >=14.17 | no |
| `vitest` | 5.1.2 | MIT | direct, dev | tests; Protocol pin | ^22.12 | yes |
| `ajv` | 8.20.0 | MIT | direct (helpers bundled) | validator generation; Protocol pin | — | no |
| `ajv-formats` | 3.0.1 | MIT | direct (bundled) | `date-time`, `uri`; Protocol pin | — | no |
| `@biomejs/biome` | 2.5.15 | MIT OR Apache-2.0 | direct, dev | lint and format, one tool | >=14.21 | yes |

Browser types: none direct; WXT brings `@wxt-dev/browser`. `@playwright/test` is a D6 decision. All packages have registry signatures.

Supply chain: the direct dependencies of `wxt` declare MIT, ISC (`linkedom`, `@topcli/prompts`) or BSD-3-Clause (`filesize`). They include a store upload tool (`publish-browser-extension`) and a template downloader (`giget`); neither is invoked and CI holds no store credential.

**Before P3-D1 is accepted:** verify exact upstream metadata and Node/pnpm compatibility; review the whole transitive graph, separating shipped from build-time code; licences; lifecycle and install scripts; available provenance attestations, recording what cannot be verified; frozen-lockfile installs; no avoidable duplicates; inspect the generated artifacts. The v0.1.0 provenance risk acceptance (D-R13) covers that source-only pre-release only and does **not** extend to extension artifacts.

## 12. Hardware reintegration

P3 may rely on: protocol 1 schemas, the host argument check, the error registry and the P2 refusal semantics.

Unverified on hardware: consent focus and visibility from a service worker (`--parent-window=0`) on Windows 11 (A1-07, P2 D1 focus spike); Edge behaviour; browser behaviour on disconnect (A1-11); provider and PIN windows, timing and error codes with A3 (P2 D7c); the 150 s proposal.

After the campaigns: map each finding to stages D1, D5 and D6; rerun the affected transport, timeout, cancellation and error tests; repeat D7 cases not yet evidenced. Contract changes go through `packages/protocol` with a compatibility analysis. P3 formal acceptance stays blocked until P2 is accepted.

## 13. Decisions

**Approved (14/12/2026):** ADR-0018 and its ADR-0013 cross-reference; the D1 scope; certificate enumeration as a later, off-by-default, per-origin capability (P3-Q4); narrow Desktop trust-contract changes while P2 is open (P3-Q5, P3-D2 authorization still needed); the dependency versions of §11 for planning (P3-Q6); bounded request handling as a direction.

**Approved as a direction, with conditions:**

| ID | Direction | Still to establish |
|---|---|---|
| P3-Q1 | trust status query and confirmed revocation; enrollment CLI only; P2-D6 narrowed, not removed | P3-D2 specification, tests, security review |
| P3-Q2 | tolerant capability discovery; amend protocol 1 | additive change or new version, from the P3-D2 analysis |
| P3-Q3 | optional HTTPS host permissions under §4 constraints | port-exact enforcement in Chrome and Edge, before P3-D3 implements |
| P3-Q7 | bounded requests | error contract in P3-D2; numbers in the implementing stages |

**Pending:**

| ID | Question | Recommendation |
|---|---|---|
| P3-Q8 | minimum browser version and support policy | manifest 111, supported = vendor-updated Stable and Extended Stable; confirm in P3-D1 (Chrome 105 is not adopted) |
| P3-Q9 | re-check trust after consumption, before key use? | yes, as a tightening: a refusal there spends an already consumed authorization, which is acceptable after an explicit revocation; confirm in P3-D2 |

No stage is authorized by this section.
