# P3 — Browser Extension: technical plan

**Status: P3-D0 approved as the controlling development plan on 14/12/2026**, subject to the stage-specific authorizations and gates defined in this document. P3 formal component acceptance remains blocked pending P2 formal acceptance. Nothing here is implemented or authorized for implementation. The sequencing exception is [ADR-0018](../architecture/ADR-0018-p3-overlap-with-p2-acceptance.md). §13 separates what the maintainer approved on 14/12/2026, what is approved only as a direction, and what is pending. Items marked *proposal* are not decisions. A bare `Dn` in this plan is a P3 stage; P2 stages and decisions are written `P2 Dn` or `P2-Dn`.

**P3-D1 — SYNTHETIC DEVELOPMENT VALIDATION ACCEPTED (16/12/2026).** Record: [P3-D1 synthetic validation](P3-D1-synthetic-validation.md). Development validation and development integration are not formal P3 acceptance, operational acceptance or production authorization; formal acceptance stays blocked until P2 is accepted.

**P3-D2 — DEVELOPMENT-VALIDATED (synthetic) and INTEGRATED on 19/12/2026 (PR #85); not formally accepted.** The maintainer approved D2-1..D2-14 and the §6.3 exception on 18/12/2026. Record, decisions D2-1..D2-14, the §6.5 matrix and the §6.1 evaluation: [P3-D2 record](P3-D2-contracts-host-trust.md). Formal P3 acceptance stays blocked by P2 and D7; the §6.1 check is evaluated, not implemented; D2b is not started.

**P3-D3 — IMPLEMENTED on a branch (draft PR), Node-level validation only; no browser experiments, not merged.** Record: [P3-D3 implementation](P3-D3-onboarding.md).

**P3-D2b — DESIGN APPROVED for development implementation (19/12/2026).** Maintainer decisions M1 to M9 and [ADR-0019](../architecture/ADR-0019-p3-d2b-release-gate-and-trust-store-format-2.md); design and review record: [P3-D2b design](P3-D2b-revocation-design.md). The implementation is a separate branch and PR, not merged before its own security review and the maintainer's decision. Guarantee G1 covers the release authorization only; malicious same-user rollback, restore of a whole directory and snapshots are outside the initial guarantee, and a separate threat-model decision is mandatory before D5.

## 1. Requirements and scope

Normative: SPEC §8.4 (Native Messaging v1), §27 (multi-instance trust), EXT-01..EXT-07, SEC-01, REL-01, §13 and §28 (exit evidence: Native Messaging and multi-instance flow in Chrome and Edge, security tests of §27); contracts in `packages/protocol` (ADR-0007); `apps/extension/AGENTS.md`.

In scope: the WXT/Manifest V3 extension for Chrome and Edge; its page bridge contract; onboarding and revocation; the minimum contract and host support they need, if approved. Out of scope: the SDK (P4), Hub workflow (P5), batches (`signBatch`), installer and operational host registration (P8), store publication, Firefox, operational signing.

## 2. Current state

| Item | State |
|---|---|
| Protocol 1 schemas, fixtures, error registry | exist (`0.1.0-draft.3`) |
| Host `getVersion`, `getCapabilities`, certificate reading | implemented; P2 D1/D2 accepted, P2 D3 not |
| Host `signHash` | integrated, closed by `StageGates.OperationalSigning = false` |
| Host trust | operator CLI only (`trust add/add-key/remove/remove-key/list`), no browser-facing action; P3-D2 branch has protocol 2 `getTrustStatus` and confirmed `removeTrust` (P3-D2) |
| Page bridge envelope, protocol 2 | P3-D2: `schemas/v1/bridge/`, `schemas/v1/native/protocol-2/` |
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

**Connection and negotiation.** The host keeps no negotiation state: it requires no `getVersion` before another command, and each `runtime.connectNative` port starts a new host process, possibly a newly installed version. Negotiation is therefore **per connection**. For interactive operations the worker opens one port per operation (`getVersion`, then the command, then disconnect). This follows the host lifecycle: closing a port cancels only that operation's pending consent, a caller that outruns the queue ends only its own session, and no state crosses operations. One message is in flight per port; `signHash` is serialized; other operations have a small fixed concurrency and the excess is refused, not queued. **D1 exception (maintainer decision, P3-D1 remediation):** the two parameterless diagnostics, the one-shot `getVersion` and the port read of `getCapabilities`, may share one in-flight exchange each, with the caller's sender validated before it joins, at most four callers per operation, the excess refused (internal `RATE_LIMITED` answer) and no queue, retry, cache or reuse of a settled result. A one-shot call that outlives its 10 s deadline is not repeated until the browser call itself settles; a deadline settles the caller, not the host process. The exception does not extend to signing, trust or certificate operations. **Error contract clarification:** `RATE_LIMITED` and the extension's own `INTERNAL_ERROR` are local popup↔worker results, not canonical `NativeError` values, and carry `source: "extension"`; failures from a validated host response carry `source: "host"`. Neither is forwarded to a page bridge; how D2 exposes them requires its own decision. Chrome keeps a worker alive while a native port is open.

`getVersion` uses `protocol: 1`. A `VERSION_UNSUPPORTED` failure in a protocol 1 envelope is a conforming answer to a pending request (§6.5). Choose the highest value of `supportedProtocolVersions` that the client itself supports (only 1 until P3-D2); none means `VERSION_UNSUPPORTED` with both lists. An action absent from `capabilities` is not sent, and a capability string never enables an operation by itself.

**Diagnostics.** SPEC §8.3 names `sendNativeMessage` for short diagnostics and `connectNative` for interactive operations. The popup asks the service worker, the only owner of native transport, which sends a one-shot protocol 1 `getVersion` with `sendNativeMessage`; it needs no prior negotiation state. Operations that need negotiated protocol 2 state or native consent use a native port. The port transport for interactive operations is built in P3-D1 and tested with `getVersion` and `getCapabilities`.

**Side effects of the first two commands.** In the current host, `getVersion` and `getCapabilities` answer from constants. Process start-up sets the error-reporting mode, reads `host.json`, constructs the certificate and key providers without enumerating or opening anything, and writes one log record to stderr. No certificate store, key, trust store or PKCS#11 module is accessed while the signing gate is closed and no module is listed. D1 does not rely on more than this.

**Correlation.** The worker creates the native `requestId` (UUID); a page identifier is never forwarded as such. Each pending request is **settled exactly once**, by the matching valid response, a disconnect or its deadline; settlement clears the timer and removes the port listeners. A response is accepted only if it matches the pending ID and passes the schema of that action's result. An unexpected, mismatched, malformed or duplicate message closes the port; anything arriving after settlement is ignored.

**Errors.** Only codes of `errors/registry.json`, with fixed messages; host or browser text is never forwarded to a page.

| Condition | Code |
|---|---|
| host not found or not registered | `HOST_MISSING` |
| host forbids this extension | `ORIGIN_DENIED` |
| port closed, host exited, unrecognized browser error | `NATIVE_DISCONNECTED` |
| malformed, unsolicited or mismatched response | `INVALID_MESSAGE` |
| no common protocol, or the host's `VERSION_UNSUPPORTED` failure for the pending request | `VERSION_UNSUPPORTED` |
| known action the host does not offer | `DRIVER_UNAVAILABLE` (current host) |
| deadline passed | `TIMEOUT` |

Chrome's error strings are not a contract, so unknown text falls to `NATIVE_DISCONNECTED`.

**Timeouts** (*proposal*, revisited after hardware): 10 s for `getVersion` and `getCapabilities`; 150 s for `signHash`, above the observed 2-minute authorization window. A timeout disconnects the port, which cancels a pending consent. A `signHash` without a response has an **unknown** result: never retried, reconciled at the Hub (SPEC §8.4).

**Worker lifecycle.** No operation is persisted or resumed. After termination, restart, update or host crash, pending requests fail and nothing is replayed.

**Validators.** Ajv standalone code generated at build time from the canonical schemas, not committed. No runtime compilation, `eval` or `new Function`. Runtime helpers of Ajv and `ajv-formats` are bundled. The browser delivers parsed objects, so duplicate JSON members can only be refused by the host.

**Storage.** `storage.local` holds only approved origin, issuer (equal to the origin in the current deployment model, §6.1), instance ID and approval time. No authorization, digest, signature or certificate is persisted. Tampered storage cannot create trust: the host checks its own store and `claims.origin`.

**Logging.** Event codes, action names and durations. No payloads, origins, certificate data or identifiers.

**Identity.** Development builds carry the P2-D10 key, hence a fixed ID. Production-mode builds carry no `key`; store IDs are assigned at publication (P8) and never inherit the development one.

**Permissions by stage.**

| Stage | Manifest permissions |
|---|---|
| P3-D1 | `nativeMessaging` only |
| P3-D3 | adds `storage`, `scripting`, `optional_host_permissions: ["https://*/*"]` |
| never without new approval | `externally_connectable`, `host_permissions`, `<all_urls>`, static `content_scripts`, `web_accessible_resources`, `tabs` |

**Optional host permission model.** The manifest entry only declares what may be requested; nothing is granted at install. Five separate things, none implying another:

| Layer | What it is |
|---|---|
| Browser host permission | a browser grant (scripting and requests toward the host), requested with match patterns |
| Injection eligibility | which pages a registered content script matches |
| Extension approval | the exact origin the user approved, stored by the extension |
| Native trust | the pinned installation in the host's store |
| Hub authorization | the single-use signed authorization for one operation |

The options page requests from a user gesture, never because of a page message. Rules and limitations (vendor documentation read on 14/12/2026; nothing verified in a browser):

- In Chrome match patterns an omitted port matches every port. The extension requests the explicit port (`https://host:443/*` for a default-port origin) and no `*.` host. **This does not establish that the granted permission is limited to that port**, in Chrome or Edge; Edge documentation describes no port in patterns.
- The worker independently requires the browser-provided `sender.origin` to equal an approved origin, port included, and a content script does nothing before the worker has confirmed it.
- If a grant turns out to be host-wide where it was meant to be port-specific, **stop and report before implementing**. A host-wide grant with narrower enforcement in the worker is an alternative design that is **not approved**.
- Page access needs both the stored approval and the live permission. A permission removed outside the extension deletes or suspends the approval, so that granting it again in the browser does not revive it. Registrations and approvals are reconciled at install, update, startup and permission events, failing closed.
- After `permissions.remove`, a later request usually restores the grant without a prompt: the extension asks for its own confirmation.
- Registrations persist by default, and unregistering does not remove a script already injected: revocation is enforced in the worker, which also rejects orphaned scripts.
- The user inspects and revokes approvals in the options page and can change site access in the browser.
- Scripts are registered for the main frame only; a frame inherits nothing.
- Entered origins must satisfy the `HttpsOrigin` schema and `new URL(x).origin === x`, otherwise they are refused; international names are shown as punycode; `HttpsOrigin` cannot express IPv6. SPEC §27.1.1 limits `localhost` to development builds. Whether other loopback addresses and IP literals are accepted in production builds is **not decided** (P3-Q13): no prohibition is approved, P3-D2 contracts introduce none, no HTTP or TLS exception is added, and it is decided before P3-D3 implements origin entry or permission grants.

**Experiments required before P3-D3 is accepted**, in Chrome and in Edge: default port, explicit `:443`, other HTTPS ports (grant and injection separately), subdomains, cross-origin frames, navigation, redirects, permission removal and re-grant, browser restart, service worker restart, extension update, dynamic registration and exact `sender.origin` enforcement.

Sources: developer.chrome.com/docs/extensions (`develop/concepts/match-patterns`, `develop/concepts/declare-permissions`, `reference/api/permissions`, `reference/api/scripting`, `reference/api/runtime`, `develop/concepts/service-workers/lifecycle`, `develop/concepts/native-messaging`); learn.microsoft.com/microsoft-edge/extensions (`developer-guide/match-patterns`, `developer-guide/api-support`, `developer-guide/native-messaging`). Edge release-support pages were not retrieved.

**Browser support** (P3-Q8, provisional direction approved; final minimum frozen only after verification):

| Statement | Value |
|---|---|
| API floor | set by the APIs actually used: 106 with `sender.documentId`/`documentLifecycle`; port keepalive 105; dynamic content scripts 96. The floor for optional host permissions (102) is unverified |
| Manifest `minimum_chrome_version` (provisional) | 111, set explicitly |
| Build target | explicit `chrome111`/`edge111`, never a tool default; the emitted artifacts are checked |
| Officially supported | Chrome Stable and Extended Stable and Edge Stable that still receive vendor security updates at release. Edge Extended Stable is not included without verification |
| Tested | only the exact versions recorded in evidence |

111 is a technical compatibility minimum, not a claim that Chrome or Edge 111 is still supported by its vendor. Raising the minimum later stops updates for older browsers. Edge parity is assumed from the shared engine and not verified.

**Chrome and Edge.** Separate build targets from one source. Native host registration differs per browser (registry keys on Windows). Edge behaviour is unverified on this Linux workstation.

## 5. Page bridge (*proposal*, contract in P3-D2)

Envelope, in `packages/protocol` so that the Apache-2.0 SDK never imports extension code: `{ channel: "signport", version: 1, direction: "request" | "response", requestId, operation, payload }`; a response carries `success` with `result`, or `error` `{code, message, retryable}`. The correlation identifier is the page's `requestId`; the worker maps it to its own native ID.

| Operation | Exposed | Note |
|---|---|---|
| `detect` | P3-D4 | extension and host presence, versions; no certificate data |
| `selectCertificate` | P3-D4 | user selection in a native Desktop window, minimal answer (ADR-0021; replaces `listCertificates` and `readCertificate`, which are no page operations) |
| `signHash` | P3-D5 | the page does not supply `origin` |
| trust operations | never | options page only |

**Extension-internal senders.** The worker registers no `onMessageExternal` or `onConnectExternal` listener: without `externally_connectable`, Chrome still lets other extensions message it. Trust and approval requests are accepted only when `sender.id` is the extension's own, `sender.origin` is the extension origin, `sender.url` is the options page and `frameId` is 0. Content-script connections never reach those handlers, and a port name authenticates nothing.

**Certificate disclosure** (approved direction). Off by default, enabled per origin by explicit user approval. Only the minimum metadata, with the existing masking; enumeration opens no private key and raises no provider or PIN prompt; no browsing of the certificate store; DER only for a certificate the user selected for that origin, never arbitrary reads; rate and concurrency limits. The current host masks only the common name: fingerprint, serial number and issuer name are returned as they are, and `readCertificate` returns DER and chain for any fingerprint without origin scoping. These are stable identifiers that let origins correlate a user; the DER also carries subject alternative names. The Hub needs the DER to start an attempt, so any signing origin needs some disclosure, and only the extension enforces which certificate. The field-level disclosure and selection policy is reviewed before P3-D4 is implemented.

**Request limits** (approved direction). Bounds per origin, per tab and frame, on outstanding requests overall and on native ports; a payload of at most the protocol's 256 KiB; a deadline per request; cancellation on navigation, tab close and disconnect; excess refused at once; no queue without a bound and no automatic retry. Worker termination discards all counters and pending requests. P3-D2 defines the error code and its semantics and compatibility; numbers are set in the stage that implements each limit.

**Checks at each boundary.**
- Page to content script: `event.source === window`, `event.origin === location.origin`, closed schema, size limit, known operation; replies use the exact `targetOrigin`.
- Content script to worker: a `runtime` port; the worker takes `sender.id`, `sender.origin`, `sender.tab.id`, `sender.frameId === 0` and the document ID from the browser, never from the message; the origin must be approved **and** its permission still granted; schema validated again; only validated fields are copied.
- Worker to host: canonical request schema; `origin` set from the sender.
- Host: as in P2; `origin` must equal `claims.origin`.

**Binding and cancellation.** A request belongs to one tab, frame and document. Navigation, tab close, port loss or revocation disconnects the native port. A response goes only to the port that asked.

Origin checks do not protect against script running on the approved origin (XSS or a compromised dependency). Such script can send any permitted message. What stops a silent signature is the signed single-use authorization, the native consent and the online consumption.

## 6. Onboarding, revocation and the protocol gap

**Existing enrollment.** The operator reads issuer, `instance_id`, `kid` and thumbprint on the Hub server and runs `trust add`; the host fetches instance data and JWKS from that issuer only and stores keys only if everything matches. No trust on first use. A browser-launched host cannot change trust (P2 §6.5, P2-D6). That restriction is in force today.

**Origin binding, current behaviour.** The **Hub** sets `claims.origin` to the installation's issuer origin and refuses an attempt recorded with another (`IssueAuthorization.php:573-590`). The **host** compares `claims.origin` with the command origin and with `consent.instance.origin`, and `claims.iss` with the trusted record's issuer (`AuthorizationVerifier.cs:96,112,128`). **It does not compare `claims.origin` with the issuer.** A trusted installation that issued another origin would be accepted today, and trust status or revocation keyed on the issuer would not describe it.

**Gap.**
1. The extension cannot ask whether an origin belongs to a trusted installation (SPEC §27.1.1).
2. Revocation cannot remove native trust (SPEC §27.1.4 requires removal of permission, script **and** native trust, and end of pending operations).

| Option | Content | Assessment |
|---|---|---|
| A | no contract change; native trust only by CLI | keeps P2-D6; §27.1.4 needs a manual step |
| **B (approved direction)** | `getTrustStatus {issuer}` and `removeTrust {issuer, instanceId}` with native confirmation, in a negotiated **protocol 2**; enrollment stays CLI | meets §27.1; only reduces trust; narrow exception to P2-D6 |
| C | B plus enrollment from the browser | rejected: no browser enrollment, key registration or replacement, store editing or first-use trust |
| D | user-launched Desktop trust UI | keeps P2-D6; needs a user step outside the browser; new UI |
| E | separate management native host with its own name, allow-list and binary | keeps the signing host's P2-D6 intact; second registration and attack surface; still needs a native confirmation |

The approval covers the direction only. ADR-0018 decision 6 records the exception; implementation needs its own authorization.

**Revocation order.** Stop new requests, disconnect pending ports, unregister the script and remove the permission, call `removeTrust`. If the host is unreachable or the user declines, the extension side stays revoked and says that the native record remains.

### 6.1 Host issuer-origin check — restriction of the current deployment model; permanence open, P3-Q12

**Current restriction, not a permanent requirement.** The development Hub issues `claims.origin` equal to its issuer origin, and the host compares it with the command and consent origins. The host does not itself require it to equal the issuer. An application on another origin therefore cannot request signatures directly through this Hub today. SPEC §27.2 binds issuer and page origin as separate items; the maintainer does not approve their equality as a universal invariant.

**Proposed check.** P3-D2 may evaluate it as protection for the current model and implements it only under its own authorization:

- **Rule:** `claims.origin` equals the matched trusted record's issuer, by ordinal equality, before consent; otherwise `ORIGIN_DENIED` and nothing is consumed.
- **Representation:** both sides are already `HttpsOrigin` (C-12, SPEC §8.5): `https` in every mode, lowercase host, IDNA A-labels, port written only when not 443, no path, query or fragment. No development exception exists (EXC-01 concerns only the Hub to Engine link).
- **Issuers with other components:** the claims schema, trust store loading and provisioning all require `HttpsOrigin`, so no arbitrary URL is ever compared and conforming stored records need no migration.
- **Existing vectors:** the only one with a different origin and issuer is the negative "untrusted issuer" case, whose current outcome must not change.
- **Replaceable:** it is recorded as a restriction of the current model that a reviewed contract decision can replace. It must not be written into schemas, the trust store format or evidence in a way that settles P3-Q12. If a supported configuration needs different origins, stop and present the conflict.
- **Tests:** issuer B with `origin` A rejected (accepted today); other port, explicit 443, uppercase and trailing-dot variants; `consent.instance.origin`; a Hub test of current behaviour pinning `origin` to `iss`; verifier and pipeline suites rerun.

**P3-Q12 — application origin distinct from the issuer.** Resolved before the definitive P4 JavaScript SDK design, and so before P5 relies on it. D0 adds no external-origin support. Candidate properties, not protocol requirements; representation and storage are not fixed:

- origins authorized for one installation through trusted CLI configuration, never supplied by a page, the extension or the authorization itself;
- per-tenant application registration, enforced by the Hub when it issues;
- Desktop enforcement of the trusted origin set, against the sender origin the browser provides;
- consent that shows issuer and application origin separately;
- browser approval and revocation for each origin;
- prevention of cross-origin and cross-installation substitution and of a confused deputy.

### 6.2 Requirements for the two trust actions (P3-D2)

The host enforces all of these without trusting the extension.

| Subject | Requirement |
|---|---|
| Target | identified by trusted `issuer` **and** `instance_id`, never by a page origin; the window opens only when exactly one record matches both (today `TrustProvisioner.Remove` matches `instance_id` only); whole instance, never a key |
| Requester input | the `issuer` value is asserted by the extension and **not authenticated by the host**; it only selects a stored record |
| Caller | the existing allow-list |
| Status disclosure | trusted or not, `instance_id` when trusted; no listing, keys or thumbprints; an unreadable store is an error, never "untrusted" |
| Confirmation | native window with a distinct title and text taken from the **stored** record; focus on Cancel; accept enabled after a delay |
| Cancel, close, disconnect | no change (`CONSENT_DECLINED` or `NATIVE_DISCONNECTED`) |
| Replay | every removal needs a new confirmation; a repeat on an absent record changes nothing |
| Concurrency, atomicity | no lock held while the window is open; under the writer lock re-match the whole displayed record (issuer, `instance_id`, key set) and abort if it changed; the new store is the old one minus exactly that record; existing temporary-file-and-rename write |
| Code boundary | the browser path cannot reach `add`, `add-key` or any HTTP client (architecture test); the `trust` command line stays unreachable from a browser launch |
| Audit | event and result code only |

Residual: a compromised allow-listed extension can probe or cause confirmation fatigue (one host per port cannot rate-limit across processes); window focus on Windows 11 is unproven.

### 6.3 What the exception touches

| P2-D6 invariant (P2 §6.5) | Effect |
|---|---|
| No trust on first use; operator supplies issuer, instance, `kid`, thumbprint | unchanged |
| Provisioning verbs only in command-line mode; a browser launch cannot change trust | **to be narrowed**, only after authorization, to one confirmed removal of one instance |
| Rotation continuity (`add-key`), host never fetches keys during `signHash` | unchanged |
| Revocation by `trust remove` / `remove-key` | a second path to instance removal |
| Unreadable store fails closed and is never overwritten | unchanged; also required of the new path |

Also changed: a browser-launched process would read the trust store even while signing is closed, and would be able to show a window.

**Evidence to re-establish.** Accepted evidence affected: P2 D1 (dispatcher, strict validation), CA-1 (contracts), P2 D2 (trust store, provisioning, pipeline). P2 D6 is **not** accepted. Rerun: Protocol suite and `validate-golden.mjs`; Desktop `TrustStoreTests`, `ProvisioningTests`, `VerifierTests`, `PipelineTests`, `ArchitectureTests`, `CallerPolicyTests`, `SessionTests`, `ProtocolTests`, `SchemaParityTests`, `NativeHostTests`, `FocusSpikeTests` (new window); `apps/desktop/eng/negative-controls.sh`; the existing `apps/desktop/eng/mutate.py` entries on the trust store, provisioner, verifier and any other touched target; `tests/integration/p2_signing.py`. **New** mutation entries, because none exist today: dispatcher routing of the trust actions and caller policy. New negatives and mutations: confirmation bypass, issuer match, instance match, re-match under the lock and, if implemented, the §6.1 check.

### 6.4 Revocation of in-flight operations (P3-Q9, slice P3-D2b)

**Current behaviour.** `SigningPipeline` reads trust before consent (line 61) and again before consumption (line 114), and never again. Consumption (line 129), key opening (168), `SignHash` (178) and the result follow with no trust check. A removal by another process after line 114, including while a PIN is being typed, **does not stop the signature from being produced and delivered**. Disconnecting the same port cancels or discards it, which is not cross-process revocation; `removeTrust` itself runs in another host process.

| Boundary at which removal commits | Today | What a design can do |
|---|---|---|
| before validation or during consent | refused at line 61 or 114, nothing consumed | keep |
| after line 114, before or during consumption | signature delivered | refuse; if already consumed it stays consumed |
| before key opening, during provider or PIN interaction, before `SignHash` | signature delivered | do not proceed; a PIN window already open may not be cancellable |
| during `SignHash` | signature delivered | cannot interrupt the hardware; discard the result |
| after the signature, before release | signature delivered | discard |
| after release | delivered | nothing: a delivered signature cannot be revoked |

**Direction.** Trust re-reads before consumption, after it, after key opening and after `SignHash` are defence in depth. **They do not give an atomic guarantee**: a read and the following action can be separated by a commit. P3-D2b must therefore define, before implementation:

- the guarantee and its **linearization point**: how a removal commit is ordered against the decision to release a result;
- the difference between producing a signature, deciding to release it and delivering it;
- an entry identity or store generation checked at each step, so that removal followed by re-enrollment of the same issuer and key **never revives** an operation already started (this changes the trust store format, accepted in P2 D2: migration and old-host behaviour must fail closed);
- whether release is serialized with removal by a short critical section covering only the final comparison and hand-off; signals between processes may speed cancellation but guarantee nothing;
- behaviour on write failure, crash and cancellation, and a bounded store read that fits the sign deadline.

The host already holds a cross-process signing turn (a per-session mutex, P2 plan §6.4) from before consent until the signature ends. It stays unchanged unless a separately authorized design changes it, and P3-D2b analyses how it interacts with any trust generation or release check. P3 adds no broad trust-store or revocation lock across consent, network operations, PIN entry, provider interaction or long-running cryptography, and `removeTrust` must not wait on the signing turn. If a stronger guarantee needs otherwise, report the trade-off for separate approval. Single consumption is unchanged: a consumed authorization stays consumed however the operation ends.

**Required tests** (deterministic barriers, one mutation or negative control per material check): removal before consent, during consent, before, during and after consumption, during key opening, during provider or PIN interaction, immediately before `SignHash`, during it, after signature creation and around release; removal then re-enrollment; two-process signing and mutation; concurrent revocation; store write failure; process crash; cancellation; no authorization reuse after an abort; no result disclosed by an operation invalidated before the release point. All are synthetic except the real Windows PIN and provider windows and A3 behaviour (cancellability, protected path), which need Windows and A3 hardware.

**Affected P2 evidence:** accepted P2 D2; integrated but unaccepted P2 D4 (consent, consume, final checks), D6 (cross-process replay) and D5 where the PKCS#11 path is involved. The authorization names the exact rerun and mutation scope; unrelated P2 campaigns are not required by default.

### 6.5 Protocol strategy: negotiated protocol 2

Preferred direction. **Protocol 1 does not change**: its schemas, capability list, fixtures, errors and consumers stay as they are, and unknown capability names remain invalid in it. Protocol 2 is protocol 1 plus the two trust actions; it may define an extensible capability model explicitly. Wire details are not fixed here.

`getVersion` stays in protocol 1 with its frozen shape. By schema, a host may already answer `supportedProtocolVersions: [1, 2]` with protocol 1 capabilities only; consumers must be verified in P3-D2, not assumed compatible.

| Case | Expected, to be verified in P3-D2 |
|---|---|
| existing client, dual-version host | picks 1; nothing changes |
| new client, existing host | host advertises `[1]`; trust actions reported unavailable, never emulated (no downgrade path) |
| new client, dual-version host | picks 2; reads protocol 2 capabilities with a protocol 2 request |
| protocol 2 request to existing host | the SPEC §8.4 answer: a protocol 1 failure with `VERSION_UNSUPPORTED`, `supportedProtocolVersions` and the request's `requestId`; the client validates it strictly, reports the incompatibility with both lists, closes the port and does not retry |
| version-specific validation | a protocol 2 action in a protocol 1 request is `INVALID_MESSAGE` |
| cross-version confusion | the client pins the version per connection; a response with another `protocol` is `INVALID_MESSAGE`, except the conforming `VERSION_UNSUPPORTED` failure above |
| known but unavailable action | `DRIVER_UNAVAILABLE` |
| unknown operation | refused, `INVALID_MESSAGE` |
| duplicate capability | rejected |
| unknown capability | invalid in protocol 1; in protocol 2 as its schema defines, never enabling anything |
| malformed response | `INVALID_MESSAGE`, port closed |
| unsupported version on both sides | `VERSION_UNSUPPORTED`; the client stops |

If compatibility cannot be preserved this way, stop and return the alternatives to the maintainer. P3-D1 uses protocol 1 only.

## 7. Stages

Never conflated:

1. **implemented**: code and tests exist;
2. **synthetically validated**: the stage's checks pass on synthetic evidence;
3. **integrated**: merged;
4. **development gate satisfied**: the maintainer approves the stage for further development;
5. **formally accepted**: all gates including physical ones, recorded by the maintainer;
6. **operationally enabled**: no P3 stage does this;
7. **release authorization**: separate, not part of P3.

No stage before D7 produces formal acceptance, and D7 cannot before P2 is accepted. Common to all stages unless stated: own authorization naming the components; CI is the `extension` job (§10) plus Protocol and Desktop jobs when those change; no integration test before D5; negative tests; mutations for new controls; one focused independent security review where a control changes; synthetic data only.

| Stage | Objective | Depends on |
|---|---|---|
| D0 | this plan and ADR-0018 | — |
| D1 | scaffold and native transport | D0 |
| D2 | contracts and host trust: page envelope, protocol 2, trust actions, evaluation of the issuer-origin check | D1 |
| D2b | revocation of in-flight operations (signing pipeline) | D2 |
| D3 | onboarding and revocation in the extension | D2 |
| D4 | page bridge and content script, no signing | D3 |
| D5 | authorized signing relay | D4, D2b |
| D6 | lifecycle resilience and browser security validation | D5 |
| D7 | formal acceptance | D6, P2 accepted |

CI for the extension (§10) reaches `main` with or before D1.

### D1 — scaffold and native transport
- **Scope:** WXT/MV3 project; Chrome and Edge builds; `nativeMessaging` only; transport with `sendNativeMessage` diagnostics and one port per operation; per-connection negotiation; `getVersion`, `getCapabilities`; generated validators; correlation, single settlement, timers and listener disposal, disconnect, host absent, version incompatible and malformed responses; minimal popup.
- **Excludes:** content scripts, page bridge, external message listeners, host permissions, certificate access, `signHash`, `signBatch`, trust query or mutation, real certificates, any operational extension identity, publication.
- **Files:** `apps/extension/**`, the CI workflows. **Protocol:** current protocol 1, unmodified, read-only.
- **Invariants:** unvalidated data is never used; fail closed; no retry of an unanswered command; no runtime code evaluation.
- **Unit/negative:** fake port replaying `fixtures/v1/native`; the validators over the host's golden responses (`apps/desktop/tests/golden/responses.jsonl`); wrong ID; unexpected, late and duplicate responses; oversize; timeout; disconnect at each step; exactly one settlement and no listener left; each browser error string and an unknown one; no common version; an external message is ignored.
- **Artifacts and execution evidence.** (A) *Candidate artifacts* (Chrome- and Edge-targeted production outputs): manifest snapshot, CSP, permissions, host name `org.signport.nativehost` only, output allow-list and prohibited-code checks (§10); no operational signing. Where feasible they are also loaded in Playwright Chromium with no native host reachable, and only that behaviour is claimed for them. (B) *Synthetic browser-test artifacts*, built with the maintainer-approved dedicated test-only host name: run in a real Playwright Chromium service worker (§11) against the isolated synthetic host below, covering canonical positive and negative native fixtures through the built validators, validator runtime compatibility, transport and failure behaviour. (C) *Equivalence*: every actual difference between each (B) artifact and its (A) counterpart is listed; only the approved test configuration and differences deterministically derived from it by the build are accepted, any other difference fails; shared sources are not evidence. Each run records the hash of the exact artifact executed; runtime coverage is never claimed for (A) when only (B) ran. Node tests of sources do not satisfy this. Running an Edge or Chrome build in Chromium does not test the branded browser: real Chrome, real Edge and Windows 11 remain later acceptance obligations.
- **Synthetic native host:** test-only, never an operational signing host, answering from fixtures alone, under the dedicated test-only name; production outputs never contain it and test builds are never shipped. Required:
  - a temporary browser profile, **plus** demonstrated isolation of host discovery and registration on that browser and platform, since a temporary profile alone does not prove it;
  - no change to, and no interaction with, any existing SignPort host manifest or registration;
  - no real certificates, trust material or authorization credentials;
  - deterministic removal of the temporary registration, also on failure, and a before/after check that the environment is unchanged.

  If isolation cannot be demonstrated, stop the browser experiment and report it; never fall back to overwriting a registration.
- **Artifact checks:** §10, with negative controls. **Dependencies and browser binary:** §11 complete, with provenance disposition.
- **Integration:** none with the product host. **Mutations:** correlation match, validator call, version selection, timeout handling, sender check.
- **Review:** one focused security review of the diff.
- **Synthetically validated when:** all of the above passes in CI and the browser floor and targets are confirmed from the artifacts (P3-Q8).
- **Hardware:** none.

### D2 — contracts and host trust
- **Scope:** page envelope schema and fixtures; protocol 2 design and schemas; the two trust actions of §6.2 with native confirmation; evaluation and, only if authorized, implementation of the §6.1 check; registry codes; compatibility verification of §6.5.
- **Excludes:** extension UI; any change to authorization claims, consumption or the signing sequence (D2b).
- **Files:** `packages/protocol/**` (new protocol 2 files, protocol 1 unchanged), `apps/desktop/**` limited to the named trust and verifier work and its tests.
- **Invariants:** §6.1 if authorized, §6.2; browser mode can only reduce trust; no key material in output; no change to Local Authorization, consent, enrollment, replay protection, consumption or `OperationalSigning`.
- **Tests:** §6.5 matrix; §6.3 reruns, negatives and mutations. **Review:** security review.
- **Synthetically validated when:** Protocol and Desktop suites pass on Windows and Linux.
- **Hardware:** confirmation window on Windows 11.

### D2b — revocation of in-flight operations
- **Status:** design approved 19/12/2026 ([ADR-0019](../architecture/ADR-0019-p3-d2b-release-gate-and-trust-store-format-2.md), [design](P3-D2b-revocation-design.md)); implementation on its own branch (PR #89, draft), reviewed once, **unmerged until the maintainer's decision**: [implementation record](P3-D2b-implementation.md). D5 stays blocked until D2b is implemented and validated and a separate threat-model decision is made.
- **Scope:** the design of §6.4 (guarantee, linearization, entry identity), approved, then its implementation: trust store format 2, `trust migrate`, `trust recover`, the three-second release gate in `Run`.
- **Excludes:** contract changes beyond those D2 defines; enabling signing.
- **Files:** `apps/desktop/**` limited to the named pipeline and store work and its tests.
- **Invariants:** single consumption; no broad lock; fail closed; `OperationalSigning` false.
- **Tests and mutations:** §6.4. **Review:** security review of the design and of the diff.
- **Synthetically validated when:** the §6.4 synthetic cases pass and the named P2 evidence is re-established.
- **Hardware:** provider and PIN windows and A3 behaviour.

### D3 — onboarding and revocation
- **Scope:** options page; exact origin entry; permission request on gesture; dynamic content script registration (inert); storage; reconciliation; revocation order of §6.
- **Excludes:** page operations. **Files:** `apps/extension/**`. **Protocol:** protocol 2 trust actions.
- **Invariants:** exact origin; no wildcard, credentials or redirect; denial enables nothing; localhost only in development builds; other IP and loopback origins as decided under P3-Q13; sender rule of §5.
- **Tests:** EXT-05 (two installations), EXT-06 origin cases, §4 experiments in Chrome and Edge, permission removed outside the extension, host unreachable during revocation. **Mutations:** origin equality including port, revocation order, reconciliation.
- **Review:** required. **Synthetically validated when:** those pass; a grant-granularity mismatch stops the stage.
- **Hardware:** none beyond Chrome and Edge.

### D4 — page bridge
- **Scope:** content script; worker sender policy; `detect` and `selectCertificate` as in §5 and ADR-0021 (contracts in `docs/plans/P3-D4-contracts.md`); limits; and, in the Desktop, the native selection window, the disclosure gate and the browser-launched refusal of the enumeration actions (decision O-1). Beyond `apps/extension/**` this touches `apps/desktop` and `packages/protocol`.
- **Excludes:** `signHash`. **Files:** `apps/extension/**`. **Protocol:** page envelope.
- **Invariants:** §5 checks; page never supplies origin; no generic forwarding.
- **Tests:** forged, replayed and cross-origin messages, iframes, lookalike origins, redirects, two tabs, navigation mid-request, prototype keys, oversize, flood; SEC-01 extension part. **Mutations:** each sender check, response routing.
- **Review:** required. **Synthetically validated when:** EXT-02, EXT-03 and EXT-06 cases pass in Chromium.
- **Hardware:** certificate reading on Windows 11 (inherits P2 D3).

### D5 — signing relay
- **Scope:** `signHash` relay, cancellation, unknown-result handling.
- **Excludes:** enabling operational signing, issuing or consuming authorizations.
- **Files:** `apps/extension/**`, `tests/**`. **Protocol:** `signHash`.
- **Invariants:** one in flight; never retried; fields copied unchanged; `origin` from the sender.
- **Test-host isolation:** the existing test host uses the real user store, approves automatically and skips the caller policy. A browser-registered test host must use a synthetic store or SoftHSM only, a test-only host name and data directory, a loopback issuer only, the caller policy enforced and its registration removed after the run; never `org.signport.nativehost`.
- **Tests:** fake port for every error code; end to end with that host, real Hub and Engine, synthetic keys (.NET needed; Linux feasibility to confirm). The product host refuses `signHash` while the gate is closed, and that is tested. **Mutations:** retry, origin source, serialization.
- **Review:** required. **Synthetically validated when:** replay, expiry, revocation and origin mismatch are refused end to end.
- **Hardware:** consent focus with `--parent-window=0`, provider windows, latency, disconnect and timeout cancellation through `connectNative`.

### D6 — resilience and browser security
- **Scope:** worker termination, update, host absent or crashing, revocation mid-operation (EXT-07); automated browser suite; consolidated security review.
- **Excludes:** new features. **Files:** `apps/extension/**`, `tests/**`, CI.
- **Tests:** real Chromium with the unpacked extension against the test host; negative matrix of §9. **Mutations:** the accumulated extension list once.
- **Synthetically validated when:** no open Critical or High finding; residual risks recorded. **Hardware:** Edge and Windows runs.

### D7 — formal acceptance
- **Scope:** Chrome and Edge on Windows 11 with the accepted host: EXT-01..03, EXT-05..07, the extension part of EXT-04 (permissions; publication and SDK stay outside P3), SEC-01, two independent installations; registration used in Edge recorded (Edge also reads Chrome's registry keys); acceptance report.
- **Excludes:** store publication (REL-01 stays open until P8/P9).
- **Formal acceptance requires:** P2 formally accepted and recorded evidence for every case.

**Integration milestones** (*proposal*): P3-M1 after D4, P3-M2 after D6, final at D7.

## 8. Phase acceptance

EXT-01..03, EXT-05..07, EXT-04 in part (no publication or SDK), SEC-01 and the SPEC §13/§28 evidence, in Chrome and Edge against the real host; P2 formally accepted. Synthetic or Linux results never replace physical evidence.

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
| T-14 | another extension | no external listeners, no `externally_connectable`, host allow-list (D1) | — | bundle check, external-message negative |
| T-15 | hostile site asks for trust removal | options page only, native confirmation (D2, D3) | — | page-call negative |
| T-16 | trust removed by another process during signing | P3-D2b; today not prevented | a delivered signature cannot be revoked | §6.4 |
| T-17 | development build starts the campaign test host, whose allow-list has the same development ID | no P3 development build in the campaign profile, or a separate key; the bundle names only `org.signport.nativehost` (D1) | — | artifact check |

**Review material for D0:** this plan, ADR-0018, §6 options and the P3-Q list. Stage reviews: one independent reviewer (Opus High) per consolidated diff; implementation on Sonnet High; at most 3 reviews at once, delegation depth 1.

## 10. CI and validation

- A new `extension` job, **not** part of full mode. P2 M3 runs "everything once" through Full Milestone CI (P2 plan §9.2), and P3 failures do not become P2 M3 gates without explicit approval. Proposal for the P3-D1 authorization, none of which exists today:
  - `scaffold.yml` `scope` job: a new `extension` output for `apps/extension/`, `packages/protocol/`, `apps/desktop/tests/golden/`, `tools/ci/` and the workflows;
  - `targeted:extension` in the scope allow-list and in `targeted-ci.yml`;
  - job condition: Quick with that output, or Targeted `extension`.
- Existing jobs and triggers are unchanged. A shared-contract change keeps running every affected component, the extension included: that is affected-component validation, not an M3 criterion. No unrelated Hub, Engine or Desktop suite is rerun on purpose.
- P3 formal acceptance has its own complete validation (D7). A P3 milestone run, or any combined P2 and P3 gate, needs separate authorization.
- Steps: frozen install; `tsc --noEmit`; Biome; Vitest; Chrome build; Edge build; artifact checks; browser execution of the built worker; licence report.
- **Artifact checks** on the generated output of both browsers, not the source config: the whole manifest equals an expected snapshot per browser and mode (so no `host_permissions`, `optional_permissions`, `content_scripts`, `externally_connectable`, `web_accessible_resources`, `content_security_policy`, `sandbox`, `update_url` or production `key` beyond what is expected); an allow-list of output files by name and type; no residual `require(`, Node built-in, runtime schema compilation, `eval`, `Function` constructor or remote script or import; Vite's module preload polyfill accounted for or disabled.
- Text scanning misses indirect evaluation: combine it with syntax-tree checks and the browser execution.
- **Negative controls:** a failing fixture for each material check (extra permission, optional permission, host permission, content script, externally connectable, web-accessible resource, CSP or sandbox key, development key, unexpected file, remote script, residual `require`, `Function(`, external listener).
- Third-party notices for bundled code are required before any distribution.

- Protocol compatibility: validators are regenerated and every native fixture is run.
- Browser integration (D6): Chromium on Linux. Windows 11 Chrome and Edge only for formal evidence (D7).
- A new workflow scope must be on `main` before it is dispatched (P2 rule, P2 §9.1).
- Reports list jobs run and jobs skipped.

## 11. Dependencies (approved for planning; installation needs P3-D1)

Direct versions approved for planning on 14/12/2026, `playwright-core` as a direction after the focused review. Metadata read from the npm registry that day; nothing installed. New `apps/extension/package.json` and its own `pnpm-lock.yaml`, `"packageManager": "pnpm@12.4.2"`, Node 22.19.0, exact versions; a version changes only with a justification.

| Package | Version | Licence | Kind | Purpose | Node | npm provenance |
|---|---|---|---|---|---|---|
| `wxt` | 0.21.5 | MIT | direct, dev | MV3 build, manifest, Chrome/Edge targets | >=22 | yes |
| `vite` | 8.4.0 | MIT | direct, dev (peer of WXT and Vitest) | bundler; same version as the Protocol lockfile | ^20.19 or >=22.12 | yes |
| `typescript` | 6.0.3 | Apache-2.0 | direct, dev | type check; 7.x is a new native line, not needed here | >=14.17 | no |
| `vitest` | 5.1.2 | MIT | direct, dev | tests; Protocol pin | ^22.12 | yes |
| `ajv` | 8.20.0 | MIT | direct (helpers bundled) | validator generation; Protocol pin | — | no |
| `ajv-formats` | 3.0.1 | MIT | direct (bundled) | `date-time`, `uri`; Protocol pin | — | no |
| `@biomejs/biome` | 2.5.15 | MIT OR Apache-2.0 | direct, dev | lint and format, one tool | >=14.21 | yes |
| `playwright-core` | 1.64.1 | Apache-2.0 | direct, dev | drive Chromium to run the built worker; Vitest stays the runner | >=20 | yes |

Browser types: none direct; WXT brings `@wxt-dev/browser`. `@playwright/test` is not needed; adding it would be a separate decision. The seven packages of the first decision have registry signatures; the signature of `playwright-core` is to be checked.

**Browser for execution** (P3-Q10). Playwright Chromium, revision 1248 (Chrome for Testing 156.0.8078.4), the revision `playwright-core` 1.64.1 expects and one already cached on the development workstation. Branded Chrome and Edge no longer load unpacked extensions from the command line (Playwright documentation). Before adoption in D1, verify: package metadata, licence, integrity and lifecycle scripts; fit with the pinned Node and pnpm; the expected revision and the actual executable version; provenance, integrity mechanism and licence terms of the browser binary; Linux CI, unpacked MV3 loading, persistent context and service worker execution. A hash of a cached binary of unknown origin does not establish provenance. If the cached browser cannot be authenticated or does not match, report the download or alternative for approval; never move to a newer package or browser on one's own.

Supply chain: the direct dependencies of `wxt` declare MIT, ISC (`linkedom`, `@topcli/prompts`) or BSD-3-Clause (`filesize`). They include a store upload tool (`publish-browser-extension`) and a template downloader (`giget`); neither is invoked and CI holds no store credential. `wxt` requires `@wxt-dev/browser` with an unbounded range, so the lockfile is its only pin.

**P3-D1 dependency assessment** (nothing is assessed until a lockfile exists):

- **Lockfile structure.** pnpm 12 lockfiles in this repository hold two YAML documents, each with `importers`, `packages` and `snapshots`: the first for pnpm itself (`packageManagerDependencies`, including `@pnpm/exe` native executables), the second for the project (also `settings`). Read **every** document and section.
- **Coverage.** One row per `packages` key (name, version, integrity), with edges from `snapshots`; licences from package metadata, including platform-specific optional packages not installed on the runner. The row count equals the key count of each document, is not zero and contains the direct dependencies. A negative control shows that reading one document fails.
- **Sources and rewrites.** `bundledDependencies` inside packages, Git and tarball sources, `configDependencies`, overrides and patches (lockfile, manifests and workspace file), and integrity for every resolution; an entry without it is reported.
- **Classification.** Licence inventory; toolchain, build-time, and bundled or runtime, the last determined from the build output, not from the dependency type.
- **Scripts and binaries.** Lifecycle scripts, an explicit `allowBuilds` list, native binaries, peer and engine checks, frozen-lockfile install, duplicates.
- **Provenance.** Covers the browser binary and its licence as well as packages. Record available attestations, what was actually verified, what is missing, compensating controls and residual risk. Presence is not verification. On 14/12/2026 `typescript`, `ajv` and `ajv-formats` had none; `ajv` and `ajv-formats` contribute code to the bundle. Residual risk needing acceptance is returned to the maintainer in P3-D1; none is accepted here, and the v0.1.0 decision (D-R13) covers that source-only pre-release only.

## 12. Hardware reintegration

P3 may rely on: protocol 1 schemas, the host argument check, the error registry and the P2 refusal semantics.

Unverified on hardware: consent focus and visibility from a service worker (`--parent-window=0`) on Windows 11 (A1-07, P2 D1 focus spike); Edge behaviour; provider and PIN windows, timing and error codes with A3 (P2 D7c); the 150 s proposal. The P2 disconnect experiment (A1-11) uses `sendNativeMessage`, not `port.disconnect()`, so P3 needs its own Windows disconnect and timeout case. One process per operation makes the cross-process signing turn and the P2 D6 replay-across-processes evidence (integrated, not accepted) central.

P2 evidence certifies the host build it was collected on. If P3-D2 or D2b changes the host before the P2 campaigns, each campaign records the build and affected evidence is re-established.

After the campaigns: map each finding to stages D1, D2b, D5 and D6; rerun the affected transport, timeout, cancellation and error tests; repeat D7 cases not yet evidenced. Contract changes go through `packages/protocol` with a compatibility analysis. P3 formal acceptance stays blocked until P2 is accepted.

## 13. Decisions

An independent review of the first D0 candidate (14/12/2026) returned "accept with conditions". Focused independent reviews of the two remediations returned "remediation required", the second with only the D1 artifact-evidence wording open, which this text corrects. No browser, Windows or product test was run.

**Approved (14/12/2026):** ADR-0018 and its ADR-0013 cross-reference; the D1 scope; certificate enumeration as a later, off-by-default, per-origin capability (P3-Q4); narrow Desktop trust work while P2 is open (P3-Q5); the dependency versions of §11 for planning (P3-Q6); bounded request handling as a direction; a negotiated **protocol 2** with protocol 1 unchanged (P3-Q2, superseding the earlier tolerance of unknown capabilities in protocol 1); a host issuer-origin check for the current deployment model, which P3-D2 may evaluate and implements only under its authorization, without making equality permanent (P3-Q12); `playwright-core` 1.64.1 with Playwright Chromium and Vitest as the direction for D1; the amended ADR-0018, including decision 6, as architecture direction; a dedicated test-only native-host name for D1 browser tests (synthetic artifacts only); revocation of in-flight operations as the separately authorized security slice P3-D2b (P3-Q9).

**Approved as a direction, with conditions:**

| ID | Direction | Still to establish |
|---|---|---|
| P3-Q1 | trust status and confirmed removal; enrollment CLI only | P3-D2 authorization, specification, tests, review |
| P3-Q3 | optional HTTPS host permissions under §4 | grant granularity in Chrome and Edge before D3; a mismatch stops the stage |
| P3-Q7 | bounded requests | error contract in P3-D2; numbers in the implementing stages |
| P3-Q8 | manifest minimum 111, explicit build target, supported channels of §4 | verification on generated artifacts and real APIs before freezing |

**Open:**

| ID | Question | When |
|---|---|---|
| P3-Q9 | revocation guarantee, linearization point and entry identity | P3-D2b design: decided 19/12/2026 (ADR-0019) |
| P3-Q10 | provenance, integrity, licence and fit of the browser binary for the approved driver direction (§11) | P3-D1 authorization |
| P3-Q11 | disposition of missing or unverified provenance, packages and browser binary | P3-D1 |
| P3-Q12 | application origin distinct from the Hub issuer origin (§6.1) | before the definitive P4 SDK design |
| P3-Q13 | IP-address and loopback origins (§4) | decided 19/12/2026 for P3-D3: DNS names only in distributed builds, `localhost` only in a development run of the tool (no built artifact), no IP address ([record](P3-D3-onboarding.md)) |

Approval of a direction is not acceptance of this candidate, a merge, authorization to implement trust changes or formal acceptance of P3. No stage is authorized by this section.
