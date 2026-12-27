# ADR-0022 — P3-D4: authorization of a signing selection (decision D-1)

Status: Accepted (20/12/2026, maintainer decision of Prompt 38.8.1) as the design of the authorization of a signing selection, **limited to the scope in "Accepted scope" below**. It authorizes the contract stage (stage 1) only; the runtime stages and the open decisions below stay subject to their own authorizations and decisions. It authorizes no change of the existing signing authorization, `AuthorizationVerifier`, the consume protocol or G1, no D5, no `OperationalSigning`, and is not an operational risk acceptance. History: proposed on 19/12/2026; direction A of decision D-1 chosen by the maintainer on 19/12/2026.

## Accepted scope and what stays open
**Accepted:** the separate Hub-issued selection authorization (dedicated `typ`, closed distinct claims, lifetime at most 180 seconds); explicit Desktop consent for every selection; a native window of at most 120 seconds, bounded by the authorization's `exp`, and strict refusal at `now >= exp`; no persistent selection state in the Desktop; single acceptance of a receipt at the Hub; the five-second worker cooldown; protocol 2 with additive capabilities and protocol 1 frozen; the exact App origin with distinct App and Console origins; no silent inventory; leaf DER and required intermediates only for an explicitly authorized signing selection; no private key or PIN outside the local signing device; identification, signing selection and signing authorization as separate operations; the selection receipt as untrusted input, with possession of the key established only by the later signature verification.
**Authorized now:** stage 1, the contracts (Prompt 38.8.1). **Deferred implementation stages (each needs its own authorization):** 2 Desktop selection verifier, 3 Desktop consent window and disclosure gate, 4 extension transport and lifecycle, 5 Hub issuance and receipt, 6 integration and physical validation.
**Open decisions this ADR does not settle:** **H-1** holder identity policy (a proposal is in `docs/plans/P3-H1-holder-identity-policy.md`, in its own draft PR and not yet merged; it belongs with the product decision MD-09); the Hub check that refuses a selection authorization when the Console shares the App origin; D-2 refinement of a host-side busy (future, additive); the P3-Q12 and issuer-origin question for signing; the value of the cooldown after usability evidence; the retention of the certificate SHA-256 in the Hub audit; the Desktop golden for the unavailable answer; the Desktop change of O-1 and the P2 rerun policy.

## Context
ADR-0021 lets the page obtain a minimal, non-identifying selection (`purpose: "identify"`). To sign in the browser (MVP-4b) the Hub also needs the signer's leaf certificate (DER) and its intermediates: the Engine preparation takes `certificate_der_b64` and `chain_der_b64`, and the PAdES signed attributes hash the whole leaf. Disclosing them is a disclosure of personal data (the DER carries the holder's identification and allows correlation), so the Desktop must not release them on the word of the extension or the page. The question is what proof the Desktop checks before it shows the window and before it releases.

Findings from the existing code (read, not changed):
- The signing authorization is a closed ES256 compact JWS (`typ: signport-local-authz+jwt`, `aud: org.signport.nativehost`), issued by the Hub, verified against keys pinned in the local trust store, consumed online once. Its claims **require** `certificate_sha256`, `signed_attributes_digest_b64`, `attempt_id` and `preparation_id`. A selection comes **before** all of them exist, so the signing authorization cannot authorize a selection without a circular dependency, and bending its semantics would weaken the rule that it authorizes exactly one signHash.
- The Hub sets `claims.origin` to the installation's **issuer origin** and refuses an attempt recorded with another (`IssueAuthorization.php`); the issuer origin is the App origin (`SIGNPORT_ISSUER_ORIGIN`). The host's `getTrustStatus` selects a record by equality of the page origin with the stored issuer. The two agree in every deployment the Hub supports today. Evaluated against the implementation (decision on P3-Q12 not taken here): a deployment is **incompatible** with browser selection when (a) the Console shares the App origin (`consolePrefix() == "/console"`, a supported topology): the host sees one origin for both surfaces; (b) the page origin differs from the issuer (P3-Q12): the Hub refuses it and the host would find no record; (c) the signer reaches the App through an alias host name: only one exact origin is authorized. The API origin may equal the issuer origin, but the API is never a browser page and receives no selection. The MVP model is a single exact App signing origin per instance, with separate Console and API origins.

## Decision
1. **A distinct authorization: the selection authorization.** A short-lived ES256 compact JWS issued by the Hub, with its **own** `typ` (`signport-local-selection+jwt`), its **own** closed claims schema and a **distinct purpose** constant (`select-signing-certificate`). It is neither a signing authorization nor accepted as one, and a signing authorization is not accepted as a selection (the `typ`, the schema and the verifier entry point differ, and a test proves each refusal).
2. **Reuse what is compatible, and nothing else.** Reused: the Hub's signing keys, the strict parsing profile (size, Base64url canonical form, duplicate members, depth, integers), ES256 R||S verification, key lookup only in the local trust store (`kid` to an installation, never from the header), the `aud` convention, and the temporal checks, with one change: **entry is strict on `exp`** (the existing signing verifier accepts until `exp` plus 30 seconds; the selection verifier does not, so no window opens for an authorization that the gate would always refuse), and only `nbf` takes the bounded skew. New: the header `typ`, the claims schema, and a **separate verifier entry point** that shares the parsing and signature primitives with `AuthorizationVerifier`; the existing verifier, its claims, its consume protocol and its semantics are not modified. **Hub side:** the current `JwsSigner` and `JwsVerifier` hard-code the signing `typ` and schemas, so the Hub needs a **typed signer and verifier pair per artifact** (not a generalization that accepts both), and selection `jti`s live in their own table or namespace, never in `local_authorizations`, so the consume path can never resolve them. Separation rests on the `typ` and the closed, disjoint claims schemas, **not** on `purpose` (a free short text in the signing claims). Whether the shared primitives are extracted or called through an internal seam is an implementation decision of the runtime stage, reviewed there.
3. **Claims (closed; schema defined in the contract stage).** `iss` (the instance's canonical HTTPS origin), `aud` (`org.signport.nativehost`), `iat`, `nbf`, `exp` (`exp - iat` at most 180 seconds), `jti`, `instance_id`, `transaction_id` (the exact signing request; the Hub binds tenant, signer and request from its own persisted row, so no tenant or user identifier travels in the token), `document` (`document_id`, `version_id`: the immutable version the request is for), `origin` (the exact App origin the Hub authorizes), `purpose` (constant above), `disclosure` (constant `leaf-and-intermediates`: nothing else is expressible), `key_policy` (the set of digest and signature algorithms the request accepts, so the Desktop can filter certificates; a convenience only, the Engine and the Hub enforce) and a small `consent` object (the document title and a locale). The title is signed but chosen by whoever named the document: it is length-bounded, stripped of control and bidirectional characters and shown as quoted data apart from the host's fixed text. **Absent by design:** any certificate hash, fingerprint, DER, signed-attributes digest, attempt or preparation id, `tenant_id` and `user_id`. The only free text that could carry personal data is the signed document title (a title can name a person), which is why it is length-bounded, sanitized and treated as sensitive in logs. A selection authorization can be issued only for a request the Hub has authenticated and found eligible.
4. **Sequence** (below). The Hub issues the selection authorization before the certificate is known and receives the disclosure afterwards; only then does it prepare the signing, issue the (existing) signing authorization bound to the certificate and request the signing consent. There is no circular dependency: the selection authorization binds the **request**, the signing authorization binds the **certificate and digest**.
5. **Three separate things.** *Identification* (`purpose: identify`, ADR-0021): minimal label, no fingerprint, no DER, no Hub proof needed. *Selection for signing* (this ADR): Hub-authorized, native consent that says the site will receive the complete certificate, release of leaf DER and intermediates once, to the authorized origin. *Signature authorization* (existing): bound to certificate, digest, origin and consent text, consumed once, then `signHash` behind the G1 gate. Each needs its own consent; none implies another; a selection does not authorize a signature.
6. **Origin binding without over-claiming.** The host requires `claims.origin == instance.Issuer == the origin the extension passes`. The extension takes that origin from the browser's sender information; the host cannot verify it, and a signed `origin` claim proves only what the **Hub** authorized, **not** which page actually sent the request. So the guarantees are: the Hub authorized this origin for this request; the extension asserts that this origin sent it; the user sees that origin in the native window and consents. A compromised extension build that names the authorized origin falsely is not stopped by the proof (it is the residual risk of ADR-0021 and of the caller allow-list), only bounded by the user's consent, one window at a time and the single, short-lived, request-bound authorization.
7. **Disclosure gate.** The linearization of ADR-0021 and `docs/plans/P3-D4-contracts.md` section 4 applies unchanged, with the verification of the selection authorization added before the window: record R, its `store_id` and its `pin_id` set are read when the authorization is verified and compared again under `trust.lock` after the user's choice; a removal committed before the gate, or a removal followed by re-enrolment, refuses with `INSTANCE_UNTRUSTED` and discloses nothing; no lock is held during the window, certificate access, hardware, PIN, network or the pipe write; a format 1 store is refused. It is not G1 and changes nothing in it. Delivered bytes are not recalled.
8. **Replay, single acceptance and the Hub's state machine.** The host has no persistent state between operations (one port, one process, one request), so it does **not** claim single use across processes: the page can present the same JWS to the Desktop again within its lifetime, and every presentation needs a new window and a new consent. The **Hub** accepts **one receipt** per authorization. This is single acceptance of a receipt, not single disclosure, and **a receipt proves neither native consent nor possession of the key**: it is a page-forwarded POST, so a script on the App origin (or the user with developer tools) can submit any DER, including another person's certificate the Desktop never disclosed; the certificate is untrusted input (Engine inspection is not proof of the holder). Possession is proven only later, by the signature that `signHash` returns being verified against the bound certificate, and that verification is required before anything is published. Who the certificate belongs to relative to the authenticated signer (for example the ICP-Brasil CPF in the certificate against the account's verified identity, or a shared workstation where one user picks another's certificate) is a **holder-identity policy that this ADR does not decide**; it is recorded as open decision H-1 and must be settled before MVP-4b. Hub invariants (design): issuance persists (`jti`, tenant, membership, request, document version, `exp`, status); the receipt binds only from that persisted row, never from claims echoed by the page; acceptance is one conditional update; at most one bound certificate per request (a new issuance supersedes the outstanding `jti`s, as signing does); the Hub's acceptance deadline is `exp` plus a margin for the clock difference between host and Hub and for transit, not a grant of time to the host (the host releases strictly before `exp`). The worker keeps an in-memory set of forwarded `jti` and refuses a second forward; it reads the authenticated `jti` from the payload for deduplication only (not for trust) and never keys on the compact JWS bytes, because ES256 admits a second valid signature (RS-08) for the same `jti`. A restart loses the set and fails closed.
9. **Cancellation, revocation, expiry.** Navigation, tab close, disconnect and worker termination cancel the request; a cancel or a closed window is `CONSENT_DECLINED` and discloses nothing; the window closes at the earlier of 120 seconds and the authorization's `exp`, and the gate refuses a release when `now >= exp` (strict: no skew is granted at release); instance removal refuses at the gate. The Hub can stop accepting receipts for a `jti` at any time (revocation of the request) but cannot recall what a host has already delivered.
10. **Clock handling.** The host uses its monotonic clock from the moment it received the request for the window deadline and the wall clock for `nbf` and `exp`; it accepts a not-yet-valid authorization within the bounded skew of the signing profile (30 seconds) but at release refuses at `exp`. The selection verifier has its own policy (lifetime at most 180 seconds), not the default of the signing verifier (300 seconds); the Hub accepts a receipt until `exp` plus the same skew. The Hub uses its own clock for acceptance windows. A host with a wrong clock fails closed (refuses), as for signing.
11. **Storage and recovery.** None added: no new store, format, key or persistent permission; the existing trust store only, read as today. Crash or kill in the host loses the in-process decision and discloses nothing. Recovery is a new request. `trust recover`, migration and the anchor are unchanged.
12. **Desktop consent wording** (Portuguese, shown from the signed `consent` and the host's own text, never from the page): the exact origin, the instance label, the document title, and: "O site <origem> (a página e o servidor dela) receberá o seu certificado completo, que contém o seu nome e o seu CPF ou CNPJ, para preparar a assinatura. Isso não assina nada." Focus on Cancel, a short delay before Accept, a distinct window title, no PIN field. The window states the document title from the signed claim, so a page cannot change it.
13. **Disclosure boundaries.** Released only after the gate: the leaf DER, and the intermediate certificates the host can collect from the local stores without any download or revocation retrieval (at most 10 issuers plus the leaf, so 11 certificates in all), as already done by `readCertificate`. A self-signed root (subject equals issuer and the self-signature verifies; cross-certificates are not dropped) is not needed and is **omitted**: this is new behavior of the selection, because today `LocalChain.Build` returns every chain element except the leaf, roots included, and the `CertificateChain` schema description says "intermediate and root"; the schema text changes in the contract stage. A root, or any certificate, a client supplies is **auxiliary data**: it is never a trust anchor; anchors exist only in the Engine's configured trust bundle. The fingerprint is derived by the Hub from the DER. No inventory, no other certificate, no serial or issuer outside the DER, no private key, PIN or password.
14. **Parsing and size.** The authorization is limited as the signing one (8192 characters of JWS, 6144 bytes per decoded part). The result is at most about 180 KiB of Base64 (11 certificates of at most 16384 characters), inside the 256 KiB native message limit and the bridge envelope limit; the extension and the page treat it as opaque. The Desktop parses no certificate beyond what its catalog already does; the Hub and the Engine parse the DER as untrusted input with their existing limits.
15. **No fallback, no silent enumeration, no logs.** A host that cannot verify the authorization answers a refusal; it never falls back to the legacy list or read operations (which a browser-launched host refuses after decision O-1) and no client may. No raw certificate data in any log or audit trail: hosts, worker and extension log nothing of the DER; the Hub audit stores the `jti`, the request, the outcome and the SHA-256 of the DER it received, never the DER itself in a log line. The SHA-256 of a certificate is a stable identifier: its retention in the audit trail follows the Hub's audit retention policy, which the Hub stage must state.

## Sequence
```mermaid
sequenceDiagram
    participant U as Signer
    participant A as App page (authorized origin)
    participant H as Hub
    participant W as Extension worker
    participant D as Desktop host
    participant E as Engine
    U->>A: signs in, opens the request
    A->>H: authenticated session, exact request and document version
    H->>H: eligibility of the request and of the signer
    H-->>A: selection authorization (JWS, 180 s, bound to the request, no certificate)
    A->>W: selectCertificate (page supplies nothing but the JWS)
    W->>W: sender origin from the browser, origin approved, permission held, limits, jti not forwarded
    W->>D: protocol 2 selectCertificate (origin, JWS)
    D->>D: strict parse, key from the local trust store, claims, origin == issuer == asserted origin
    D->>U: native window (origin, instance, document, consent text)
    U->>D: chooses one certificate or cancels
    D->>D: disclosure gate under trust.lock (record, store_id, pin_ids, expiry)
    D-->>W: selectionId and leaf DER and intermediates
    W-->>A: result
    A->>H: receipt (jti, request, leaf, intermediates)
    H->>H: accept once per jti, parse as untrusted, bind the certificate to the request
    H->>E: prepare (certificate and chain, existing contract)
    E-->>H: signed-attributes digest
    H-->>A: signing authorization (existing, bound to certificate and digest) and signing consent
    Note over A,D: signHash, consent, consumption and G1 as today (D5)
```

## Threat boundaries and responsibilities
- **Hub:** authenticates the signer, decides eligibility, issues the authorization (the only proof of intent), accepts one receipt per `jti`, validates the certificate server-side (the Engine), never trusts the browser's claims about it, keeps no DER in logs.
- **Worker:** the only source of the sender origin; applies approval and permission, limits (one selection in flight per origin and tab, 5 second cooldown after a cancel or a timeout), the longer deadline for this operation, cancellation, the in-memory `jti` set; forwards the JWS unchanged and parses no claim for trust.
- **Desktop:** verifies the proof against its local trust store, shows the consent, selects, applies the disclosure gate, releases the minimum. It is the only component that touches certificates.
- **Not guaranteed:** that the sender origin is truthful if the extension is compromised; that a delivered DER is not copied by the page or the Hub; revocation of delivered bytes; single use across host processes without the Hub; availability under a stuck lock (bounded wait, then refusal).

## Data disclosure matrix
| Item | Identify (ADR-0021) | Selection for signing (this ADR) | Signing (existing) |
|---|---|---|---|
| selectionId | yes | yes | no |
| key algorithm, expiry date | yes | yes (inside the DER) | no |
| label with the document masked to at most three digits | yes | not needed | no |
| holder name | no | only inside the DER | no |
| leaf DER | no | yes, after consent | no |
| intermediates | no | yes, at most 10, no root | no |
| fingerprint | no | derived by the Hub | bound in the claims |
| serial, issuer, SAN | no | only inside the DER | no |
| inventory, other certificates | no | no | no |
| private key, PIN, password | no | no | no (PIN only in the provider's own UI) |

## Compatibility
| Case | Behavior |
|---|---|
| Protocol 1 client | no `selectCertificate`; unchanged and frozen |
| Earlier extension and a host with the action | the name is ignored; nothing enabled |
| New extension and an earlier Desktop | unavailable (`DRIVER_UNAVAILABLE`); never falls back to enumeration |
| Host without the selection verifier | refuses; the identify purpose keeps working |
| Existing signing authorization | unchanged; not accepted as a selection |
| Console on the App origin, origin different from the issuer, alias host | browser selection not enabled: the Desktop cannot see the topology, so the **Hub refuses to issue a selection authorization** when the Console shares the App origin (`consolePrefix() == "/console"`); that the API is never a browser page is a deployment assumption when it is served from the issuer origin, not something the code enforces |
| P3-Q12 and issuer-origin check | not decided here; this design needs the same equality the Hub already enforces |

## Failure and recovery
| Situation | Outcome | Recovery |
|---|---|---|
| Authorization invalid, wrong `typ`, `aud`, `purpose` or origin, unknown `kid`, expired | `AUTHORIZATION_INVALID` / `AUTHORIZATION_EXPIRED` / `ORIGIN_DENIED`, no window | the Hub issues a new one |
| Instance not trusted or removed before the gate | `INSTANCE_UNTRUSTED`, nothing disclosed | the operator re-enrolls; a new request |
| Re-enrollment during the window | `INSTANCE_UNTRUSTED` | a new request |
| Cancel, close, expiry of the window | `CONSENT_DECLINED` | a new request after the 5 second cooldown |
| Disconnect, navigation, worker restart | `NATIVE_DISCONNECTED`, nothing delivered | the page asks again |
| Another window open | refused within the bounded wait: `INTERNAL_ERROR` (see D-2) | the user retries |
| Store unreadable or inconsistent | `INTERNAL_ERROR`, nothing disclosed, no recovery | operator action |
| Second receipt for the same `jti` | refused by the Hub | a new authorization |
| Hub never receives the receipt | the signing does not start | a new request |

## Deterministic tests and proposed mutations (contract and runtime stages; none is run here)
Tests: the existing negative corpus of the signing authorization applied to the selection claims; every refusal row above; the signing authorization presented as a selection and the reverse; claims carrying a certificate hash or any extra member; origin equality with the issuer and the asserted origin; expiry and skew with an injected clock; a test seam between verification and the gate for removal, removal plus re-enrollment, a corrupted anchor, a held lock, cancel and disconnect; two requests at once; size limits and the maximum chain; the result carrying nothing outside the matrix; an assertion that no log line contains the DER; Hub: one receipt per `jti`, request and user binding, certificate bound to the request. Mutations: `typ` not checked; `aud` not checked; purpose not checked; origin equality dropped (each of the two); `exp` ignored; wrong key accepted; gate skipped; the format 2 requirement dropped; the `pin_id` comparison dropped; lock held across the window; DER released before consent; root included in the chain; legacy fallback enabled; claim with a certificate hash accepted; receipt accepted twice.

## Open decisions
- **H-1.** Holder identity: **how** the Hub verifies the certificate holder against what the request expects (the proposal evaluates the modes `certificate_holder`, `expected_cpf` and `expected_cnpj`), and the consequence on shared workstations. SPEC §11 requires a divergent holder to be blocked and MD-09 requires expected-holder verification before operational signing, so declaring it out of scope would need a human-approved SPEC and ADR change, not this ADR. Timing: the policy decision is needed before MVP-4b (browser signing) is built; MD-09 requires the verification itself before operational signing; the earlier of the two governs the design. Independent of the signature check that proves possession.
- **The other open decisions** are listed in "Accepted scope and what stays open" above.

## Alternatives rejected
- **B, native consent only:** weaker; the origin is extension-asserted and nothing proves the Hub's intent.
- **C, no browser signing:** safe, but MVP-4b is unavailable.
- **Reuse the signing authorization:** circular (it requires the certificate) and would loosen its single-signHash meaning.
- **A host that consumes the selection online (as signing):** adds a network call and a Hub dependency to the host with no gain over consent per window plus the Hub's own single acceptance.
- **Encrypting the DER to the Hub (JWE):** would keep the DER from the page and the extension, but needs new cryptography and key management; may be revisited.
- **A persistent selection store in the host:** needs a format and a new boundary; not needed because all state lives in one process.

## Security and licensing impact
No new dependency and no licence change. A new authorization type is a new trust-bearing artifact; it must pass independent review before any implementation, and its verifier is separate from the existing one on purpose. Residual: consent fatigue, an authorized but hostile App origin, a compromised extension naming the authorized origin, and delivered personal data outside the host's control.

## Consequences
- **Protocol:** `packages/protocol` gains the selection claims and header schemas, a result schema carrying leaf and intermediates for the new purpose, and the `purpose` and `authorization` members of the selection request (a contract change after this ADR is accepted; ADR-0021 point 13 compatibility rules apply). No protocol 3 unless a material incompatibility is shown.
- **Existing authorization:** unchanged (claims, verifier, consume, G1).
- **Hub (MVP-4b, owner: its session):** issue the selection authorization, accept one receipt per `jti`, bind the certificate to the request.
- **Extension (D4 runtime):** forward the JWS, the `jti` set, limits and cooldown. **Desktop (D4 runtime):** the verifier entry point, the window, the gate.
- **ADRs:** this one, plus amendments to ADR-0021 when this ADR is accepted: point 2 (what the browser-launched host serves), point 5 (the label is not part of a signing selection), point 7 (the cooldown lives in the worker; the host has no state across processes), point 8 (the disclosure gate replaces "a selection releases nothing"), point 10 (single acceptance of a receipt, H-1), point 12 (the page receives the DER, so the worker-fills-the-fingerprint design is moot) and O-3 (answered by the chain release); and the contracts record.

## Implementation stages (each needs its own authorization)
1. Contracts: selection claims and header schemas, request and result for the signing purpose, fixtures, negatives, mutants. 2. Desktop: the verifier entry point (shared primitives), tests with synthetic keys. 3. Desktop: window and disclosure gate with the test seam. 4. Extension: transport, `jti` set, limits, cooldown. 5. Hub: issuance and receipt (MVP-4b). 6. Integration on synthetic data and the Windows 11 physical evidence of the window and focus. Each stage is independently reviewable and none touches D5 or `OperationalSigning`.

## MVP-4b dependencies
Browser signing needs this ADR accepted, its contracts and runtime (stages 1 to 5), D3 integrated, D4 identify runtime, then D5 (`signHash`) which stays blocked by M4. MVP-4a (server signing) needs none of it.

## Amendment 22/12/2026: worker bookkeeping key (maintainer decision, alternative A)

Decision of the maintainer for the stage 4 plan: the worker cannot authenticate a `jti` (it holds no verification key and receives none). Exactly these texts are replaced: the sentences of decision 8 from "The worker keeps an in-memory set" through "fails closed" (the Hub invariants of decision 8, including persisted issuance, the receipt bound only from the persisted row, one conditional update and the acceptance deadline, are NOT replaced), the worker bullet of the threat boundaries, the extension line of Consequences, the stage 4 entry of the implementation stages, the "jti" wording of the sequence diagram, and the corresponding line of the contracts record, all of which describe an in-memory set "keyed on the authenticated `jti`, never on the JWS bytes". They are replaced by: the worker may key its bookkeeping (one selection in flight per origin and tab, operational deduplication of an identical call, the 5-second cooldown) on the digest of the compact JWS, with these limits:

- The digest is bookkeeping only. It is not a replay control, not an authentication and not a single-use guarantee; RS-08 is unchanged (a second valid signature of the same payload has another digest). Nothing is read from the unverified JWS for a security decision.
- The cooldown is per origin across all tabs; in flight is per origin and tab; neither depends on the digest. The Desktop's one-window turn bounds parallel requests.
- The Desktop validates in full and the window and consent of each presentation decide disclosure; the Hub accepts one receipt per issued authorization (single acceptance of a receipt, not single disclosure). A restart of the worker clears the bookkeeping and is never presented as preserving single use.
- Alternative (b) (a host-returned verified `jti`) is not adopted.

Nothing else in this ADR changes. Details and the negative tests are in `docs/plans/P3-D4-extension-integration-handoff.md` §3.

## Amendment 27/12/2026: the signer withdraws their own selection (maintainer decision)

Until now only an operator withdrew a selection, so a signer whose page had lost the certificate, after a reload or after an attempt ended, could not go on. The bound signer may now withdraw the accepted selection of their own open request from the signer page (`POST /assinaturas/{signing}/selecao/retirada`, session and CSRF, development and testing like the other selection routes), naming its `jti`.

- Only the bound signer with an active membership; for anyone else, another tenant included, the request does not exist.
- One transaction under the request lock that issuance, acceptance and attempt start use. With an attempt not yet ended it is refused and the selection stays.
- The record is marked `revoked` with `signer_withdrawn`; it and its receipt are kept, and one `selection.invalidated` event names the person. An operator cannot claim that reason.
- Repeating it changes and records nothing, and a late repetition never withdraws a newer selection. The signer then selects again under a new authorization.

## Validation evidence
None yet. Design review only; no test, run or physical evidence is claimed.
