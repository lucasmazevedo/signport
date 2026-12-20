# ADR-0022 — P3-D4: authorization of a signing selection (decision D-1)

Status: Proposed (19/12/2026). Design and review only. The maintainer chose option A of decision D-1 as the design direction (Prompt 38.8). Nothing here authorizes implementing a new cryptographic mechanism, new claims, a change of the existing signing authorization or of `AuthorizationVerifier`, or any runtime of D4 or D5. It is not an operational risk acceptance.

## Context
ADR-0021 lets the page obtain a minimal, non-identifying selection (`purpose: "identify"`). To sign in the browser (MVP-4b) the Hub also needs the signer's leaf certificate (DER) and its intermediates: the Engine preparation takes `certificate_der_b64` and `chain_der_b64`, and the PAdES signed attributes hash the whole leaf. Disclosing them is a disclosure of personal data (the DER carries the holder's identification and allows correlation), so the Desktop must not release them on the word of the extension or the page. The question is what proof the Desktop checks before it shows the window and before it releases.

Findings from the existing code (read, not changed):
- The signing authorization is a closed ES256 compact JWS (`typ: signport-local-authz+jwt`, `aud: org.signport.nativehost`), issued by the Hub, verified against keys pinned in the local trust store, consumed online once. Its claims **require** `certificate_sha256`, `signed_attributes_digest_b64`, `attempt_id` and `preparation_id`. A selection comes **before** all of them exist, so the signing authorization cannot authorize a selection without a circular dependency, and bending its semantics would weaken the rule that it authorizes exactly one signHash.
- The Hub sets `claims.origin` to the installation's **issuer origin** and refuses an attempt recorded with another (`IssueAuthorization.php`); the issuer origin is the App origin (`SIGNPORT_ISSUER_ORIGIN`). The host's `getTrustStatus` selects a record by equality of the page origin with the stored issuer. The two agree in every deployment the Hub supports today. Evaluated against the implementation (decision on P3-Q12 not taken here): a deployment is **incompatible** with browser selection when (a) the Console shares the App origin (`consolePrefix() == "/console"`, a supported topology): the host sees one origin for both surfaces; (b) the page origin differs from the issuer (P3-Q12): the Hub refuses it and the host would find no record; (c) the signer reaches the App through an alias host name: only one exact origin is authorized. The API origin may equal the issuer origin, but the API is never a browser page and receives no selection. The MVP model is a single exact App signing origin per instance, with separate Console and API origins.

## Decision
1. **A distinct authorization: the selection authorization.** A short-lived ES256 compact JWS issued by the Hub, with its **own** `typ` (`signport-local-selection+jwt`), its **own** closed claims schema and a **distinct purpose** constant (`select-signing-certificate`). It is neither a signing authorization nor accepted as one, and a signing authorization is not accepted as a selection (the `typ`, the schema and the verifier entry point differ, and a test proves each refusal).
2. **Reuse what is compatible, and nothing else.** Reused as they are: the Hub's signing keys and issuance service, the strict parsing profile (size, Base64url canonical form, duplicate members, depth, integers), ES256 R||S verification, key lookup only in the local trust store (`kid` to an installation, never from the header), the `aud` convention, and the temporal checks with bounded skew. New: the header `typ`, the claims schema, and a **separate verifier entry point** that shares the parsing and signature primitives with `AuthorizationVerifier`; the existing verifier, its claims, its consume protocol and its semantics are not modified. Whether the shared primitives are extracted or called through an internal seam is an implementation decision of the runtime stage, reviewed there.
3. **Claims (closed; schema defined in the contract stage).** `iss` (the instance's canonical HTTPS origin), `aud` (`org.signport.nativehost`), `iat`, `nbf`, `exp` (`exp - iat` at most 180 seconds), `jti`, `instance_id`, `tenant_id`, `user_id`, `transaction_id` (the exact signing request), `document` (`document_id`, `version_id`: the immutable version the request is for), `origin` (the exact App origin the Hub authorizes), `purpose` (constant above), `disclosure` (constant `leaf-and-intermediates`: nothing else is expressible), `key_policy` (the digest and signature algorithms the request will need, so the Desktop offers only eligible certificates) and a small `consent` object (display texts the native window shows: document title and a locale). **Absent by design:** any certificate hash, fingerprint, DER, signed-attributes digest, attempt or preparation id, and any personal data beyond the pseudonymous `user_id`. A selection authorization can be issued only for a request the Hub has authenticated and found eligible.
4. **Sequence** (below). The Hub issues the selection authorization before the certificate is known and receives the disclosure afterwards; only then does it prepare the signing, issue the (existing) signing authorization bound to the certificate and request the signing consent. There is no circular dependency: the selection authorization binds the **request**, the signing authorization binds the **certificate and digest**.
5. **Three separate things.** *Identification* (`purpose: identify`, ADR-0021): minimal label, no fingerprint, no DER, no Hub proof needed. *Selection for signing* (this ADR): Hub-authorized, native consent that says the site will receive the complete certificate, release of leaf DER and intermediates once, to the authorized origin. *Signature authorization* (existing): bound to certificate, digest, origin and consent text, consumed once, then `signHash` behind the G1 gate. Each needs its own consent; none implies another; a selection does not authorize a signature.
6. **Origin binding without over-claiming.** The host requires `claims.origin == instance.Issuer == the origin the extension passes`. The extension takes that origin from the browser's sender information; the host cannot verify it, and a signed `origin` claim proves only what the **Hub** authorized, **not** which page actually sent the request. So the guarantees are: the Hub authorized this origin for this request; the extension asserts that this origin sent it; the user sees that origin in the native window and consents. A compromised extension build that names the authorized origin falsely is not stopped by the proof (it is the residual risk of ADR-0021 and of the caller allow-list), only bounded by the user's consent, one window at a time and the single, short-lived, request-bound authorization.
7. **Disclosure gate.** The linearization of ADR-0021 and `docs/plans/P3-D4-contracts.md` section 4 applies unchanged, with the verification of the selection authorization added before the window: record R, its `store_id` and its `pin_id` set are read when the authorization is verified and compared again under `trust.lock` after the user's choice; a removal committed before the gate, or a removal followed by re-enrolment, refuses with `INSTANCE_UNTRUSTED` and discloses nothing; no lock is held during the window, certificate access, hardware, PIN, network or the pipe write; a format 1 store is refused. It is not G1 and changes nothing in it. Delivered bytes are not recalled.
8. **Replay and single use.** The host has no persistent state between operations (one port, one process, one request), so it does **not** claim to enforce single use across processes. Each presentation needs a new window and a new consent. The **Hub** enforces single use authoritatively: it accepts one disclosure receipt per `jti` for the request and user, atomically, and refuses any other. The worker keeps an in-memory set of `jti` already forwarded and refuses a second forward (a restart loses it and fails closed because the next try needs the page to ask again and the Hub to accept). Cross-process replay is therefore bounded by the 180 second lifetime, by the consent window each time, and by the Hub's single acceptance.
9. **Cancellation, revocation, expiry.** Navigation, tab close, disconnect and worker termination cancel the request; a cancel or a closed window is `CONSENT_DECLINED` and discloses nothing; the window closes at the earlier of 120 seconds and the authorization's expiry plus skew, and a release after expiry is refused; instance removal refuses at the gate. The Hub can stop accepting receipts for a `jti` at any time (revocation of the request) but cannot recall what a host has already delivered.
10. **Clock handling.** The host uses its monotonic clock from the moment it received the request for the window deadline and the wall clock only for `nbf` and `exp`, with the same bounded skew as the signing authorization. The Hub uses its own clock for acceptance windows. A host with a wrong clock fails closed (refuses), as for signing.
11. **Storage and recovery.** None added: no new store, format, key or persistent permission; the existing trust store only, read as today. Crash or kill in the host loses the in-process decision and discloses nothing. Recovery is a new request. `trust recover`, migration and the anchor are unchanged.
12. **Desktop consent wording** (Portuguese, shown from the signed `consent` and the host's own text, never from the page): the exact origin, the instance label, the document title, and: "Este site receberá o seu certificado completo, que contém seus dados pessoais, para preparar a assinatura. Isso não assina nada." Focus on Cancel, a short delay before Accept, a distinct window title, no PIN field. The window states the document title from the signed claim, so a page cannot change it.
13. **Disclosure boundaries.** Released only after the gate: the leaf DER, and the intermediate certificates the host can collect from the local stores without any download or revocation retrieval (at most 10 in all, the existing `CertificateChain` limit), as already done by `readCertificate`. A self-signed root is never needed and, if present in the chain, is omitted. A root, or any certificate, a client supplies is **auxiliary data**: it is never a trust anchor; anchors exist only in the Engine's configured trust bundle. The fingerprint is derived by the Hub from the DER. No inventory, no other certificate, no serial or issuer outside the DER, no private key, PIN or password.
14. **Parsing and size.** The authorization is limited as the signing one (8192 characters of JWS, 6144 bytes per decoded part). The result is at most about 180 KiB of Base64 (11 certificates of at most 16384 characters), inside the 256 KiB native message limit and the bridge envelope limit; the extension and the page treat it as opaque. The Desktop parses no certificate beyond what its catalog already does; the Hub and the Engine parse the DER as untrusted input with their existing limits.
15. **No fallback, no silent enumeration, no logs.** A host that cannot verify the authorization answers a refusal; it never falls back to the legacy list or read operations (which a browser-launched host refuses after decision O-1) and no client may. No raw certificate data in any log or audit trail: hosts, worker and extension log nothing of the DER; the Hub audit stores the `jti`, the request, the outcome and the SHA-256 of the DER it received, never the DER itself in a log line.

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
| Console on the App origin, origin different from the issuer, alias host | browser selection not enabled for that deployment |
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
- **ADRs:** this one, plus an amendment to ADR-0021 point 2 and the contracts record when accepted; no other ADR changes.

## Implementation stages (each needs its own authorization)
1. Contracts: selection claims and header schemas, request and result for the signing purpose, fixtures, negatives, mutants. 2. Desktop: the verifier entry point (shared primitives), tests with synthetic keys. 3. Desktop: window and disclosure gate with the test seam. 4. Extension: transport, `jti` set, limits, cooldown. 5. Hub: issuance and receipt (MVP-4b). 6. Integration on synthetic data and the Windows 11 physical evidence of the window and focus. Each stage is independently reviewable and none touches D5 or `OperationalSigning`.

## MVP-4b dependencies
Browser signing needs this ADR accepted, its contracts and runtime (stages 1 to 5), D3 integrated, D4 identify runtime, then D5 (`signHash`) which stays blocked by M4. MVP-4a (server signing) needs none of it.

## Validation evidence
None yet. Design review only; no test, run or physical evidence is claimed.
