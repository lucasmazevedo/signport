<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# P3-D4 stage 1: signing-selection contracts (ADR-0022), record and runtime handoff

Stage 1 of ADR-0022, contracts only (maintainer authorization, Prompt 38.8.1). No runtime, no verification or signing code, no certificate enumeration, no consent window, no disclosure. The Desktop host still does not implement or list `selectCertificate`.

## 1. What the contracts define (packages/protocol)
- `schemas/v1/authorization/selection-jws-header.schema.json`: ES256 header with `typ: signport-local-selection+jwt`, `kid`, no key-carrying member.
- `schemas/v1/authorization/selection-claims.schema.json`: closed claims of the Hub's selection authorization: `iss`, `aud`, `iat`, `nbf`, `exp`, `jti`, `instance_id`, `transaction_id`, `document` (`document_id`, `version_id`), `origin`, `purpose` (`select-signing-certificate`), `disclosure` (`leaf-and-intermediates`), `key_policy` (digest and signature algorithm sets), `consent` (`document_title`, `locale`). **Absent:** certificate hash or fingerprint, DER, signed-attributes digest, attempt and preparation ids, tenant and user ids, consent manifest hash.
- Native protocol 2, `selectCertificate` request payload: two closed shapes chosen by `purpose`. `identify` (unchanged: `origin`, `purpose`) and `select-signing-certificate` (`origin`, `purpose`, `authorization`: a compact JWS of at most 8192 characters). Result for the signing purpose: `SelectSigningCertificateResult` = `selectionId`, `certificateDerB64`, `chainDerB64` (at most 10 intermediates). The identification result is unchanged.
- Page bridge, `selectCertificate`: payload empty (identification) or only `authorization` (the Hub's JWS, which the page cannot alter without breaking its signature); the page supplies no origin, purpose or request for more. The result is one of two closed shapes with disjoint required members.
- The shared `CertificateChain` definition in `common.schema.json` keeps its text ("intermediate and root"): it belongs to the frozen protocol 1 set and is pinned by hash. The rule for a signing selection (intermediates only, no self-signed root) is stated in `SelectSigningCertificateResult`, and ADR-0022 point 13's "the schema text changes" is satisfied there, not in the shared definition.
- No new error code, no new protocol version, no new capability name (the existing `selectCertificate` name announces both purposes; a host that implements only identification must refuse the signing purpose, a runtime rule), protocol 1 files byte for byte unchanged (pinned by hash).

## 2. Compatibility
| Case | Result |
|---|---|
| Existing identification request, result, bridge payload and fixtures | still valid, unchanged |
| Earlier extension or Desktop (no signing purpose) | the unknown purpose is not enabled by anything; `selectCertificate` stays unavailable (`DRIVER_UNAVAILABLE`) until a host lists it |
| Protocol 1 | no `selectCertificate`; frozen |
| Existing signing authorization (claims, header, consume, G1) | untouched; refused by the selection schemas and the reverse (disjoint closed claims, `typ` constant) |
| Desktop request validator | accepts exactly the two request shapes (parity with the fixtures); a host without the selection service answers `DRIVER_UNAVAILABLE` and never lists the action; the dispatcher wiring (`P3-D4-dispatcher-wiring.md`) serves it in protocol 2 where the service is composed |

## 3. Guaranteed by the schemas
Shape and closed members of the header, claims, request, result and bridge payload; the constants (`typ`, `aud`, `purpose`, `disclosure`); the canonical origin and UUID forms; integer NumericDates; the compact JWS form and size; the leaf and chain as DER Base64 with their size limits and at most 10 intermediates; no member of the selection claims that belongs to the signing authorization, and the reverse; the two purposes of the request being distinct shapes (a disclosure cannot be asked through `identify`, and a signing selection cannot omit its authorization); the maximum encoded result fitting the 256 KiB message (tested); C0 control characters excluded from the title and label.

## 4. Runtime-only properties (nothing in a schema or in these tests enforces them)
- **Desktop verifier (stage 2):** `typ` checked before the claims; ES256 over the exact signing input with the key found only in the local trust store; `iss`, `instance_id` and `kid` belonging to a trusted, non-revoked instance; `origin == iss == the origin the extension reports`; `nbf` with the bounded skew and **strict `now < exp`** at entry and at release; `exp - iat <= 180` seconds; the strict parsing profile (RS-01 to RS-05); refusal of a signing authorization presented as a selection.
- **Desktop window and gate (stage 3):** consent shown for every selection, naming the origin, the instance, the document title (sanitized: control and bidirectional characters stripped) and the recipient; focus on Cancel and a short delay before Accept; at most 120 seconds and never past `exp`; one window at a time through the signing turn; the disclosure gate under `trust.lock` with the format 2, `store_id`, key material and `pin_id` re-check; omission of a self-signed root (subject equals issuer and the self-signature verifies; cross-certificates kept); the leaf and intermediates collected locally without downloads; no raw certificate data in logs.
- **Extension (stage 4):** the sender origin from the browser; approval and permission; the in-memory `jti` set keyed on the authenticated `jti`, never on the JWS bytes (RS-08); one selection in flight per origin and tab; the five-second cooldown after a cancel or timeout; the operation deadline longer than the window; cancellation on navigation, close and disconnect; no log of the authorization or the DER; the purpose derived from the presence of the authorization.
- **Hub (stage 5):** issuance only for an authenticated signer and an eligible request, on a request with an immutable document version; the typed signer and verifier pair; the selection `jti` in its own namespace; the persisted row binds the receipt, never claims echoed by the page; one conditional update accepts one receipt; a new issuance supersedes outstanding `jti`s; at most one bound certificate per request; the certificate treated as untrusted input, the hash derived by the Hub; refusal when the Console shares the App origin; holder policy (H-1); possession established only by the later signature verification.

## 5. Implementation handoff (runtime stages; none is authorized by this record)
Dependencies common to all: ADR-0022 accepted; this contracts stage merged; the D3 candidate integrated before any extension runtime (stage 4 builds on the D3 worker and options page).

| Stage | Content | Depends on | Can combine with |
|---|---|---|---|
| Stage 2 | Desktop selection verifier (typed entry point sharing the strict parsing and ES256 primitives; tests with synthetic keys; mutants) | stage 1 | stage 3 |
| Stage 3 | Desktop consent window, selection, disclosure gate and test seam; the browser-launched refusal of the enumeration actions (O-1) composed in the product `Program` | stage 2 | stage 2 (one Desktop authorization, two reviewable PRs); O-1 as its own PR because it changes behavior observed by P2 evidence |
| Stage 4 | Extension: transport, `jti` set, limits, cooldown, lifecycle, synthetic host extended for protocol 2 `selectCertificate` | stage 1 and D3 integrated | independent of 2 and 3 (uses the synthetic host) |
| Stage 5 | Hub: typed signer and verifier, selection issuance, receipt acceptance, Console-origin refusal, certificate binding to the request | stage 1 and decision H-1 | owned by the MVP session; independent of 2 to 4 |
| Stage 6 | Integration on synthetic data (Desktop, extension, Hub, Engine), then Windows 11 physical evidence of the window, focus and keyboard | 2 to 5 | none; physical part separately authorized |

**Safe combinations for one future authorization:** stages 2 and 3 (same component, one design, two PRs); stage 4 alone or with the synthetic-host work; stage 5 inside the MVP-4b authorization. Do not combine 4 with 2 and 3: they have different prerequisites and reviewers.
**Critical path for MVP-4b (browser signing):** the selection runtime is not the long pole. The chain that gates it is (a) D3 integrated (the Windows evidence), (b) decision H-1 and, before real signatures, the normative review it needs, (c) D5, which stays blocked by the M4 threat-model decision, and (d) stage 6 physical evidence. Stages 2 and 3, 4 and 5 can proceed in parallel once D3 is integrated and H-1 has a policy; unnecessary intermediate milestones (a separate stage per verifier check, a separate integration per component) are not needed.
