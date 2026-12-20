# Changelog

All notable changes to SignPort are recorded here. Repository releases follow the mapping in ROADMAP.md and SPEC §21; component, contract and protocol versions are independent (see "Versions" below).

## [Unreleased]

P3-D3: extension onboarding (branch, not integrated). Options page in Portuguese to connect and disconnect sites: exact origin entry, host check and a separate click to grant the browser permission for one origin, inert content script per approved origin, reconciliation that fails closed, and revocation in the order of plan P3 §6 with the Desktop's own confirmation window. Manifest adds `storage`, `scripting` and `optional_host_permissions`. P3-Q13: DNS names only in every built artifact. No protocol, schema, Desktop or Hub change; no page bridge, certificate or signing. Record `docs/plans/P3-D3-onboarding.md`.

P3-D4 stage 1, signing-selection contracts (ADR-0022; contracts only, no runtime). New closed schemas `authorization/selection-jws-header` (typ `signport-local-selection+jwt`) and `authorization/selection-claims`, disjoint from the signing authorization; `selectCertificate` in protocol 2 and on the page bridge gains the purpose `select-signing-certificate` (request with the Hub's authorization, result with the leaf DER and at most 10 intermediates, no fingerprint, label or inventory); the identification purpose is unchanged. No new error code or protocol version; protocol 1 files unchanged; the existing signing authorization is untouched. The Desktop validator accepts the new request shape but the host still does not implement or list the action. Record: `docs/plans/P3-D4-signing-selection-contracts.md`.

P3-D4 contracts (ADR-0021; contracts only, no runtime; PR draft). Native Messaging protocol 2 gains the additive action `selectCertificate` (closed request, closed minimal result, no new error code) and the page bridge offers `detect`, `selectCertificate` and `signHash`: `listCertificates` and `readCertificate` leave the bridge operations and results (never exposed by any stage; envelope version 1 and the package version `0.1.0-draft.3` stay). Protocol 1 files are unchanged. Decision O-1: a browser-launched host will refuse the two enumeration actions with `ORIGIN_DENIED` and not list them (an observable behavior change implemented at the Desktop runtime stage; the earlier P2 D7 and D7b physical evidence is not revalidated). The Desktop validator accepts the new request but the host answers `DRIVER_UNAVAILABLE` and never lists it. Fingerprint, DER and chain stay undisclosable until decision D-1. Record: `docs/plans/P3-D4-contracts.md`.

P3-D2b: revocation of in-flight operations (ADR-0019; implemented on a branch, not integrated). Desktop trust store format 2 (store identity, generation, a random pin per key, `trust.anchor`), explicit `trust migrate` and `trust recover --confirm`, binding of an operation to the pin that verified its authorization, and a serialized release gate as the last step of the signing pipeline (three-second deadline, `INSTANCE_UNTRUSTED` on refusal). No protocol, schema or error code change; single consumption, `OperationalSigning` (false) and the PKCS#11 list (empty) unchanged. Malicious same-user rollback, whole-directory restore and snapshots are outside the guarantee.

P3-D2: contracts and host trust (development scope; not formally accepted). Native Messaging protocol 2 (protocol 1 plus `getTrustStatus` and `removeTrust`, extensible capability list, no new error code) and the page bridge envelope version 1, as new files under `packages/protocol/schemas/v1/native/protocol-2/` and `schemas/v1/bridge/`; `RATE_LIMITED` gains the `bridge` surface in the error registry. Protocol 1 schemas, shared schemas and fixtures are unchanged and pinned by a test; the package version stays `0.1.0-draft.3` because the change is additive. The Desktop host answers protocol 2 when started by a browser and removes one trusted installation only after native confirmation of the stored record and an exact re-match under the writer lock (exception of plan P3 §6.3, authorized by the maintainer on 18/12/2026); the browser path cannot add trust or keys and does not reach the `trust` commands. SPEC §§8.3, 8.4 and 27 revised (record in `docs/plans/P3-D2-contracts-host-trust.md`).

P2 D7b campaign tooling fixes: verified reuse of an installed Hub vendor tree, a Composer download cache, tolerant campaign input, and a published hardware harness that finds the project runtime without environment variables.

P2 D7a and D7b preparation (D7 not complete; D3, D4 and D6 not accepted): the process error mode is restored after every request and a PKCS#11 library that failed to load is not loaded again; Windows checks of module access control, restricted library search, consent with CNG/CAPI under it; test-only hardware harness, probe, preflight and Hub/Engine campaign mode. No operational signing and no listed module.

P2 D5 (accepted on automated evidence) and D6 (integrated on synthetic evidence, not formally accepted): PKCS#11 provider with a module allow-list that lists no module, login only with a null PIN on a protected authentication path (new product dependency Pkcs11Interop 5.3.0); refusal before consent of a certificate that cannot be signed with; read-only `signport:installation:show`; integration of the Desktop pipeline with the real Hub and Engine over TLS, with replay across processes. Operational `signHash` stays closed. No contract changed.

P2 D3 and D4 (implemented and integrated, not formally accepted): CurrentUser/My certificates and CNG/CAPI RSA SHA-256 digest signing, `listCertificates` and `readCertificate`, the native WPF consent window, the single-request online consumption client and the complete signing pipeline. Operational `signHash` stays closed by a build-time stage gate until real A1/A3 and Windows 11 focus and PIN evidence is accepted; only software keys were tested. No contract changed.

P2 D2: Desktop authorization and trust. Strict compact JWS, RFC 8785 manifest hash and ES256 verification against locally pinned keys; `trust` commands for out-of-band provisioning, rotation and removal; signing pipeline tested with scripted providers only; crash reporting protected by the process error mode. `signHash` stays refused: no certificate or key provider, consent window or consume client exists. No contract changed.

P2 D1: Desktop bootstrap. Native Messaging host skeleton (framing, strict validation, `getVersion`, `getCapabilities`, deny-by-default caller list, stream isolation, sanitized log, developer registration), pinned and verified .NET SDK 10.0.116 and a Desktop CI job. No certificate, key or signing path; nothing is distributed and P2 is not complete. See `apps/desktop/README.md`.

P2 CA-1: Native Messaging `signHash` requires `origin`, the web origin of the page as asserted by the extension, which the host compares with the signed `claims.origin` (it does not authenticate it). Package `0.1.0-draft.2` → `0.1.0-draft.3`; protocol 1, REST, OpenAPI, claims, consent manifest, error codes and crypto vectors unchanged. Breaking for the closed schema before any implementation existed. SPEC §§8.4 and 27.2.

P1.5 Protocol and Specification Harmonization (plan `docs/plans/P1.5-authorization-foundation.md`, revision 4 with final errata, SHA-256 `2537cf89c3229bfa15d6f27fada0d4f9afe54fa29ab5b1300c8d11eaf74f6e59`). Contracts and specification only: no Hub implementation and no functional Engine change. P1.5 remains incomplete.

Separately, one targeted Engine conformance hardening (H-01, below). It changes no contract, no API error code and no `HolderStatus` value.

### Versions

| Item | Value |
|---|---|
| Specification | SPEC 2.3.2 (was 2.3.1) |
| Protocol package (`@signport/protocol`, private, not published) | 0.1.0-draft.2 (was 0.1.0-draft.1) |
| OpenAPI documents (`engine.v1.yaml`, `hub-authorization.v1.yaml`) | `info.version` 1.0.0-draft.2 (was 1.0.0-draft.1) |
| Unchanged | REST `/v1`, Native Messaging protocol 1, schema namespace `https://signport.invalid/schemas/v1/`, Engine `0.1.0`, route sets (12 Engine, 5 Hub) |

### Changed

- Hub authorization API (C-01..C-09): every operation declares 404, 422 and 500/503 where reachable, POST operations 413, revoke 429, JWKS 304 (strong ETag) and 503 instead of an empty key set; malformed `X-Correlation-Id` is 422 and never replaced; missing or expired session is 401 and a CSRF mismatch 403 (never 419 or a redirect); `Retry-After` on `RATE_LIMITED`; consume documents the single-request host rule (every error `retryable: false`, positive outcome, definitive refusal versus ambiguous outcome, native mapping) and the public error precedence; issuance requires a `prepared` (not completed) Engine preparation and documents idempotent replay; revoke of an expired authorization returns 200 `expired`.
- Error registry (C-05, C-06): `ORIGIN_DENIED` is native-only (removed from the consume responses and the Hub surface; the host and extension keep the origin check); `ATTEMPT_NOT_ACTIVE` reads "Signing attempt, or its request, consent or preparation, is no longer usable."
- Engine OpenAPI and ADR-0014 (C-11): the bearer service token is the only security requirement; mTLS is optional additional transport protection, not an alternative. No Engine code change; the Engine already required the token.
- Shared schemas (RS-06, RS-07, C-12): `DisplayText`/`ShortText` use the portable pattern `^[^\x00-\x1F\x7F]*$` (equivalent to the previous `\u` form); `Timestamp` rejects year 0000; `HttpsOrigin` rejects ports outside 1-65535, leading zeros and an explicit `:443`; `HttpsUrl` requires a non-empty host and a port value in 1-65535, with RFC 3986 ASCII characters only (host forms per PR46-REV-01 below). Engine runtime: a year-0000 timestamp was already refused with 422 `VALIDATION_FAILED`; the response now carries the schema pointer.
- Claims schema and SPEC §8.5 (RS-01..RS-05, RS-08, C-04): strict parsing profile, replay identity by authenticated `jti` and `claims_sha256` over the decoded payload bytes, host consume rules. SPEC §6 (C-13): `local_authorizations` stores the unique `jti` (public identifier) and `claims_sha256` instead of `jti_hash`.

### Fixed

- Engine (H-01, targeted conformance hardening of the ICP-Brasil holder CPF extraction in `policies/icp_brasil/holder.py`):
  - The PF otherName (2.16.76.1.3.1) yielded a CPF for encodings outside its profile:
    - non-minimal or indefinite lengths, and the reserved `0xFF` length octet, in the value or the `[0]` wrapper;
    - constructed strings;
    - context, application or private `[4]` values, which asn1crypto loads as OCTET STRING;
    - non-canonical type-id OIDs.
  - Some indefinite fragment encodings raised `ValueError` out of `holder_identity`.
  - Changes:
    - DER framing (one TLV, definite minimal length, canonical identifier; X.690 (02/2021) 10.1) is now required on the `GeneralNames` header and on each otherName's `[0]`, type-id, `[0]` wrapper and value;
    - the type-id must be the canonical OID encoding (X.690 8.19.2), and a failure is `AMBIGUOUS`;
    - the PF value must be a UNIVERSAL primitive OCTET STRING or PrintableString (DOC-ICP-04 7.1.2.2 a); X.690 10.2), read from the wire header without decoding fragments, and anything else is `MALFORMED`.
  - Unchanged:
    - unrelated otherName values of any DER type (for example SEQUENCE), the unknown-tag rule, and duplicate and PJ precedence.
  - Not included:
    - whole-certificate DER validation;
    - X-01 (inspect error mapping for SAN encodings cryptography refuses);
    - X-02 (`KEY_USAGE_INVALID` diagnostic).
  - Effect:
    - certificate inspection no longer reports a CPF for those values;
    - certificate and PDF validation do not use this module and are unchanged.
  - Docstring reference corrected:
    - the PF layout is DOC-ICP-04 7.1.2.2 and Annex I item 8.5, unchanged in v8.4;
    - it is not 7.1.2.3.
- Reference verifier and strict JSON test support (RS-01..RS-05): canonical Base64url for all three segments with verification over the exact signing input (a non-canonical signature encoding was accepted, as by jose 6.2.18); unpaired surrogate escapes, BOM (previously stripped by the decoder), non-finite numbers (`1e400` became `Infinity`), integers reached by rounding and depth 65 (off by one) are rejected.
- Engine tests only (no runtime change): `test_malformed_other_name_der_is_ambiguous` spliced its malformed otherName values with a whole-certificate byte search, so the two-byte placeholder `04 00` of the `garbage` case could also match random key, serial or signature bytes and fail the test (push run 48438983940). The value is now replaced at the PF otherName's `[0] EXPLICIT` contents, located by walking the certificate structure, with the outer structure re-parsed after the splice. Added a deterministic regression with the same bytes in an unrelated subjectKeyIdentifier and a non-PF otherName, a `trailing-full-pf` case, a positive splice control and fail-fast locator tests.

### Review follow-up (PR46-REV-01..04)

- **Trusted ES256 key profile (PR46-REV-03, security).** The reference host verifier had replaced jose `compactVerify` with Node `crypto.verify` but no longer checked the resolved trust key: a secp256k1 key provisioned under a trusted `kid` verified a 64-byte signature for a token whose header says `ES256` (jose 6.2.18 rejected it). The resolved trust entry is now validated as provisioned against the closed `EcPublicJwk` schema (kty `EC`, crv `P-256`, use `sig`, alg `ES256`, no private or unknown member), each coordinate must be canonical Base64url of exactly 32 bytes, and the constructed `KeyObject` must be an EC public key on P-256 (`prime256v1`); a `kid` must resolve to exactly one trust entry. A trust entry that violates the profile is `INSTANCE_UNTRUSTED` (the key is not a usable locally trusted key); malformed authorization material stays `AUTHORIZATION_INVALID`, and the 64-byte R||S check still precedes key resolution. ES256, SHA-256, verification over the exact received signing input, IEEE P1363 encoding, acceptance of both valid ECDSA signatures (no low-S rule) and the RS-08 replay identity are unchanged. New regression suite `tests/trusted-key-profile.test.mjs` (synthetic ephemeral keys).
- **HTTPS URL and origin profile (PR46-REV-01).** The descriptions no longer claim that IP-literal hosts are rejected: digit-only labels are structurally allowed, so dotted IPv4-shaped hosts (for example `https://127.0.0.1:8443`) match in both `HttpsUrl` and `HttpsOrigin`, without proving a valid IPv4 address; eligibility (development and testing only) is decided by the consumer. Compatibility with the P0 contract restored in `HttpsUrl`: bracketed RFC 3986 IPv6 hosts (`https://[::1]/`, accepted before this PR; zone identifiers still rejected), port values written with leading zeros (`:0443`) and an absolute hostname with a final dot. Still rejected in `HttpsUrl`, as required by RS-07: a missing host, an empty port, port value 0 or above 65535, and hosts that are not letter-digit-hyphen hostnames (`_x`, `-a`, `a-`). `HttpsOrigin` is unchanged (canonical form; bracketed IPv6 not representable since P0, recorded as a future decision for P1.5 plan §13.1). AJV and the Engine's Python validator agree on every pattern verdict; the IPv6 grammar is checked against `node:net` and Python `ipaddress`.
- **Regex dialects (PR46-REV-02).** The Protocol README and the lint commentary now state that cross-dialect equivalence requires end-of-input anchoring (ECMA-262 `$`, Python `\Z`, PCRE `\z` or `$` with `D`; PCRE `\Z` is not end of input), that the lint is syntactic, and what S-4b must still establish. Patterns are unchanged except `HttpsUrl`.
- **Recorded, not changed:** `HttpsUrl` does not check percent-encoding triplets (`%zz` is rejected by AJV through the `uri` format, accepted by the Engine's validator); pre-existing, for a future compatibility assessment.
- **Hygiene (PR46-REV-04):** REUSE lint and Gitleaks run in isolation on the corrective head; results are in the PR description. No CI change.

### Added

- `fixtures/v1/crypto/authorization-jws-strict.vectors.json` (34 synthetic cases, including two alternative ES256 signatures for the same claims; every RS-02..RS-05 case below the size limit carries a valid signature over its exact signing input, so its rejection comes from the profile check; the count was misstated as 36 before the PR46 review follow-up); boundary case files for `Timestamp`, `HttpsUrl`, `DisplayText`, `ShortText` and extended `HttpsOrigin` cases; portable-pattern compatibility lint over every schema and OpenAPI pattern. The P0 vector files are unchanged.

### Not included

C-10 (authorization status endpoint) and C-14 (Engine checkpoint) stay deferred. The final Opis/AJV parity (S-4b) and the other pinned-runtime validations S-1b..S-7b, the PHP implementations and the PostgreSQL single-use evidence (A6a) are later P1.5 stages.

## [0.1.0] — Protocol Foundation & Engine Cryptographic Core — 2026-12-09 (source-only pre-release)

Implementation evidence: `main` at `2c0ed13` (E10 merge). Release preparation merged through PR #45 as `efd3bd9`, which the `v0.1.0` tag points to. Published on 2026-12-09 as a [GitHub pre-release](https://github.com/lucasmazevedo/signport/releases/tag/v0.1.0) of source code only, with no asset or package. Pre-alpha development milestone covering P0 and P1 only; it is not a complete end-user signing platform and not a production-readiness certification. Release notes: `docs/releases/v0.1.0.md` (English) and `docs/releases/v0.1.0.pt-BR.md` (Português).

### Versions

| Item | Value |
|---|---|
| Repository release | 0.1.0 |
| Engine package (`signport-engine`, reported as `engine_version`) | 0.1.0 (was `0.1.0.dev0`) |
| Protocol package (`@signport/protocol`, private, not published) | 0.1.0-draft.1 (unchanged) |
| OpenAPI documents (`engine.v1.yaml`, `hub-authorization.v1.yaml`) | `info.version` 1.0.0-draft.1 (unchanged) |
| REST API path version | `/v1` |
| Native Messaging protocol | 1 |
| JSON Schema namespace | `https://signport.invalid/schemas/v1/` (provisional, identifiers only) |
| Specification | SPEC 2.3.1 |

### Added

**P0 — Protocol (PR #1, `d736a88`)**
- `packages/protocol` with JSON Schema 2020-12 and OpenAPI 3.1 contracts for Native Messaging protocol 1, local authorization (P1.5 endpoints and JWS claims), the Engine internal API and the error taxonomy; synthetic fixtures with negative cases and contract tests.
- `getVersion` negotiation (`applicationVersion`, `supportedProtocolVersions`, `capabilities`) and `VERSION_UNSUPPORTED` with supported versions.
- Local authorization JWS profile: ES256 with R||S signatures, duplicate-member rejection, RFC 8785 JCS cross-language vectors and an RSA "no double hashing" known-answer vector.
- Three non-interchangeable digest fields named by purpose: `document_sha256`, `byte_range_digest_b64`, `signed_attributes_digest_b64`.

**P1 — Engine (E0–E10)**
- E0–E2 (PR #2, `6539868`): `apps/engine` bootstrap with uv 0.13.10 and Python 3.13 (`uv.lock`, exact pins, `exclude-newer` cutoff); interrupted PAdES signing with an external raw RSA signer (pyHanko 0.38.2); frozen CMS signed attributes; raw-signature verification before CMS assembly; synthetic PKI and PDFs; OpenSSL independent verification; P0 contract compatibility tests; CI job `engine`.
- E3–E4 (PR #3, `9dfa036`): persistent preparations in SQLite (WAL, `synchronous=FULL`, foreign keys, busy timeout) behind `PreparationRepository`; AES-256-GCM envelopes (v2, key id, installation-bound HKDF subkeys per purpose and AAD, durably reserved nonce blocks) for state, prepared and signed PDFs; keyring rotation with paged idempotent rewrap and key retirement; authenticated key catalog, row MAC and authenticated event chain; finalization state machine with the eleven binding checks, idempotency, cross-process concurrency, fencing tokens, crash recovery and reference-checked cleanup; controlled recovery after backup restore. Review REV-01..REV-19 (`docs/architecture/notes/P1-E3-E4-code-review.md`).
- E5 (PR #4, `2575413`): validation with separated dimensions and strict revocation, sealed encrypted reports and guarded online revocation fetching.
- E6 (PR #5, `3b72bcb`): incremental signatures preserving earlier ones and post-signature modification detection.
- E7a/E7b (PR #6, `a533a6c`): ICP-Brasil policy registry (ADR-0015), operator provisioning of normative artifacts, LPA authentication and monotonic acceptance, AD-RB 1.3 generation, durable publication authorization and crash reconciliation (ADR-0016).
- E7c (PR #7, `0bdc895`): ICP-Brasil normative validation (certificate profile, trust anchors, holder identification, policy evaluation) with encrypted evidence.
- E8 (PR #8, `add3e83`): real A1 interoperability sample evidence — synthetic PDFs signed with a real ICP-Brasil A1 certificate (key never exported) and approved by OpenSSL, the Engine and ITI VALIDAR. Sample evidence only, not institutional homologation; certificates, signed PDFs and reports are not in the repository.
- E9 (PR #43, `040ca03`): Engine HTTP API with exactly the 12 ADR-0014 routes, bearer service token in every profile, production HTTPS (EXC-01), P0 schema validation of requests and responses, persistent authenticated idempotency (schema v4), shared-storage artifact delivery with crash-safe staging, mandatory normative decision window, bounded concurrency and queue, input limits and readiness.
- E10 (PR #44, `2c0ed13`): single-use worker process per untrusted operation with bounded strict-JSON IPC; kernel-enforced CPU and memory limits and an absolute admission deadline; Hypothesis property tests (dev-only `hypothesis==6.170.17`, MPL-2.0) and a synthetic adversarial PDF corpus; a tested P95 benchmark harness; the P1 acceptance matrix and residual-risk register; a hardened development-only mutation runner and a Linux CI workflow for mutation L02.

### Changed

- Project foundation: documentation scaffold from SPEC v2.3; project renamed to SignPort with a founder-led personal repository (ADR-0012); bilingual README; publication gates separated from production gates.
- SPEC 2.3.1: `RSASignaturePadding` identifier fixed; ROADMAP.md becomes the canonical implementation order; phase P1.5 Authorization Foundation in `apps/hub` (ADR-0013); canonical Engine API without aliases (ADR-0014); WiX Toolset/MSI as the Windows installer (Inno Setup contingency only); `.env.example` `ENGINE_URL` renamed to `ENGINE_BASE_URL`.
- P0 review decisions: provisional schema namespace `https://signport.invalid/schemas/v1/`; SPEC §10 exception EXC-01 (HTTP Hub→Engine only in isolated development and tests); GitHub Actions pinned by full SHA with `persist-credentials: false`.
- Python pinned to 3.13.18, uv-managed only in CI.
- OpenAPI `engine.v1.yaml`, additive and authorized corrections in E10 (L6, E10-REV-07, E10-R2-03): every response a route can produce is declared — 403, 422 (malformed correlation id) and 500 on all routes, 413 on body-limited operations, 422 for malformed path identifiers, 503 where reachable. No route, error code or schema was added; `/v1` and the draft version are unchanged.
- Engine package version `0.1.0.dev0` → `0.1.0` for the release candidate (SPEC §8.4: software release SemVer).
- Licensing formalized (maintainer decisions of 09/12/2026): `Copyright (c) 2026 Lucas Azevedo` for the original material in `LICENSE` and `NOTICE`. `LICENSE` is now a per-path index of the approved grants (AGPL-3.0-or-later, GPL-3.0-or-later, Apache-2.0, CC-BY-4.0); no component was relicensed. Contributions use DCO 1.1 without a CLA. `LICENSES/AGPL-3.0-or-later.txt` was replaced by the verbatim official GNU text (SHA-256 `0d96a4ff…abcb0`).
- SPEC 2.3.1 status statements corrected (header, §§21, 22.1, 23, 28) without normative change or version increment.
- Protocol README: copyright stated; the stale "Pending PoC (P1)" list was split into what the P1 Engine resolved and what remains pending (timestamping, LTV, `signBatch`). Contract versions stay draft.
- `docs/release-gates.md` reorganized into source-only publication, artifact distribution, production deployment and feature/normative gates, with a build-tool provenance audit.
- Publication gates finalized (maintainer decisions D-R08 to D-R13 of 09/12/2026):
  - CI installs Node.js 22.19.0 from the official distribution through `tools/ci/install-node.sh`. Before extraction it checks the pinned release-signing key (`5BE8A3F6…D356`), the signed `SHASUMS256.txt` and the pinned archive SHA-256, and it fails closed; `actions/setup-node` was removed. pnpm stays 12.4.2.
  - The licensing scope of root documents (CC-BY-4.0), generic repository configuration (Apache-2.0) and CI workflows and `.env.example` (AGPL-3.0-or-later) is approved, and `REUSE.toml` maps every path. Licensing is consolidated in the final `docs/architecture/ADR-0001-license.md`. Professional legal review is explicitly deferred for the source-only pre-release and has not taken place.
  - `BRAND.md` sets a preliminary brand policy, and `docs/brand/L09-preliminary-search.md` records the name search. A materially similar name is in use, so L09 remains open for a maintainer decision.
  - The full Git history was scanned with Gitleaks 8.30.1: 67 findings, all synthetic test vectors or false positives, with no allowlist added.
  - Accepted residual risk for the source-only release: dependency publisher provenance is not independently verified, while lockfile integrity stays enforced.
  - SPEC 2.3.1 §§22.1, 23 and 26 record these states without a normative change.

### Fixed

- Found by E10 property tests: an undecodable certificate on the certificate route answered 503 instead of 422; undecodable embedded certificate material, a pyHanko `AttributeError` on a corrupted digest algorithm and a cryptography `InvalidVersion` escaped PDF validation or certificate loading as unexpected exceptions.
- Issue #41: test-harness race reproduced and fixed.
- E3–E4 review: a prepare/cleanup race fixed with blob intents; forked processes reserve their own nonce blocks; processes with an outdated keyring are refused after a rotation or retirement elsewhere.
- E9 review: crash-safe export, HTTPS on every production route, idempotency reserved before effects, owned cancellation, bounded page tree, normative readiness; unresolved idempotency reservations are never replaced or purged by age.
- E10 review rounds 1 and 2: the worker deadline timer is armed at the absolute admission instant before heavy imports and service initialization; late results are refused; crashes and resource limits anywhere in the pre-ready phase, including sending the init frame, are retryable startup failures; the mutation runner is bounded, execution-scoped and restores sources in all cases.

### Security

- Document-signer Extended Key Usage enforced by role (generic and ICP-Brasil holder profiles; LPA signer, CA and TSA unchanged) in validation and before preparation (#32).
- Untrusted PDF, certificate and CMS processing isolated in one single-use worker process per operation, in its own session with a minimal environment; the service token and TLS material never reach workers (#34).
- `RLIMIT_CPU`, `RLIMIT_AS` (Linux), a sampled resident-set watchdog, no core dumps, a wall-clock deadline fixed at admission and bounded shutdown that kills and reaps overdue workers (#35). Production requires `process` isolation on Linux.
- certvalidator legacy `hard-fail` mode was found to skip CRLs without distribution points (E2); the Engine uses strict revocation and explicit trust stores only, never `certifi` defaults.
- Encrypted, authenticated persistence for every sensitive artifact; no plaintext PDF on the Engine data disk.

- GitHub private vulnerability reporting enabled; `SECURITY.md` now points to https://github.com/lucasmazevedo/signport/security/advisories/new.

### Evidence

- Post-merge CI on `2c0ed13`: Scaffold checks 48273770106 (check, protocol, engine) and Engine Linux mutation L02 48273770046, all green.
- Engine 1928 passed, Protocol 281 passed, 0 skipped. E10 mutations 42/43 detected (S02 equivalent); L02 detected on Linux with the worker source restored identically.
- Measured P95 on the development host (not a production benchmark or SLA): `docs/architecture/notes/P1-E10-security-hardening.md` §10.

### Known limitations

- Process isolation is resource containment, not a sandbox against arbitrary code execution. Resident-memory enforcement is sampled every 50 ms. Aggregate service limits (cgroups, `MemoryMax`), reverse-proxy timeouts and external supervision belong to the deployment.
- Coordinated rollback of the Engine data directory and configuration is an accepted residual risk pending P1.5 anchoring and reconciliation.
- Deferred: timestamping and RT/ACT, LTV, real A3 validation (P2), multiple real ICP-Brasil CAs, a redistributable trust bundle (L08) and ITI institutional confirmations.
- No ITI homologation, no universal certificate compatibility and no production readiness of the full platform are claimed.
