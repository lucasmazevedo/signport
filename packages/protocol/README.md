# @signport/protocol

Canonical SignPort contracts (ADR-0007, ADR-0013, ADR-0014). License: Apache-2.0 (`LICENSE`); Copyright (c) 2026 Lucas Azevedo (see the root NOTICE). Contracts only: no service is implemented in this package; the Engine (`apps/engine`) implements the Engine API.

## Contents
| Path | Contract |
|---|---|
| `schemas/v1/common.schema.json` | Shared primitives and encodings |
| `schemas/v1/errors.schema.json`, `errors/registry.json` | Error taxonomy (native, Hub, Engine) |
| `schemas/v1/native/` | Native Messaging protocol 1: request, response, per-action results (unchanged by protocol 2) |
| `schemas/v1/native/protocol-2/` | Native Messaging protocol 2: protocol 1 plus `getTrustStatus` and `removeTrust`, extensible capability model (plan P3 §6.5) |
| `schemas/v1/bridge/` | Page bridge envelope version 1 between a web page and the extension (plan P3 §5); SDKs use it without importing extension code |
| `schemas/v1/authorization/` | Local authorization JWS header and claims, consent manifest, JWKS, P1.5 API bodies |
| `schemas/v1/engine/api.schema.json` | Engine internal API bodies |
| `openapi/engine.v1.yaml` | Engine internal API (12 canonical routes, ADR-0014) |
| `openapi/hub-authorization.v1.yaml` | Hub Authorization Foundation, P1.5 (ADR-0013) |
| `openapi/hub-public.v1.yaml`, `schemas/v1/hub/` | Public REST API of the Hub for developers, MVP-3 (ADR-0020): bearer-only; each operation says `x-signport-availability` (`implemented` or `planned-part-b`) |
| `fixtures/v1/**/*.cases.json` | Synthetic valid cases and negative cases (RFC 6902 patches over a valid case, each with a reason) |
| `fixtures/v1/crypto/` | Synthetic ES256 authorization vectors (incl. duplicate members, DER-vs-R||S, algorithm confusion), strict-profile and replay-identity vectors (`authorization-jws-strict.vectors.json`, RS-01..RS-05, RS-08), RFC 8785 JCS vectors and an RSA "no double hashing" known-answer vector |

## Encoding rules
- Document hashes and certificate fingerprints: lowercase hex SHA-256 (`*_sha256`).
- Cryptographic digests and raw signatures: standard padded Base64 (`*_b64`); digests are exactly 32 bytes.
- Three values are never interchangeable: `document_sha256` (original PDF, audit), `byte_range_digest_b64` (CMS messageDigest) and `signed_attributes_digest_b64` (the only value signed; `SignHash` input).
- Field casing: Native Messaging uses camelCase (SPEC §8.4); HTTP APIs and JWS claims use snake_case.
- IDs: lowercase canonical UUID. Times: RFC 3339 UTC `Z` (HTTP) or integer NumericDate (JWS).
- `$id` namespace `https://signport.invalid/schemas/v1/...` (approved provisionally): identifiers only, never fetched; validators load schemas locally. Migration to the official domain, if any, is decided before the first stable public release.

## Local authorization JWS profile
ES256 only (other algorithms rejected), `typ` `signport-local-authz+jwt`, `aud` `org.signport.nativehost`; `iss`/`kid` bound to a previously authorized installation in the host's local store; no keys accepted from the JWS. The `kid` resolves to exactly one trust entry, and that entry must itself be an ES256 key before use: a closed `EcPublicJwk` (kty `EC`, crv `P-256`, use `sig`, alg `ES256`, no private member), canonical 32-byte coordinates and a P-256 public key; otherwise the host reports `INSTANCE_UNTRUSTED` (PR46-REV-03). Signatures are 64-byte R||S (RFC 7518 §3.4), not DER (PHP `openssl_sign` needs conversion; .NET `ECDsa` defaults to P1363). Duplicate JSON members are rejected after unescaping. Strict parsing profile (SPEC 2.3.2 §8.5): compact JWS at most 8192 characters; every segment canonical unpadded Base64url (zero unused bits, decode/re-encode equality), signature verified over the exact received signing input; decoded header and payload at most 6144 bytes of well-formed UTF-8 without BOM; no unpaired surrogate escapes; container depth at most 64 (top-level container = 1); every number a plain safe-integer literal. Replay identity is the authenticated `jti` with the persisted context, never the token or signature bytes (ECDSA admits alternative valid signatures; no low-S rule); `claims_sha256` hashes the decoded payload bytes. The consent manifest hash uses RFC 8785 JCS; every implementation must pass `fixtures/v1/crypto/jcs.vectors.json` (alphabetical sorting is not enough). Host order and online consumption rules: `schemas/v1/authorization/claims.schema.json`.

## Versioning
| Version | Example |
|---|---|
| Specification | 2.3.2 |
| Software release | 0.1.0 |
| REST API | v1 |
| Native Messaging protocol | 1 |
| Individual schema | own field when needed (e.g. `manifest_version`) |

- Negotiation: the extension first sends `getVersion` with protocol 1 (frozen shape) and receives `applicationVersion`, `supportedProtocolVersions` and `capabilities`; it uses the highest common protocol, otherwise reports `VERSION_UNSUPPORTED` with both lists. Hosts answer unsupported protocol numbers with a protocol-1 `VERSION_UNSUPPORTED` error carrying `supportedProtocolVersions`. Never fail silently.
- Protocol 2 (P3-D2): negotiated with the frozen protocol-1 `getVersion` (a dual host answers `supportedProtocolVersions: [1, 2]` and keeps listing protocol 1 actions there); a client that selects 2 pins it for the connection and reads the protocol 2 action list with a protocol 2 `getCapabilities`. `getVersion` is not a protocol 2 action. Protocol 2 adds no error code; `VERSION_UNSUPPORTED` is only ever a protocol 1 envelope. Unknown protocol 2 capability names are valid and enable nothing. `tests/protocol-2.test.mjs` pins the protocol 1 files and runs the compatibility matrix with a test-only reference client (`tests/support/reference-negotiation.mjs`).
- Page bridge: envelope `version` 1, independent of every other version. `RATE_LIMITED` (registry surface `bridge`) is the immediate refusal of a request bound; an envelope over 262144 bytes is `INVALID_MESSAGE`.
- Native Messaging: integer `protocol` (currently 1). Messages are closed in both directions; any field change requires a new protocol number. One dated exception, while the contracts were draft and no host, extension or SDK existed: package `0.1.0-draft.3` (CA-1, 13/12/2026) added the required `origin` to the `signHash` payload of protocol 1. A payload without it is now invalid. The rule applies without exception once an implementation is released. Hosts advertise supported protocols in `getVersion.supportedProtocolVersions` (N/N-1).
- HTTP APIs: path version `/v1`. Request bodies are closed (servers reject unknown fields). Response schemas are closed for producer conformance; consumers must ignore unknown response fields, and adding optional response fields is a minor change. Removing or changing fields requires `/v2` and a migration period.
- JWS: `typ` `signport-local-authz+jwt` and fixed `ES256`; incompatible claim changes require a new `typ`.
- Contract status: package `0.1.0-draft.3` (CA-1; OpenAPI documents unchanged) and OpenAPI `info.version` `1.0.0-draft.2` (Protocol and Specification Harmonization, SPEC 2.3.2; `hub-authorization.v1.yaml` is `1.0.0-draft.3`: ADR-0023 added the attempt start, the signature receipt and the optional signing inputs of the issuance, implemented by the Hub for development and testing) remain **draft**; SignPort v0.1.0 shipped `0.1.0-draft.1` and `1.0.0-draft.1`. They are stabilized only after the real implementations that use them (Hub, Desktop, Extension) exercise them.

## Portable patterns
Every `pattern` in `schemas/` and `openapi/` stays inside a subset whose syntax ECMA-262 (AJV), PCRE (PHP validators) and Python `re` (the Engine) all accept with the same meaning, **provided each consumer anchors the final `$` at the absolute end of input** (below), so one canonical schema set serves all validators without runtime schema rewriting. `tests/portable-patterns.test.mjs` enforces the subset; the lint is syntactic and does not by itself establish semantic equivalence between dialects:

- anchored as `^...$`; ASCII only; literals, character classes with ranges, `\xHH` escapes and escaped metacharacters; non-capturing groups `(?:...)`; alternation; greedy quantifiers `* + ? {n} {n,} {n,m}`;
- not portable, therefore refused: `\u` escapes (PCRE has no `\u`), shorthand classes `\d \w \s \b` and their negations (Unicode-dependent: Python's `\d` and `\s` match non-ASCII digits and spaces, ECMA-262's `\s` matches U+FEFF and U+2028, PCRE's are ASCII unless UCP is enabled), `.` (line-terminator sets differ), lookaround, backreferences, capturing or named groups, lazy or possessive quantifiers, Unicode property escapes and inner anchors.

End of input. The patterns are equivalent across dialects only when the final `$` means the absolute end of the input:

| Dialect | Absolute end of input | Not the end of input |
|---|---|---|
| ECMA-262 (JSON Schema, AJV; no multiline flag) | `$` | — |
| Python `re` (the Engine) | `\Z` (the Engine rewrites a final `$` to `\Z`) | `$`: also matches before a final `\n` |
| PCRE (PHP) | `\z`, or `$` with the `D` (dollar-end-only) modifier | `$` without `D`, and **`\Z`**: both also match before a final `\n` |

PCRE `\Z` is therefore **not** the equivalent of Python `\Z`. Without end-of-input anchoring `^[^\x00-\x1F\x7F]*$` accepts `"abc\n"` (a trailing CR, CRLF or any other control character is still rejected by the class itself). Supplementary evidence only, not S-4b: with PHP 8.4.26 / PCRE 10.49 (not the pinned runtime, not Opis), `/uD` agrees with ECMA-262 on every control-character boundary case and on the `HttpsUrl` and `HttpsOrigin` boundary cases (including a 201,436-case IPv6 corpus), `\z` agrees on the control-character cases, and plain `/u` and `\Z` accept a trailing LF. The final Opis/AJV parity is an A1 gate (S-4b) and is not claimed here: it must establish how Opis actually compiles `pattern` (delimiters, modifiers, end-of-input semantics), its handling of invalid UTF-8 (a failed `preg_match` must be a validation failure), its `format` behavior, and parity over the exact final canonical schemas in the pinned PHP runtime.

`format` keywords (`date-time`, `uri`) are asserted by AJV with ajv-formats and are annotations in the Engine (no format checker), so every structural rule shared by all validators is expressed as a pattern; calendar and URI-syntax details beyond the patterns are validator- or component-specific. Known pre-existing difference, recorded for a future compatibility assessment and not changed here: `HttpsUrl` does not check percent-encoding triplets in its pattern, so a malformed escape such as `https://host/%zz` is rejected by AJV (`uri` format) but accepted by the Engine's validator.

Host forms in `HttpsUrl` and `HttpsOrigin` (PR46-REV-01) are structural: digit-only labels are allowed, so dotted IPv4-shaped hosts match without proving a valid IPv4 address; `HttpsUrl` also accepts a bracketed RFC 3986 IPv6 address (no zone identifier), while `HttpsOrigin` does not represent bracketed IPv6 (unchanged since P0; a decision is due before the stage that needs an IPv6 loopback issuer, P1.5 plan §13.1). Whether localhost, loopback or IP-literal hosts are eligible (development and testing only) is decided by the consuming component, never by the schema.

## Resolved by the P1 Engine and still pending
The P1 proof of concept settled these points in the Engine, within the existing contracts (no contract change):
- ICP-Brasil policy identifiers: the Engine's policy registry supports AD-RB 1.3 PAdES, with the OID and policy hash checked against the official source (ADR-0015); `GET /v1/policies` lists what an installation supports.
- CMS signed attributes: frozen at preparation and signed only through `signed_attributes_digest_b64`; AD-RB adds the signature-policy attribute.
- Reservation size: estimated by the Engine; an overflow is `CMS_RESERVATION_EXCEEDED` and requires a new preparation.
- Holder identification (CPF/CNPJ): extracted from ICP-Brasil certificates by the Engine for normative validation. It never goes to logs, exceptions or reports; the rule changes for the alphanumeric CPF after 2028 are tracked.

Still pending and not part of the contracts: timestamping (RT/ACT) and LTV. `signBatch` and batch manifests remain reserved for a later protocol.

## Commands
Requires Node.js >= 22.12 and pnpm (version pinned in `packageManager`).

```bash
pnpm install --frozen-lockfile
pnpm run check            # Redocly lint (recommended-strict) + Vitest contract tests
pnpm run fixtures:crypto  # regenerate synthetic crypto vectors (ephemeral keys, never written)
```

Dev dependencies are not distributed with the contracts. `lightningcss` (MPL-2.0) arrives transitively through Vitest as a dev-only tool; all other transitive dev dependencies are MIT, ISC, BSD-3-Clause or Apache-2.0 (`pnpm licenses list`).

`tests/support/reference-host-verifier.mjs` and `tests/support/strict-json.mjs` are an executable specification of the native-host authorization checks (including the strict parsing profile and the replay identity) for tests only; they are not the Desktop implementation and perform no online consumption.

`pnpm run fixtures:crypto -- strict` regenerates only the strict-profile vectors; the P0 vector sets are kept byte-for-byte unless explicitly selected (`authorization`, `rsa`, `jcs`).

P3-D4 stage 1 (ADR-0022): `selectCertificate` has two purposes; `authorization/selection-claims.schema.json` and `selection-jws-header.schema.json` define the Hub's selection authorization, disjoint from the signing authorization (`tests/signing-selection.test.mjs`, record `docs/plans/P3-D4-signing-selection-contracts.md`). P3-D4 (ADR-0021): protocol 2 gains `selectCertificate` and the page bridge offers `detect`, `selectCertificate` and `signHash`; `listCertificates` and `readCertificate` are no page operations. A browser-launched host refuses the two enumeration actions with `ORIGIN_DENIED` (behavior, not schema; the v1 files are unchanged). `tests/select-certificate.test.mjs` fixes what the schemas guarantee; `docs/plans/P3-D4-contracts.md` lists what only the runtime can.
