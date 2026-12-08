# P1/E7b.2 — PAdES AD-RB generation (awaiting external review)

Date: 02/12/2026. Branch `feat/engine-icp-brasil`, on top of the E7b.1 review commits (`6df288e`, `53b5e67`, `ad1fd12`). Plan §15, §18, §21 (D-01, D-02, D-03, D-08), ADR-0015. Synthetic PKI, policy (private OID arc 2.999), LPA and bundle only. No official artifact, no real certificate, no VALIDAR, no network. P0 contracts, OpenAPI, schemas, `uv.lock` and `pyproject.toml` unchanged. **No conformance or homologation claim.**

## What changed

| Area | Change |
|---|---|
| Registry | AD-RB 1.3 `generation_enabled=True`. `policy_identifier(policy)` builds the `SignaturePolicyIdentifier` from the registry; `expected_policy_attribute` uses it |
| `policies/icp_brasil/runtime.py` | `NormativeRuntime`: `ENGINE_POLICY_BUNDLE_DIR` + `ENGINE_POLICY_BUNDLE_SHA256` (both or neither) and, with a bundle, the E5 trust store (`ENGINE_TRUST_BUNDLE_*`, mandatory). Context evaluated at every call; `accept()` = operator maintenance. `refusal_error`: unavailable context → `SERVICE_UNAVAILABLE`; unknown, disabled, not listed, revoked, expired policy → `UNSUPPORTED_POLICY` (existing P0 code, now in the Engine enum) |
| `pdf/adrb.py` | `prepare_adrb_signature` via `PdfCMSEmbedder` (D-03): same steps `PdfSigner` performed (hybrid-xref refusal, new invisible field, no certification, no `/Lock`, no seed values, no appearance, `/M`), same E6 pre/post-conditions; signer-certificate profile before signing (RSA ≥ policy minimum, digitalSignature, not CA, valid at the instant); `/Filter /PBAD_PAdES`, `/SubFilter /PBAD.PAdES` from the registry; four signed attributes; reservation from a deterministic dry run (+50%, as pyHanko). `assemble_cms`: own asn1crypto SignedData (no crypto primitive) with SHA-256 **without** parameters in `digestAlgorithms` and `SignerInfo.digestAlgorithm`, `sha256WithRSAEncryption` **with** NULL, detached id-data, issuerAndSerialNumber, no unsigned attributes, deterministic. `complete_adrb_signature`: raw RSA verified first, frozen attributes re-checked, CMS assembled and re-read, reservation checked, ByteRange untouched |
| `pdf/policy_profile.py` | `SignatureExpectation` derived from the registry entry (never from the PDF/CMS under check); dictionary, signed-attribute (exact set, single values, sigPolicyId byte-for-byte, canonical DER) and CMS-encoding checks on the raw DER |
| `cms/bindings.py`, `pdf/signature_field.py` | Optional `expectation`: the generic E2–E6 checks are unchanged when absent; with it, the policy dictionary, attributes and encodings are enforced at completion and before recovery adopts an artifact |
| `service.py` | `prepare`: `icpbr-pades-rb` → registry generation entry; normative context under the shared lock (keyring freshness first); `generation_refusal` → explicit error, **never a generic fallback**; state **v2** with the binding (registry hash, LPA hash and `nextUpdate`). `complete`: v1 → `CONFLICT`; v2 → binding vs registry, profile, then the context **now** (`completion_refusal`), all before any transition; an LPA older than the one bound fails closed. `recover_stale`: **since E7B2-R04 (ADR-0016)** reconciles only the artifact named by the durable publication authorization, with the same CMS, binding and profile checks but **without** re-deciding the normative context (a refusal adopts nothing and destroys nothing). `_complete` re-authenticates the context immediately before publishing (R03), records the authorization (fenced, authenticated), then writes the artifact and commits. `accept_policy_lpa()` maintenance entry |
| `persistence/sqlite.py` | Schema v3 (`publication_authorizations`); key catalog format 4 with the normative checkpoint (E7B2-R02, ADR-0015 amendment); `authorize_publication`, `publication_authorization`; `mark_completed` requires the matching authorization; rewrap re-authenticates it |

## Normative mapping (proven [N], interpretation [I], decision [D])

- AD-RB 1.3 only (D-01 [D] over DOC-ICP-15.03 v9.1 [N]); `/Filter`/`/SubFilter` per Table A.18 and the PA extension (D-02 [N]/[I]).
- Attributes contentType, messageDigest, signingCertificateV2, sigPolicyId; no signingTime (ETSI TS 102 778-3 4.5 [N], DOC-ICP-15.03 A.14 [N]).
- sigPolicyHash = PA internal hash, SHA-256 without parameters, one `spuri` (A.1 notes 1–3 [N]; RFC 5754 §2 [N]).
- AlgorithmIdentifiers per plan §21.2 (RFC 5754 §2, RFC 4055 §5, RFC 8017 §9.2, RFC 5035 [N]).
- `/M` = Engine clock at preparation: declared Tdec, never proof of time (DOC-ICP-15 v4.0 §6.12 [N], D-10).
- Policy usable = active in the authenticated, accepted LPA at preparation **and** completion (Engine clock) [D]; the detailed signing-period rule (Tdec/Tref) remains open for E7c (§21.3).
- Signer-certificate local checks before signing: expiry (DOC-ICP-15.01 2.2.2.7 [N]); KU/CA/key size [D, D-11]. Chain and revocation of the signer are validation concerns (E5/E7c), never assumed.

## Tests

- `tests/integration/test_e7b2_adrb.py` (27); `tests/unit/test_bindings.py` +1 (frozen attributes, generic path): every mandated element read back independently (asn1crypto, cryptography, pyHanko integrity); OpenSSL `cms -verify` with the lab root over the ByteRange and `asn1parse` of the AlgorithmIdentifiers; v2 binding content; official registry entry; refusals (unknown policy, no bundle, LPA not accepted, LPA expired, generation disabled, signer profile ×3, policy revoked between preparation and completion without transition, outdated process); recovery adopting a verified artifact and refusing when the policy is revoked (nothing destroyed); a CMS with NULL digest parameters never adopted; second AD-RB over AD-RB; AD-RB after a generic PAdES; certified document refused before the embedder; structural equivalence with the `PdfSigner` preparation; profile checks (dictionary, attributes, each AlgorithmIdentifier); identity never from the environment; coordinated rollback with configuration partially detected.
- `tests/integration/test_e7b1_legacy_states.py`: E6 v1 states → `CONFLICT` without transition; an artifact the E6 Engine wrote before dying is never adopted.
- `tests/integration/test_e7b2_rollback_publication.py` (E7B2-R02/R04 review): checkpoint (restore, removal, edit, authenticated-but-inconsistent, other installation, crash in either write, concurrency, rotation/rewrap/retirement/restart, running process, E7b.1 format-3 upgrade and refusals) and publication authorization (recovery matrix A–J, crash points, takeover, damaged/mismatching authorizations, tampered artifact, repository refusals, concurrent recovery and cleanup, retention, rewrap and retirement, reconciliation without a bundle, rollback behind the authorization, installation binding).
- E0–E6 suites now run over AD-RB: `tests/support/normative.py` provisions a synthetic basis, bundle and trust store for every Engine a test opens (tests only; the official basis has its own tests; worker subprocesses install it from a test-only variable the Engine never reads). Adjusted: unknown policy → `UNSUPPORTED_POLICY`; catalog format; monkeypatched completion function name; one binding call with the AD-RB expectation; `FakeClock` defaults to the real instant (synthetic certificates are valid around it).

## Results (local)

| Check | Result |
|---|---|
| Ruff / format / Pyright strict | clean / clean / 0 errors |
| Engine (`SIGNPORT_REQUIRE_OPENSSL=1`, `SIGNPORT_REQUIRE_LEGACY_ENGINE=1`) | 957 passed, 0 skipped |
| Protocol | 279 passed |
| Mutations E7B2 (M-B01..M-B13 except M-B03, X01..X12) | 25/25 detected (5 after adding targeted tests). M-B03 (OID 1.2 for 1.3) is a registry duplicate refused at import (`check_registry`) and pinned by `test_official_registry_generates_adrb_1_3_only` |
| Earlier batteries re-run on E7b.2 | E7B1 73/75 (P78, P79 equivalent); E6a 39/39; E6r 12/12; E3–E4 subset 14/14 after two fixes: N08 and N10 were masked because the forgery helper used pyHanko's NULL-parameter assembly (refused earlier for encoding); `forge_signed_pdf` now uses the AD-RB assembly (pyHanko's only on request), the REV-05 test uses `complete_adrb_signature`, and a unit test covers the generic path of N10 |

## Residual risks

- Interoperability of `/PBAD_PAdES` with VALIDAR and readers is unproven until E8 (Q-02); NULL-free `digestAlgorithms` acceptance likewise (Q-03).
- Coordinated rollback of data directory and configuration: undetected (ADR-0015); partially caught for preparations bound to a later LPA and for authorizations decided under a later LPA. Isolated rollback of the catalog or the checkpoint: detected (R02).
- Publication authorization (ADR-0016): operational decision only, never a timestamp or normative evidence; recovery must run within the E4 grace window.
- Every preparation and completion re-authenticates the LPA (path validation): cost not measured; reuse proposal in `P1-E7b1-review.md` R05.
- The Engine refuses every signature without a provisioned, accepted LPA: operators must update the bundle at most every 90 days.
- Hybrid-xref refusal and the CMS reservation margin mirror pyHanko's `PdfSigner`; not separately tested.

E7b security review and gate: [P1 E7b review](P1-E7b-review.md). Publication and recovery: [ADR-0016](../ADR-0016-durable-publication-authorization.md).
