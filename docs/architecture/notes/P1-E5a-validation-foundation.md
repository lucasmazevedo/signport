# P1/E5a — Offline validation foundation: implementation notes

Date: 30/11/2026 (revised after the E5a review of the same day). Branch `feat/engine-validation`. Plan: `docs/plans/P1-E5-E6-validation-incremental-signatures.md` (§17 decisions D1–D14).

Scope and constraints:
- synthetic PKI and documents only; no network access; no P0 contract change;
- `uv.lock` and `pyproject.toml` are unchanged;
- pyhanko-certvalidator remains the authority. The SignPort layer only classifies and downgrades: it is not a PKIX validator and does not replace the library.

## Modules (`apps/engine/src/signport_engine/validation`)
| Module | Role |
|---|---|
| `trust.py` | `TrustStore` (immutable, never empty), `load_trust_bundle()`, `load_trust_store_from_env()`. The manifest SHA-256 is pinned in configuration (`ENGINE_TRUST_BUNDLE_DIR` + `ENGINE_TRUST_BUNDLE_SHA256`) |
| `policy.py` | `STRICT_REVOCATION`; `ValidationProfile` with the **synthetic E5a profile** (`SYNTHETIC_PROFILE`); `RevocationEvidence` (supplied DER: bounded and fully parsed) |
| `context.py` | `build_validation_context()`: the **only** place that creates a `ValidationContext` |
| `evidence.py` | `classify_path()`: complementary classification of CRL/OCSP evidence per certificate |
| `certificate.py` | `assess_certificate()`: chain, validity period, revocation and key usage; `combine_revocation()` |
| `signatures.py` | `assess_pdf_signatures()`: E5a subset (integrity plus certificate dimensions) |
| `checks.py` | Internal `Check`/`Decision` (P0 values), `decide()`, codes |

## Trust store (confirmed by tests)
- **Root signature:** every root is verified against its own key (`verify_directly_issued_by(self)`). A self-issued root signed by another key is refused (`test_self_issued_but_not_self_signed_root_is_refused`).
- **Path traversal:** file names must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.der$` (no `/`, no `..`). Symlinks and files not listed in the manifest are refused.
- **Duplicates:** a certificate listed twice, a duplicate file name and duplicate JSON keys are all refused explicitly.
- **Authenticated bytes = loaded bytes:**
  - each file is read once, without following symlinks and with a size limit;
  - the same bytes are hashed against the manifest, parsed (canonical DER required) and kept (`test_loaded_anchor_bytes_are_exactly_the_authenticated_bytes`);
  - the manifest is hashed on exactly the bytes that are parsed.
- **No fallback:** the factory always passes `trust_roots`. The `no_network` guard makes certvalidator's `_system_trust_roots` (oscrypto), `certifi.where` and `certifi.contents` raise and records any call; mutations N45 and N46 are detected.
- **Initial-profile decision, not a universal PKIX rule:** only self-signed CA roots with `keyCertSign` are accepted as anchors.

## ValidationContext configuration
- Passed:
  - `trust_roots` from the trust store;
  - `other_certs` (intermediates from the CMS or the request; never anchors);
  - `crls` and `ocsps` as lists, possibly empty;
  - an explicit, timezone-aware `moment` (never the declared signing time);
  - `allow_fetching=False`;
  - `revinfo_policy=STRICT_REVOCATION`.
- Never passed: `extra_trust_roots`, `revocation_mode`, `fetcher_backend`, `fetchers`.
- Two AST tests enforce this:
  - `ValidationContext(` is called only in the factory, with exactly the arguments above;
  - `src` contains none of `revocation_mode`, `extra_trust_roots`, `fetcher_backend`, `_system_trust_roots`, `certifi`, `CHECK_IF_DECLARED`, `NO_CHECK`, `requests`.

## Revocation policy
- `CertRevTrustPolicy(RevocationCheckingPolicy(ee_certificate_rule=CRL_OR_OCSP_REQUIRED, intermediate_ca_cert_rule=CRL_OR_OCSP_REQUIRED))`.
- Revocation information is required for the end entity and every intermediate; the anchor is not checked.

## Temporal decisions (approved 30/11/2026)
1. **The reference is `revocationDate`.** A certificate is revoked at `t` iff `revocationDate ≤ t`.
   - `invalidityDate` is kept only as a diagnostic (`invalidity-date-precedes-revocation`, `invalidity-date-before-instant`); it never moves the formal revocation date.
   - Normative rules are E7.
2. **Permanent revocation** (any reason except `certificateHold`) is proven by an evidence item that meets all of these:
   - its signature is valid;
   - its issuer is authorised (CRL from C's issuer; OCSP from the issuer or an authorised delegated responder);
   - it matches the certificate and its scope;
   - every relevant extension is supported;
   - its dates are coherent;
   - `revocationDate ≤ t`.

   This holds **even when the item is stale or was issued after `t`**:
   - a stale CRL cannot prove the *absence* of revocation, but it is negative evidence of a permanent revocation;
   - a later item gives retrospective information about revocation; it does not prove when the signature was produced.

   **This is not PAdES-LT/LTA historic validation.**
3. **Suspension (`certificateHold`) is not permanent.**
   - It yields `SUSPENDED` (failed `CERTIFICATE_ON_HOLD`) only when the item is applicable at `t`.
   - An old or out-of-window hold is `NOT_CURRENT` and never invalidates a certificate indefinitely.
   - An applicable hold against an applicable "good" from another source is a `CONFLICT` (indeterminate), which is distinct from a proven permanent revocation.
4. **Currency is distinct from authenticity.** An authentic item that is not applicable at `t` (stale, issued after `t`, no `nextUpdate`, or OCSP `producedAt > t`) is `NOT_CURRENT` (`REVOCATION_EVIDENCE_NOT_CURRENT`). An item that is not authentic, not authorised, out of scope, unsupported or incoherent is `INVALID` (`REVOCATION_EVIDENCE_INVALID`). Neither ever proves revocation.
5. **Validity period** is evaluated at the relevant instant (D3). Historic evaluation uses only evidence explicitly supplied and applicable to that instant (D11).

## Definitive classification table
Applied per evidence item, for certificate `C` issued by `I`, at instant `t`:

| # | Condition (evaluated in order) | Result |
|---|---|---|
| 1 | CRL from another issuer, IDP not covering C (user/CA-only, other distribution point); OCSP whose CertID (issuer name hash, **issuer key hash**, serial) does not match C/I | not relevant |
| 2 | CRL: signature not from I, weak hash, unknown critical extension, delta CRL, indirect or reason-partitioned IDP | INVALID |
| 3 | OCSP: any critical response or single-response extension | INVALID |
| 4 | OCSP responder neither I nor an authorised delegated responder: named by ResponderID (by name or key hash), included in the response, directly issued by I, EKU `id-kp-OCSPSigning`, valid at t, and, without `id-pkix-ocsp-nocheck`, shown not revoked by an authentic CRL from I (**CRLs only: no OCSP recursion**) | INVALID |
| 5 | OCSP signature not verifiable with the responder key, or weak hash | INVALID |
| 6 | Incoherent dates: CRL `nextUpdate ≤ thisUpdate`, entry `revocationDate > thisUpdate`; OCSP `nextUpdate < thisUpdate`, `producedAt < thisUpdate`, revocation time after `thisUpdate` | INVALID |
| 7 | CRL entry with an unknown critical entry extension, or `removeFromCRL` in a base CRL | INVALID |
| 8 | Revocation (not hold) with `revocationDate ≤ t` | **REVOKED** (current or not) |
| 9 | `certificateHold` with `revocationDate ≤ t`, item applicable at t | **SUSPENDED** |
| 10 | `certificateHold` with `revocationDate ≤ t`, item not applicable at t | NOT_CURRENT |
| 11 | Not revoked at t (not listed, or `revocationDate > t`), item applicable at t | GOOD |
| 12 | Not revoked at t, item not applicable at t (stale / issued after t / no `nextUpdate` / `producedAt > t`) | NOT_CURRENT |
| 13 | OCSP `unknown`, applicable at t | UNKNOWN |

Per certificate:
- REVOKED wins over everything: an authentic permanent revocation prevails over a conflicting "good", for CRL and OCSP alike;
- SUSPENDED together with GOOD gives CONFLICT;
- otherwise the first match wins in this order: SUSPENDED > GOOD > UNKNOWN > INVALID > NOT_CURRENT;
- no relevant item gives UNAVAILABLE.

For the whole path, the first match wins in this order: REVOKED > SUSPENDED > CONFLICT > INVALID > NOT_CURRENT > UNKNOWN > UNAVAILABLE > GOOD.

### Combination with the library (`revocation` check)
| Library \ evidence | REVOKED | SUSPENDED | CONFLICT | GOOD | UNKNOWN | INVALID | NOT_CURRENT | UNAVAILABLE |
|---|---|---|---|---|---|---|---|---|
| OK (or only the usage check failed) | failed `REVOKED` | failed `CERTIFICATE_ON_HOLD` | ind. `REVOCATION_EVIDENCE_CONFLICT` | **passed** | ind. `REVOCATION_STATUS_UNKNOWN` | ind. `REVOCATION_EVIDENCE_INVALID` | ind. `REVOCATION_EVIDENCE_NOT_CURRENT` | ind. `REVOCATION_SOURCE_UNAVAILABLE` |
| RevokedError | failed `REVOKED` | failed `CERTIFICATE_ON_HOLD` | failed `REVOCATION_REJECTED_BY_LIBRARY` | failed `…_REJECTED_BY_LIBRARY` | failed `…_REJECTED_BY_LIBRARY` | failed `…_REJECTED_BY_LIBRARY` | failed `…_REJECTED_BY_LIBRARY` | failed `…_REJECTED_BY_LIBRARY` |
| Insufficient/Stale revinfo | failed `REVOKED` | failed `CERTIFICATE_ON_HOLD` | ind. `…_CONFLICT` | ind. `REVOCATION_CHECK_FAILED` | ind. `…_STATUS_UNKNOWN` | ind. `…_EVIDENCE_INVALID` | ind. `…_NOT_CURRENT` | ind. `…_SOURCE_UNAVAILABLE` |
| Other path failure | failed `REVOKED` | failed `CERTIFICATE_ON_HOLD` | ind. `…_CONFLICT` | ind. `REVOCATION_NOT_EVALUATED` | as above | as above | as above | as above |

A library rejection is never promoted: failed stays failed. But it is reported as a **proven** revocation (`REVOKED`) or suspension (`CERTIFICATE_ON_HOLD`) only when an evidence item proves it. If certvalidator says "revoked" while the classification finds the evidence invalid, incoherent, conflicting, not current or unavailable, the code is `REVOCATION_REJECTED_BY_LIBRARY` (tests `test_incoherent_crl_never_promotes_a_library_revocation` and `…_ocsp_…`; mutation N74).

The distinct outcomes are:

| Outcome | Revocation check |
|---|---|
| Proven permanent revocation | failed `REVOKED` |
| Proven suspension | failed `CERTIFICATE_ON_HOLD` |
| Invalid evidence | indeterminate `REVOCATION_EVIDENCE_INVALID` |
| Evidence not current | indeterminate `REVOCATION_EVIDENCE_NOT_CURRENT` |
| Conflicting evidence | indeterminate `REVOCATION_EVIDENCE_CONFLICT` |
| Unavailable evidence | indeterminate `REVOCATION_SOURCE_UNAVAILABLE` |
| Other conclusive library rejection | failed `REVOCATION_REJECTED_BY_LIBRARY` |

**`nocheck`:** `id-pkix-ocsp-nocheck` only waives the delegated responder's own revocation check. Authorisation (directly issued by I), signature, validity and EKU are always enforced (`test_nocheck_only_waives_the_responder_revocation_check`).

### Other dimensions
| Dimension | Status | Codes |
|---|---|---|
| `chain` | passed only when the library validated the path | indeterminate `CHAIN_NOT_FOUND` / `CHAIN_NOT_EVALUATED`; failed `CHAIN_INVALID` / `WEAK_ALGORITHM` / `WEAK_KEY` |
| `validity_period` | own check over the path at t, plus the library's verdict | failed `CERT_EXPIRED` / `CERT_NOT_YET_VALID` |
| `key_usage` | own check plus the library's usage check, **synthetic E5a profile** (`digitalSignature` AND `nonRepudiation`; `keyCertSign`/`cRLSign` forbidden; RSA ≥ 2048). These are **not** definitive ICP-Brasil rules; the normative profile is E7 | failed `KEY_USAGE_INVALID` / `KEY_USAGE_FORBIDDEN` / `EXTENDED_KEY_USAGE_INVALID` |

Decision: any `failed` → `invalid`; else any `indeterminate` → `indeterminate`; else `valid`.

Final guards: never `valid` if the library did not fully validate, or (for PDFs) if pyHanko does not trust the signature.

## Requirements → tests
Requirements already covered before this revision are marked "(existing)".

**Temporal**

| Requirement | Tests |
|---|---|
| Permanent revocation in a stale CRL | `test_stale_crl_listing_a_permanent_revocation_still_proves_it` (existing) |
| Permanent revocation in a CRL issued after t | `test_permanent_revocation_in_a_crl_issued_after_the_instant` |
| Revocation after t | `test_revocation_after_the_instant_does_not_revoke_at_the_instant` |
| Old hold vs current good | `test_old_hold_does_not_outweigh_current_good_evidence` (also: an old hold alone is never REVOKED) |
| Incoherent dates | `test_invalid_crl_…[next_update_before_this_update]`, `test_incoherent_crl_…`, `test_invalid_ocsp_…[produced_before_this_update]`, `test_incoherent_ocsp_…` |
| `invalidityDate` before `revocationDate` | `test_invalidity_date_is_diagnostic_only` |
| Currency ≠ authenticity | `test_authentic_but_not_current_evidence_is_distinguished` (stale, issued after t, OCSP without `nextUpdate`) |
| Historic evaluation | `test_validity_at_a_historic_instant_uses_evidence_applicable_then` (existing; code now `…_NOT_CURRENT`) |

**Conflicts and suspension**

| Requirement | Tests |
|---|---|
| Permanent revocation beats "good" | `test_valid_crl_revocation_is_not_hidden_by_a_valid_ocsp_good` (existing) |
| Hold vs good | `test_applicable_hold_versus_good_is_a_conflict_not_a_proven_revocation` |
| Applicable hold | `test_revoked_end_entity[certificate_hold]` and `test_ocsp_revoked[revoked_hold]` → `CERTIFICATE_ON_HOLD` |
| Invalid never proves revocation | `test_invalid_crl_is_evidence_invalid_never_revoked` (the invalid CRLs list the certificate); unit `test_revocation_combination_never_promotes` |

**OCSP**

| Requirement | Tests |
|---|---|
| CertID / matching issuer | `test_ocsp_for_another_certificate_or_issuer_is_not_relevant` (other serial; CertID built from another issuer) |
| ResponderID | key hash (all other OCSP tests); by name: `test_ocsp_responder_identified_by_name` |
| Delegated authorisation | `test_ocsp_from_an_authorised_delegated_responder` (existing); `test_invalid_ocsp_…[unauthorised, signed_by_root]` |
| EKU | `[no_eku, wrong_eku]` |
| Responder validity | `[responder_expired]` |
| Signature | `[bad_signature]` |
| `producedAt` / `thisUpdate` / `nextUpdate` | `[produced_before_this_update]`, `test_authentic_but_not_current…[no_next_update_ocsp]` (stale is in the same test) |
| Critical extensions | `[critical_extension]` |
| Responder revocation, no recursion | `[responder_without_nocheck_and_no_crl]`, `test_ocsp_from_a_revoked_delegated_responder_is_rejected`, `test_delegated_responder_without_nocheck_shown_not_revoked_by_a_crl` |
| OCSP for a certificate without AIA | `test_ocsp_good_for_a_certificate_without_ocsp_responder_is_not_valid` (existing). No own OCSP validator was written to work around it |

**Trust store**

| Requirement | Tests |
|---|---|
| Root self-signature | `test_self_issued_but_not_self_signed_root_is_refused` |
| Path traversal | `test_malformed_manifests_are_refused[../root-1.der]` (existing) |
| Duplicates | `test_duplicates_unlisted_files_and_symlinks_are_refused`, `test_duplicate_json_keys_are_refused` (existing) |
| Loaded bytes = authenticated bytes | `test_loaded_anchor_bytes_are_exactly_the_authenticated_bytes` |
| No fallback | `no_network` guard (now also `certifi`) in every validation test; AST tests (existing) |

## E2 critical risk — resolved on the production path
- `test_legacy_hard_fail_mode_skips_crls_without_distribution_points` (E2) is unchanged.
- `test_revoked_signer_without_crl_dp_is_rejected_by_the_production_path` and `test_pdf_production_path_rejects_revoked_signer_without_crl_dp` → `revocation=failed/REVOKED`, decision `invalid`.
- Mutation N43 is detected.

## No network access
- **Guard:** every validation test module uses the `no_network` fixture. It makes the following raise, and records any attempt:
  - `socket.connect`, `connect_ex`, `create_connection` and `getaddrinfo`;
  - certvalidator's `_default_fetcher_backend` and `_system_trust_roots`;
  - `certifi.where` and `certifi.contents`.

  Zero attempts were recorded.
- **Imports:** an AST test forbids network imports in the validation package, and `requests` is not installed.
- **Mutation:** N55 (`allow_fetching=True`) is detected.

## Spike S1 — pyhanko-certvalidator 0.33.0 (observed in the installed code)
| Observation | Consequence |
|---|---|
| Strict rule: missing → `InsufficientRevinfoError`; stale → `StaleRevinfoError`; revoked → `RevokedError`; wrong signer / issued after the instant → `InsufficientRevinfoError` | "unavailable", "invalid" and "not current" are not distinguished: hence the classification |
| **`CRL_OR_OCSP_REQUIRED` stops at the first "good": a valid OCSP "good" hides a valid CRL that lists the certificate** | Permanent revocation downgrades to `REVOKED`; an applicable hold gives `CONFLICT` |
| OCSP is consulted only when the certificate declares an OCSP responder (AIA); CRLs are checked even without a CRL DP | An OCSP "good" for a certificate without AIA never makes it `valid`; a CRL must be supplied. No own OCSP validator works around it |
| The library accepts CRL entries dated after the CRL's `thisUpdate`, and OCSP responses produced after the evaluation instant | The classification marks them invalid / not current; a library *rejection* is still never promoted |
| `RevocationCheckingPolicy.essential` tests the end-entity rule twice (upstream bug) | Irrelevant with both rules `REQUIRED` |
| The constructor raises on malformed CRL/OCSP | Supplied evidence is fully parsed first; malformed → `VALIDATION_FAILED` |
| `trust_roots=None` falls back to `oscrypto.trust_list` with a `DeprecationWarning` | The factory always passes roots; the fallback raises in tests; warnings are errors |

## Limitations
- **CRL types:** only direct CRLs are supported. Delta CRLs (and therefore `removeFromCRL`, which only has meaning in a delta CRL), indirect CRLs, reason-partitioned CRLs and attribute-certificate CRLs are classified INVALID (conservative). Supporting them needs a separate decision.
- **Not historic validation:** retrospective revocation information is not PAdES-LT/LTA, and there is no proof of existence or timestamp in the P1.
- **Delegated responders:** their revocation is checked with CRLs only. A responder whose status is known only through OCSP is not authorised (no recursion).
- **Own path builder:** used only to select certificates for explanation when the library returns no path.
- **Not yet covered:** `assess_pdf_signatures` does not yet cover modifications (E6), coverage, policy or the timestamp (E5b). Trust is not wired into `open_engine` (E5b). ICP-Brasil bundles and the normative profile are E7.

## Mutation checks (E5a)
Mutations run against the validation and E2 tests; the sources were restored byte-for-byte after each one.
- **First round (N43–N63):** 15 of 21 detected at first; after the missing tests were added, 21/21.
- **This revision:**
  - N51 and N53 were retargeted to the restructured code;
  - N64–N73 cover the new controls;
  - the extended suite first left N49 surviving, because the "wrong EKU" responder also lacked `nocheck` and the new responder-revocation check masked the EKU check. The test now isolates the EKU defect.

**Final semantic check:** N74 (library-only rejection reported as `REVOKED`) was added.

**Result: 32/32 detected.**

| # | Mutation | Result |
|---|---|---|
| N43 | Revocation rule → `CHECK_IF_DECLARED` | Detected |
| N44 | Intermediates `NO_CHECK` | Detected |
| N45 | `trust_roots` omitted (system fallback) | Detected |
| N46 | `extra_trust_roots` instead of `trust_roots` | Detected |
| N47 | Non-good evidence treated as passed | Detected |
| N48 | CRL signature not verified | Detected |
| N49 | OCSP delegated responder EKU not checked | Detected |
| N50 | `nextUpdate` (staleness) ignored | Detected |
| N51 | Applicable hold read as good | Detected |
| N52 | Indeterminate decided as valid | Detected |
| N53 | Evidence REVOKED does not downgrade library OK | Detected |
| N54 | Invalid evidence read as revocation | Detected |
| N55 | `allow_fetching=True` | Detected |
| N56 | Strict revocation policy not passed | Detected |
| N57 | Trust root self-issuance not required | Detected |
| N58 | Manifest hash not compared | Detected |
| N59 | OCSP responder signature not verified | Detected |
| N60 | Never-promote guard removed (certificate) | Detected |
| N61 | pyHanko trust cross-check removed | Detected |
| N62 | Library key-usage failure ignored | Detected |
| N63 | PDF integrity not checked | Detected |
| N64 | Hold treated as permanent revocation | Detected |
| N65 | Permanent revocation requires currency | Detected |
| N66 | Hold-vs-good conflict rule removed | Detected |
| N67 | CRL date coherence not checked | Detected |
| N68 | OCSP critical extensions ignored | Detected |
| N69 | Delegated responder revocation not checked | Detected |
| N70 | `invalidityDate` diagnostics dropped | Detected |
| N71 | Not-current read as invalid | Detected |
| N72 | Delegated responder validity not checked | Detected |
| N73 | OCSP CertID issuer key hash ignored | Detected |
| N74 | Library-only rejection reported as proven revocation | Detected |
