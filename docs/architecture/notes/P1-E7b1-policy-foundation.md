# P1/E7b.1 — ICP-Brasil policy foundation

Date: 02/12/2026. Branch `feat/engine-icp-brasil`, on top of `3c21626` (E7a decisions, ADR-0015). Committed as a **development checkpoint, still under review**: verifications E7B1-R01..R08 and the P48/N21 follow-ups are open (`docs/plans/P1-E7-development-handoff.md`). This note is not an approval of E7b.1.

Scope (plan §21.4):
- policy registry;
- operator provisioning of normative artifacts;
- strict PA/LPA parsing;
- LPA authentication and monotonic acceptance;
- normative runtime context;
- preparation state v2;
- legacy (v1) state handling.

**AD-RB generation stays disabled.** The preparation mechanism (`PdfSigner`) is unchanged. No P0 contract, schema, OpenAPI, dependency, `uv.lock` or `pyproject.toml` changed. Tests use synthetic PKI, policies and LPAs only; no official artifact is in the repository (L08).

## Modules (`src/signport_engine/policies/icp_brasil/`)

| Module | Responsibility |
|---|---|
| `registry.py` | Immutable entries for PAdES AD-RB 1.0, 1.1, 1.2 (recognized only) and 1.3 (designed for generation, `generation_enabled=False`). Holds the internal and file hash, OID, period, mandated Filter/SubFilter, profile, attributes, algorithms and anchors. Covered by `check_registry` (invariants), `registry_sha256` (canonical hash) and `expected_policy_attribute`, which computes the DER of `sigPolicyId` from the registry only, with the internal hash, SHA-256 without parameters and one `spuri` |
| `artifacts.py` | Strict DER parsing of the PA (RFC 3125) and the LPA (`LPAv2.asn`): minimal lengths, no trailing bytes, size/depth/node limits. Recomputes the internal hash (alg ‖ info). Checks PA against the registry (both hashes, OID, period, Filter/SubFilter) and LPA against the registry (file digest, period); LPA versions and duplicates are refused |
| `bundle.py` | Operator directory with a pinned manifest SHA-256. Exact keys, no unlisted files, duplicate content refused, size limits, policy files unknown to the registry refused, two files for one policy refused. Never downloads |
| `lpa.py` | Authentication in seven conditions (ADR-0015). Detached CMS over the exact bytes; CNPJ in otherName 2.16.76.1.3.3 (default ITI 04039532000193; Subject/OU never used); legal person (2.16.76.1.3.4); A1–A4 signature certificate policy; digitalSignature; EKU, when present, must allow clientAuth/emailProtection/any. Then `nextUpdate` without tolerance, and the E5 path validation (`assess_certificate`) restricted to the allowed anchors, with strict revocation from provisioned evidence and `fetchers=None` |
| `acceptance.py` | `LpaAcceptance` record (dependency-free, used by persistence) |
| `state.py` | `policy_status` (not listed / not yet valid / active / expired / revoked). `classify_update` (first / same / newer / rollback / ambiguous). `accept_policy_bundle` (exclusive lock, authentication, CAS). `evaluate_policy_context` (re-authentication at the current time; unavailable / not accepted / outdated / not authenticated / available). `generation_refusal` and `completion_refusal` |
| `binding.py` | `check_state_policy` for completion and recovery. v1: CONFLICT only when generation of that contract id is enabled. v2: record = binding, registry identity, profile, byte-identical `sigPolicyId` recomputed from the registry, compatible profile, generation enabled. `binding_for` produces v2 bindings (E7b.2) |

## Persistence and rollback (D-05b)

- **Storage.** The accepted LPA is stored in the existing `engine_meta` table under the key `icp_lpa_acceptance`. It carries an HMAC with the metadata subkey of the active key (label `icp-lpa-acceptance\0v1\0`) and is bound to the installation. There is **no SQLite schema change and no migration**; older Engines ignore the key.
- **Writes.** `store_lpa_acceptance` runs in one `BEGIN IMMEDIATE` transaction with a compare-and-set on the sequence. It enforces strictly increasing `nextUpdate`. Callers hold the exclusive maintenance lock.
- **Key rotation.** The acceptance key id is part of `key_ids_referenced`, so a key that still authenticates it cannot be retired. `rewrap()` re-tags it with the active key (content and sequence unchanged).
- **Residual risk.** A coordinated rollback of the whole data directory together with the provisioned bundle is not detected (REV-02/REV-04; external anchoring in P1.5).

## Preparation state v2

- **Schema.** `signport-engine/preparation-state/v2` = v1 members plus `policy_id`, `policy_internal_id`, `policy_oid`, `policy_version`, `policy_hash_algorithm`, `policy_hash_hex`, `policy_file_sha256`, `generation_profile`, `policy_registry_sha256`, `lpa_sha256` and `lpa_next_update`.
- **Strictness.** Member sets are exact; values are validated by pattern on encode and decode.
- **Versioning rules.** v1 is never reinterpreted as v2, unknown versions are refused, and missing members are never filled in.
- **What does not change.** AEAD, AAD and the row MAC are unchanged. `decode_state` keeps its signature for both versions.
- **Producer.** E7b.1 still writes v1; v2 is produced only by AD-RB generation in E7b.2.

## Completion and recovery (`service._load_prepared`)

- **Shared path.** `check_state_policy(record.policy, decoded)` runs after the pyHanko compatibility check, both on completion and before recovery adopts an artifact. Recovery treats the refusal like any other failed re-verification: the artifact is not adopted and nothing is destroyed.
- **This build.** v1 states keep the E6 behaviour: the label has no normative content (F-01, documented), and enabling generation turns them into CONFLICT. v2 states are refused with CONFLICT because generation is not enabled.
- **Pending for E7b.2:** consult the runtime context (`completion_refusal`) at completion, write v2 at preparation, enable generation.

## Tests

- `tests/integration/test_e7b1_policy_foundation.py` (93):
  - registry invariants and the cross-check of `expected_policy_attribute` with pyHanko's provider;
  - PA/LPA parsing, strict DER, internal versus file hash, the trailing-space defect (Nota Técnica 16/2025), ambiguity;
  - bundle provisioning;
  - LPA authentication (content, signature, identity, OU not used, legal person, role, EKU, untrusted embedded chain, anchor outside the profile, revoked, missing evidence, expired signer, expired LPA, `nextUpdate` boundary);
  - acceptance (first, idempotent, newer, rollback, ambiguous, unauthenticated, MAC tampering, CAS, monotonic storage, exclusive lock, crash before commit, key rotation and retirement);
  - context (unavailable, not accepted, outdated / stale process, expired);
  - policy status and gates;
  - state v1/v2 strictness and binding violations;
  - service completion, refusal without transition, cancellation, recovery not adopting;
  - no network.
- `tests/integration/test_e7b1_legacy_states.py` (4): states produced by the previous Engine (`3b72bcb`, run in a subprocess on synthetic PKI) stay readable and immutable. They complete while generation is disabled and are refused with CONFLICT, without transition, once it is enabled. They survive rewrap and cleanup and stay cancellable.

## Interpretations and open points

- The EKU rule for the LPA signer and the ITI CNPJ pinning are interpretations pending the confirmations listed in plan §21.3.
- Only the anchors v5/v12 are allowed for the LPA signer.
- There is no Engine configuration wiring yet (settings for the bundle directory/hash). E7b.2 wires provisioning into the services; E7b.1 provides the operations and checks.

## Mutations (isolated worktrees, one battery per worktree)

| Battery | Detected | Equivalent | Not detected |
|---|---|---|---|
| E7B1 (new, P01–P58) | 57/58 | P48 (installation id check: a copied state already fails the installation-bound MAC, REV-02) | 0 |
| E5a (certificate validation, reused by LPA authentication) | 32/32 | — | 0 |
| E5b (reports, rewrap, catalog, migration) | 29/29 | — | 0 |
| E3–E4 subset (recovery, catalog, rewrap, retirement, state decoding: N08–N11, N14, N15, N18, N21, N29–N33, N35) | 14/14 | — | 0 |

Notes:
- **P32, P42 (E7b.1).** P32 (a second, different certificate matching the signer identifier) and P42 (completion ignoring revocation/expiry; first anchor ambiguous) were detected after adding a test and re-anchoring.
- **N18 and N31 (E3–E4) needed re-anchoring:**
  - N18 because `_load_prepared` now reads `decoded.pyhanko_version`;
  - N31 because its anchor had been stale since E5b changed the catalog labels.
- **N21 (E3–E4) was a pre-existing gap**, confirmed on the E6 baseline `3b72bcb`: the catalog check masked it in the existing test. It is now detected by `test_keys_still_sealing_data_must_stay_configured_after_rotation`, a rotation without rewrap where the catalog itself verifies.
