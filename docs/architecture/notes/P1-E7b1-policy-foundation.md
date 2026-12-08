# P1/E7b.1 — ICP-Brasil policy foundation

Date: 02/12/2026. Branch `feat/engine-icp-brasil`, on top of `3c21626` (E7a decisions, ADR-0015). First committed as a development checkpoint (`9e61680`); the review E7B1-R01..R08 and the P48/N21 follow-ups were then resolved (`P1-E7b1-review.md`), with local commits. This note is not an approval of E7b.1, which still awaits the maintainer's review.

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
| `basis.py` | The normative basis of the build (E7B1-R04): registry, ITI CNPJ 04039532000193, anchors v5/v12. Read at call time by every normative decision; never a parameter or configuration; tests replace it with `monkeypatch` only |
| `lpa.py` | Authentication in seven conditions (ADR-0015) plus date coherence. Detached CMS over the exact bytes; CNPJ in otherName 2.16.76.1.3.3 from the basis (Subject/OU never used); legal person (2.16.76.1.3.4); A1–A4 signature certificate policy; digitalSignature; not a CA; EKU absent, or present and including clientAuth/emailProtection/any (ambiguous EKU refused); malformed extensions refused. Then `nextUpdate` without tolerance, the 90-day coherence of `nextUpdate` and of the optional `signingTime`, and the E5 path validation (`assess_certificate`) restricted to the basis anchors, with strict revocation from provisioned evidence and `fetchers=None` |
| `acceptance.py` | `LpaAcceptance` record (dependency-free, used by persistence): history, never current usability; carries the accepted revocations and `signingTime` |
| `state.py` | `policy_status` (not listed / not yet valid / active / expired / revoked). `classify_update` (first / same / newer / rollback / ambiguous / contradictory). `accept_policy_bundle` (exclusive lock, authentication, coherence with the accepted LPA, CAS). `evaluate_policy_context` (re-authentication at the current time on every call; unavailable / not accepted / outdated / not authenticated / available). `generation_refusal` and `completion_refusal` |
| `binding.py` | `check_state_policy` for completion and recovery. v1: CONFLICT only when generation of that contract id is enabled. v2: record = binding, registry identity, profile, byte-identical `sigPolicyId` recomputed from the registry, compatible profile, generation enabled. `binding_for` produces v2 bindings (E7b.2) |

## Persistence and rollback (D-05b, E7B1-R02/R03)

> **Updated by E7B2-R02 (06/12/2026, ADR-0015 amendment).** The catalog is now **format 4**, always accompanied by the authenticated normative checkpoint `engine_meta['normative_checkpoint']`, written in the same transaction. The isolated restore of an earlier authenticated catalog, accepted below as a limitation of format 3, is now refused. The format-3 text below records the E7b.1 state. Current rules: ADR-0015 item 5 and `P1-E7b-review.md`.

- **Storage.** The accepted LPA is the member `l` of the authenticated key catalog, **format 3** (`engine_meta['key_catalog']`, label `key-catalog\0v3\0`, MAC with the metadata subkey of the active key, installation-bound). Removing, editing or replacing it in isolation fails closed; it is never reset silently. There is **no SQLite schema change and no migration**.
- **Upgrade.** The first open by this Engine rewrites the catalog in format 3 with generation + 1 under the exclusive lock (one transaction). Every earlier Engine (E3–E6) then refuses the directory, at start-up and in processes already running.
- **Writes.** `store_lpa_acceptance` runs in one `BEGIN IMMEDIATE` transaction under the exclusive maintenance lock: verified catalog, same active key as the process, compare-and-set on the sequence, strictly increasing `nextUpdate`, same generation.
- **Key rotation.** Every catalog rewrite (registration, active-key change, retirement) carries the LPA record; nothing to re-tag at rewrap.
- **Pre-release state.** The checkpoint's separate row `icp_lpa_acceptance` is refused if present.
- **Residual risk (E7b.1).** Replaying an earlier authenticated catalog was treated as a coordinated rollback (REV-02/REV-04); it could not make an older LPA usable while the provisioned bundle was newer. Since E7B2-R02 it is refused; only a restore of the catalog **and** the checkpoint (or of the whole data directory, with or without the provisioned bundle) remains undetected (external anchoring in P1.5).

## Preparation state v2

- **Schema.** `signport-engine/preparation-state/v2` = v1 members plus `policy_id`, `policy_internal_id`, `policy_oid`, `policy_version`, `policy_hash_algorithm`, `policy_hash_hex`, `policy_file_sha256`, `generation_profile`, `policy_registry_sha256`, `lpa_sha256` and `lpa_next_update`.
- **Strictness.** Member sets are exact; values are validated by pattern on encode and decode; `lpa_next_update` must be a real instant.
- **Versioning rules.** v1 is never reinterpreted as v2, unknown versions are refused, and missing members are never filled in.
- **What does not change.** AEAD, AAD and the row MAC are unchanged. `decode_state` keeps its signature for both versions.
- **Producer.** E7b.1 still writes v1; v2 is produced only by AD-RB generation in E7b.2.

## Completion and recovery (`service._load_prepared`)

- **Shared path.** `check_state_policy(record.policy, decoded)` runs after the pyHanko compatibility check, both on completion and before recovery adopts an artifact. Recovery treats the refusal like any other failed re-verification: the artifact is not adopted and nothing is destroyed.
- **This build.** v1 states keep the E6 behaviour: the label has no normative content (F-01, documented), and enabling generation turns them into CONFLICT. v2 states are refused with CONFLICT because generation is not enabled.
- **Pending for E7b.2:** consult the runtime context (`completion_refusal`) at completion and recovery, write v2 at preparation, enable generation, remove the generic path from the service.

## Tests

- `tests/integration/test_e7b1_policy_foundation.py` (136 after the review):
  - registry invariants and the cross-check of `expected_policy_attribute` with pyHanko's provider;
  - PA/LPA parsing, strict DER, internal versus file hash, the trailing-space defect (Nota Técnica 16/2025), ambiguity, incoherent entry periods, unknown future policies, distinguished entry defects;
  - bundle provisioning;
  - LPA authentication (content, signature, identity, OU not used, legal person, CA refused, EKU compatible/incompatible/ambiguous, malformed extensions, untrusted embedded chain, anchor outside the basis, revoked, missing evidence, expired signer, expired LPA, `nextUpdate` boundary, date coherence, `signingTime`), identity and anchors never parameters or configuration;
  - acceptance (first, idempotent, newer, rollback, ambiguous, contradictory, unauthenticated, catalog tampering/removal/replay, other installation, CAS, monotonic storage, exclusive lock, concurrency, crash before and after commit, key rotation with crash, retirement, restart, outdated keyring);
  - context (unavailable, not accepted, outdated / stale process, expired, evidence expiring before `nextUpdate`, revocation learnt later, trust-store change, signer expiry, no reuse);
  - policy status and gates;
  - state v1/v2 strictness and every binding member;
  - service completion, refusal without transition, cancellation, recovery not adopting;
  - no network.
- `tests/integration/test_e7b1_legacy_states.py` (7): states produced by the previous Engine (`3b72bcb`, run in a subprocess on synthetic PKI) stay readable and immutable, complete while generation is disabled and are refused with CONFLICT once it is enabled; they survive rewrap and cleanup and stay cancellable. The previous Engine, running before the upgrade or started after it, is refused for every operation that decides anything, and never reads a v2 state.
- Totals at the E7b.1 gate: Engine **932 passed, 0 skipped** (`SIGNPORT_REQUIRE_OPENSSL=1`, `SIGNPORT_REQUIRE_LEGACY_ENGINE=1`); Protocol 279; Ruff, format and Pyright strict clean.

## Interpretations and open points

- The EKU rule for the LPA signer and the ITI CNPJ pinning are interpretations pending the confirmations listed in plan §21.3 (see `P1-E7b1-review.md`).
- The 90-day date coherence and the coherence-based monotonicity are new interpretation/decision submitted for approval. (Revised in E8, B-01: the signingTime-to-nextUpdate bound was removed; see `P1-E7b1-review.md`, last section.)
- Only the anchors v5/v12 are allowed for the LPA signer.
- There is no Engine configuration wiring yet (settings for the bundle directory/hash). E7b.2 wires provisioning into the services; E7b.1 provides the operations and checks.

## Mutations (isolated worktrees, one battery per worktree)

| Battery | Detected | Equivalent | Obsolete | Not detected |
|---|---|---|---|---|
| E7B1 (P01–P79) | 72/74 applied | P78 (LPA member of the catalog not validated: covered by the catalog MAC, whose only writer is `_write_catalog`); P79 (format 3 under the v2 label: earlier Engines refuse the unknown format number before choosing a label) | P43, P46, P47, P48 (separate LPA row removed by the review) | 0 |
| E5a (certificate validation, reused by LPA authentication) | 32/32 | — | — | 0 |
| E5b (reports, rewrap, catalog, migration) | 29/29 | — | — | 0 |
| E3–E4 subset (N08–N11, N14, N15, N18, N21, N29–N33, N35) | 14/14 | — | — | 0 |

Notes:
- **P32, P42 (checkpoint).** Detected after adding a test and re-anchoring.
- **Re-anchored in the review:** P14, P28, P29, P37, P49 (changed code), B10 (E5b: the catalog-label line now has format 3; the E5b battery now also runs `test_e7b1_legacy_states.py`, which upgrades real E6 directories), N18 and N31 (E3–E4: the re-anchoring reported at the checkpoint had not been saved in the battery file).
- **N21 (E3–E4)** is a pre-existing coverage gap, not a production defect (evidence in `P1-E7b1-review.md`); detected by `test_keys_still_sealing_data_must_stay_configured_after_rotation`.

E7b security review (R01–R06, checkpoint and publication authorization): [P1 E7b review](P1-E7b-review.md).
