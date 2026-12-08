# P1/E7b.1 — Review E7B1-R01 to E7B1-R08

Date: 02/12/2026. Branch `feat/engine-icp-brasil`, reviewed checkpoint `9e616809e0ec63cb80f4b0653d5eb12bd2841833` (handoff: `docs/plans/P1-E7-development-handoff.md` §6–§7). Synthetic PKI, policies and LPAs only. P0 contracts, OpenAPI, schemas, `uv.lock` and `pyproject.toml` are unchanged; no dependency was added. AD-RB generation stays disabled in this stage (E7b.2 enables it).

Labels: **[N]** normative (official document, version, item); **[I]** technical interpretation of a normative text; **[D]** internal SignPort decision. Nothing below is a claim of ICP-Brasil conformance or ITI approval.

## Verdicts

| Item | Verdict |
|---|---|
| R01 — LPA monotonicity | **Gap confirmed, fixed.** `nextUpdate` alone decided the order. A later `nextUpdate` is now accepted only when coherent with the accepted LPA (no revocation undone or re-dated; signingTime not earlier); dates must be coherent with the 90-day cycle |
| R02 — authenticated catalog | **Gap confirmed, fixed.** The LPA state was a separate HMAC'd row: removing it reset the history (next acceptance was `FIRST`), and an earlier authenticated row was accepted. The state now lives inside the key catalog (format 3) |
| R03 — previous Engine | **Gap confirmed, fixed.** The checkpoint left the E6 Engine able to open the database, prepare generic signatures labelled `icpbr-pades-rb` and finish legacy preparations. Catalog format 3 (new label, generation + 1) excludes it, at start-up and in running processes |
| R04 — ITI identity | **Gap confirmed, fixed.** `expected_cnpj` and `anchors` were public parameters with defaults. They are now build constants (`basis.py`), read at call time, never parameters or configuration. EKU and CA rules made explicit with distinct codes |
| R05 — current authentication | **No undue reuse (evidence).** Every use re-authenticates at the current time; no cache. Regressions added for evidence expiring before `nextUpdate`, later revocation, trust-store change, signer expiry |
| R06 — unknown policies | **Behaviour confirmed, codes and evidence added.** Unknown entries are parsed strictly and ignored; a synthetic future policy does not interfere. Known-entry defects, duplicates and malformed structures are distinguished |
| R07 — v1 states | **Existing controls confirmed; activation requirements delivered in E7b.2.** v1 CONFLICT once generation is enabled, no adoption by recovery, consultation, cancellation and completed artifacts are covered. Refusing new `icpbr-pades-rb` preparations without AD-RB cannot exist while generation is disabled (it would disable the Engine): it is part of E7b.2, which removes the generic path from the service. The E7b.1 commits are not a releasable state on their own |
| R08 — state v2 | **Confirmed, two gaps closed.** All identity members are compared with the registry; the expected attribute is rebuilt from the registry. Added: every member divergence, a real-instant check of `lpa_next_update`, consistent forgery of binding and attribute |

## R01 — Order of LPA snapshots

**Fields [N].** `LPAv2.asn` (ITI, hash in `sources.json`): `LPA ::= SEQUENCE { version Version DEFAULT v2(0), policyInfos SEQUENCE OF PolicyInfo, nextUpdate GeneralizedTime }`; `PolicyInfo ::= SEQUENCE { signingPeriod, revocationDate OPTIONAL, policyOID, policyURI, policyDigest }`. There is no issue date and no sequence number. The detached `.p7s` may carry the CMS `signingTime` (RFC 5652 §11.3, optional), declared by the signer and covered by the ITI signature. No other field exists and none was invented.

**Rule [D], built on [N]/[I]:**
- same LPA bytes → `SAME` (idempotent, no write);
- earlier `nextUpdate` → `ROLLBACK`; same `nextUpdate`, other bytes → `AMBIGUOUS`;
- later `nextUpdate` → `NEWER` only if **coherent** with the accepted LPA, otherwise `CONTRADICTORY` (`LPA_UPDATE_CONTRADICTS_ACCEPTED`):
  - every revocation the accepted LPA listed (any OID) stays with the same `revocationDate` when the entry is still listed; an entry may leave the list (that only makes it unusable, `NOT_LISTED`);
  - when both signatures declare `signingTime`, the new one is not earlier.
- The accepted record now stores the revocations and `signingTime` it was accepted with.
- **Date coherence** (`LPA_DATES_INCOHERENT`, part of authentication, so every use applies it): `nextUpdate` ≤ now + 90 days; with `signingTime`: not in the future, before `nextUpdate`, at most 90 days before it. Basis: DOC-ICP-15.03 v9.1 Annex 3, 4.3 (updated at most every 90 days) [N]; the bound on `nextUpdate` is our derivation [I].
- An LPA entry whose signing period ends before it starts is refused (`LPA_ENTRY_INCOHERENT`) [D].
- Ambiguity never replaces silently. A provisioned LPA that cannot be accepted keeps the context unavailable (fail-closed); there is no override in this stage (availability cost, documented).

**Tests:** `test_classify_update`, `test_lpa_dates_must_be_coherent` (6 cases), `test_signing_time_attribute_must_be_single_valued`, `test_newer_lpa_contradicting_the_accepted_one_is_refused`, `test_newer_lpa_signed_before_the_accepted_one_is_refused`, `test_acceptance_is_idempotent_after_a_crash_after_commit`, `test_concurrent_acceptances_are_serialized_and_monotonic` (3 threads, real file lock), `test_crash_during_update_leaves_the_previous_state`, `test_lpa_entry_with_an_incoherent_period_is_refused`, plus the existing idempotent/newer/rollback/ambiguous cases.

## R02 — The LPA state in the authenticated catalog

**Finding.** The checkpoint stored the acceptance in `engine_meta['icp_lpa_acceptance']` with its own HMAC. The key catalog did not mention it. Consequences: deleting the row made the next acceptance a `FIRST` (any authenticated LPA, older ones included); replacing it with an earlier authenticated row of the same installation passed the MAC.

**Correction.**
- Catalog **format 3** (`key-catalog\0v3\0`): the catalog document gains the member `l` (the accepted LPA record, or null). It is written by the same `_write_catalog` that authenticates the whole key history and every nonce counter, verified on every operation (`registry_state`, start-up) and carried over by every rewrite (registration, active-key change, retirement).
- `store_lpa_acceptance`: one `BEGIN IMMEDIATE` transaction under the exclusive maintenance lock; verified catalog in the current format; the process's active key must be the catalog's (`SERVICE_UNAVAILABLE` otherwise); compare-and-set on the sequence; strictly increasing `nextUpdate`; same generation (processes do not cache the normative state).
- Removed: the separate row, its HMAC label, `retag_lpa_acceptance` (the rewrap step) and the LPA entry of `key_ids_referenced`. The catalog is always authenticated by the active key.
- The pre-release row `icp_lpa_acceptance`, if present, refuses the catalog (`StateIntegrityError`): a development checkpoint state is never read and never silently dropped.
- No SQLite schema change and no migration.

**Residual risk, stated precisely.** Replaying an **earlier authenticated catalog** (one row) is a coordinated rollback of the authenticated metadata: REV-04 / D-05b, accepted, external anchoring in P1.5. It cannot make an older LPA *usable*: the provisioned bundle, pinned by configuration, is newer than the replayed record, so the context is `NOT_ACCEPTED` (or `UNAVAILABLE` for a pre-acceptance catalog) until the operator accepts the provisioned LPA again. Only a rollback of the configuration together with the data directory escapes this (ADR-0015). The test asserts the limitation explicitly.

**Tests:** `test_acceptance_state_is_part_of_the_authenticated_catalog` (edited, nulled, re-sequenced and removed member; malformed catalog; deleted catalog → "missing", never a new history), `test_prerelease_lpa_state_row_is_refused`, `test_earlier_authenticated_catalog_never_yields_an_older_usable_lpa`, `test_acceptance_state_of_another_installation_is_refused`, `test_lpa_acceptance_follows_key_rotation` (crash during the rotation, rotation, rewrap, retirement, restart, later acceptance), `test_acceptance_by_a_process_with_an_outdated_keyring_is_refused`, `test_store_compare_and_set_and_monotonicity`, `test_concurrent_update_needs_the_exclusive_lock`.

## R03 — The previous Engine cannot bypass activation

Real Engine `3b72bcb` (E6) extracted from Git and run in a subprocess on synthetic PKI (`tests/integration/test_e7b1_legacy_states.py`):

| Scenario | Result |
|---|---|
| E6 process started **before** the current Engine opens the directory, then: prepare, complete a pending preparation, cancel, rewrap, restart | every call refused (`INTERNAL_ERROR`/`SERVICE_UNAVAILABLE`; restart `StateIntegrityError`); the pending preparation stays `prepared` |
| E6 Engine starting on an upgraded directory | refused (`StateIntegrityError`, unknown catalog format) |
| E6 `decode_state` on a v2 state | refused (`StateIntegrityError`, unexpected schema) |
| States written by E6 read by the current Engine | readable, immutable, cancellable; survive rewrap and cleanup (existing tests) |

The upgrade happens the first time the current Engine opens the directory (`verify_key_registry` sees format 2, `sync_key_registry` rewrites format 3 with generation + 1 under the exclusive lock, one transaction). Read-only `get` of the E6 process keeps working: it decides nothing. The guarantee "update atomic, outdated processes refused" of E5b is preserved; no structural migration was introduced.

## R04 — Identity, anchors and the role of the LPA signer

- `policies/icp_brasil/basis.py`: `OFFICIAL_BASIS = (REGISTRY, ITI_CNPJ, (ROOT_V5, ROOT_V12))`. `authenticate_lpa(bundle, *, trust, now)`, `accept_policy_bundle(store, lock, bundle, *, trust, now)` and `evaluate_policy_context(store, bundle, *, trust, now)` have no identity, anchor or registry parameter; they read `current_basis()` at call time. No module of the package reads the environment (asserted by a test). Tests replace the module attribute with `monkeypatch`; production has no equivalent mechanism.
- Official anchors (v5/v12 certificate hashes) vs. synthetic anchors (test root): separated the same way. The operator's trust store can only *contain* anchors; the allowed ones are pinned by hash.
- **Identity [N]/[I]:** CNPJ 04.039.532/0001-93 in otherName 2.16.76.1.3.3 (observed in the official signer, corroborated by the ITI page → PNCP). Formal confirmation with the ITI still recommended before E8 (plan §21.3).
- **Role (conservative policy [D] over DOC-ICP-04 v8.3 7.1.2.4 f [N], no specific norm for the LPA signer):**
  - `cA` TRUE, keyCertSign or cRLSign → `LPA_SIGNER_IS_CA`;
  - EKU absent → no refusal;
  - EKU present without clientAuth, emailProtection or anyExtendedKeyUsage → `LPA_SIGNER_EKU_INCOMPATIBLE`;
  - EKU duplicated, malformed or empty → `LPA_SIGNER_EKU_AMBIGUOUS` (read with asn1crypto, independently of `cryptography`);
  - any other malformed or duplicated extension → `LPA_SIGNER_CERTIFICATE_MALFORMED` (before, `cryptography` raised out of `authenticate_lpa`).

## R05 — Historical acceptance vs. current usability

- `LpaAcceptance` is history (the most recent LPA accepted by an explicit operation). `PolicyContext` is the decision for *now*: `evaluate_policy_context` re-runs the full authentication at the current instant on every call (signer validity, PKIX path, revocation from provisioned evidence, `nextUpdate`, date coherence). Nothing is cached, so no reuse can be permissive; nothing is downloaded.
- Process state: the context is read from storage and from the process's own provisioned bundle and trust store on every call. A process provisioned with an older or contradictory LPA gets `OUTDATED`/`NOT_ACCEPTED`. Key changes are already enforced by the catalog generation.
- **Proposal (not implemented):** if re-authentication cost ever matters, reuse within one process could be keyed by (LPA hash, signature hash, bundle manifest, trust-store manifest, accepted sequence) and expire at the earliest of `nextUpdate`, the signer's `notAfter` and the earliest `nextUpdate` of the provisioned CRLs/OCSP responses. Measured need first.
- **Tests:** `test_accepted_lpa_is_history_and_usability_is_decided_now` (CRL valid for 2 days, LPA for 60: indeterminate on day 3 with the record unchanged; revocation provisioned later without re-acceptance; trust store without the anchor), `test_signer_expiring_before_next_update_ends_the_context`, `test_every_context_evaluation_authenticates_again`.
- E7b.2 consults the context at preparation, at completion and before recovery adopts an artifact.

## R06 — Policies unknown to the registry

| Case | Behaviour |
|---|---|
| Unknown entry in an authenticated LPA | parsed with the same strictness; ignored by `check_lpa_against_registry`; authorizes nothing (`by_oid` is None) |
| Unknown policy requested by a client | refused by the service (E7b.2: `UNSUPPORTED_POLICY`) |
| Known entry with another file digest / period | whole LPA refused: `LPA_POLICY_DIGEST_MISMATCH` / `LPA_POLICY_PERIOD_MISMATCH` [D: the immutable registry and the authenticated list disagree] |
| Duplicated entry (known or unknown OID) | `LPA_DUPLICATE_POLICY` |
| Invalid structure | DER/shape errors (`malformed PolicyInfo`, …) |

Tests: `test_unknown_future_policy_in_the_lpa_does_not_interfere` (synthetic future OID with its own period and digest), `test_lpa_entry_defects_are_distinguished` (5 cases).

## R07 — v1 states

Covered now (existing and kept): v1 → `CONFLICT` without transition once generation is enabled; recovery does not adopt a v1 artifact; consultation and cancellation; artifacts completed before stay readable and unchanged; frozen attributes never regenerated (the v1 path never rebuilds attributes). E7b.2 delivers the rest atomically with the activation: `icpbr-pades-rb` = AD-RB only (no generic path in the service), explicit refusal when disabled or unavailable, and `CONFLICT` for every v1 state.

## R08 — State v2

All identity members (`policy_id` vs. column, internal id, OID, version, hash algorithm, internal hash, file hash, profile) are compared; the expected `sigPolicyId` is rebuilt from the registry entry, never from the frozen bytes. The LPA context of the binding (`lpa_sha256`, `lpa_next_update`) is recorded, not compared with the current LPA (ADR-0015 §6: a different authenticated LPA does not invalidate a preparation); `lpa_next_update` must now be a real instant. Unrelated registry changes do not invalidate a binding (existing test). Tests: `test_v2_binding_members_must_all_agree` (5), `test_v2_lpa_context_must_be_a_real_instant`, `test_expected_attribute_never_comes_from_the_frozen_bytes`.

## Mutation follow-ups

**P48 (installation id of the LPA state).** The separate row and its installation check no longer exist (R02), so P48 is **obsolete**. The equivalent question moves to the catalog's own `doc["i"]` check. Analysis over every path: the metadata subkeys are derived with HKDF salted with the installation id (`crypto/keys.py`), so a catalog copied from another installation fails the MAC before the comparison is reached, on read, update, rewrap, recovery, rotation and retirement alike; a missing or corrupted catalog fails earlier (`missing`, `malformed`). The comparison stays as defence in depth. Evidence: `test_acceptance_state_of_another_installation_is_refused` (same key, other installation).

**N21 (missing keyring keys).** **Coverage gap, not a production defect.** Evidence on the E6 baseline `3b72bcb` (real code, scenario: state sealed with k1, rotation to k2 without rewrap, k1 removed from the keyring): the unmodified Engine refuses to start ("persisted data is sealed or authenticated with keys missing from the keyring"); with the N21 mutation it starts. The production check worked; no existing test reached the state where the catalog itself verifies. The regression `test_keys_still_sealing_data_must_stay_configured_after_rotation` is kept.

## Normative decisions still open (plan §21.3, preserved)

| Item | Status |
|---|---|
| Signing period of the PA in RB without a time-stamp (Tdec/Tref vs. period) | **Open, E7c.** For generation, the policy must be `ACTIVE` in the authenticated LPA at preparation and at completion (instant of the Engine clock) [D]; `/M` never proves time; no historical conformance claim without temporal evidence; revoked policies are not presumed invalid retroactively; TSA temporal trust stays out of scope |
| ITI identity | **Open:** formal confirmation with the ITI before E8 |
| EKU of the LPA signer | **Conservative policy [D]** (R04), pending a specific norm |
| 90-day coherence bound | **New interpretation [I]**, submitted for approval |
| Monotonicity refinement (revocations, signingTime) | **New decision [D]** refining D-05b, submitted for approval (ADR-0015 not edited) |

## Gate (on the exact committed content)

| Check | Result |
|---|---|
| Ruff check / format | clean |
| Pyright strict | 0 errors |
| Engine (`SIGNPORT_REQUIRE_OPENSSL=1`, `SIGNPORT_REQUIRE_LEGACY_ENGINE=1`) | **932 passed**, 0 skipped (889 + 43 review regressions) |
| Protocol | 279 passed |
| Mutations | E7B1 72/74 applied detected (P78, P79 equivalent; P43, P46–P48 obsolete); E5a 32/32; E5b 29/29; E3–E4 subset 14/14 |
| P0 contracts, OpenAPI, schemas, `uv.lock`, `pyproject.toml` | unchanged |
| `git diff --check` | clean |

Details of tests and mutations: `P1-E7b1-policy-foundation.md`.

## Revisão posterior (E8, B-01, 08/12/2026)

A coerência de datas de R01 foi **revisada** na E8 (decisão A, aprovada pelo mantenedor). O texto acima fica como registro da decisão original.

- **Removida** a condição `signingTime` no máximo 90 dias antes do `nextUpdate`. A LPA oficial vigente foi assinada em 15/09/2026, para o ciclo publicado de 03/10/2026 a 01/01/2027: 108 dias entre `signingTime` e `nextUpdate`. Por isso era recusada.
- **Base [N]:** DOC-ICP-15.03 v9.1, Anexo 3, §4.3. O texto limita o prazo de atualização a 90 dias e não mede o ciclo pelo `signingTime`. A assinatura e o início do ciclo são eventos distintos.
- **Mantidas:**
  - `nextUpdate` ≤ agora + 90 dias, como limite conservador interno [D];
  - `signingTime` não futuro e anterior ao `nextUpdate`;
  - todos os demais controles.
- **Testes e mutações:** ver `docs/plans/P1-E8-real-certificate-interoperability.md` §6. A mutação P69 foi aposentada; a P69R reintroduz a condição e é detectada.
