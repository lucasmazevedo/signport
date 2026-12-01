# P1/E6b — Validating documents with several signatures

Date: 01/12/2026. Branch `feat/engine-incremental-signatures`, on top of E6a (`13663bb`, `bc3e2d2`, `2353ed7`). The plan is `docs/plans/P1-E5-E6-validation-incremental-signatures.md` §§6–7, D9, 17.2 and 18. Synthetic PKI and PDFs only, no network. The P0 contracts are unchanged.

> **Review E6-REV-01 to E6-REV-05** (after this note): see `P1-E6-review.md`. Changes:
> - a dimension that was not evaluated is `indeterminate/NOT_EVALUATED`, never `passed`;
> - limits are applied to every revision;
> - `MAX_PRIOR_SIGNATURES` bounds the signatures of a document, removed ones included;
> - MDP values, `/Lock`, FieldMDP and `/Perms` are read strictly;
> - the timeout scope is documented (E10 backlog).

## Architecture: one interpretation, two consumers
`pdf/prior_signatures.py` is the **only** place that interprets the PDF-level signature rules. It holds:
- the structure per revision;
- the cryptographic integrity;
- the restrictions resolved at each signature's revision;
- the classification of the changes after each signature;
- the signatures removed or hidden in later revisions.

`analyse_document(pdf)` returns an `Outcome` per dimension (`passed`/`failed`/`indeterminate`, a code, a safe reason) and never raises for a per-signature problem. Only document-level problems raise: a malformed PDF or form tree, limits, an unreadable signature.

| Consumer | Use |
|---|---|
| E6a — `inspect_prior_signatures` / `verify_prior_signatures` | Refuses on the first non-passed outcome (same messages as before the refactor) |
| E6b — `validation/signatures.py` | Iterates the analysis's inventory (the same `EmbeddedPdfSignature` objects, in revision order) and maps the outcomes to the report's `coverage`, `integrity` and `modifications` checks. There is no second enumeration and no matching by field name |

`test_validation_and_incremental_signing_share_one_analysis` proves that the refusal E6a raises is the same outcome E6b reports.

The concerns stay separate:

| Concern | Where |
|---|---|
| Evidence collection (online) | E5c fetchers, collection pass only, and only for signatures whose structure and integrity were not rejected |
| Cryptographic integrity | pyHanko `validate_pdf_signature` **and** the analysis's integrity; the worse of the two wins, never promoted |
| Trust (chain, validity, revocation, KU) | E5 `assess_certificate`, unchanged |
| Structure and modifications | the shared analysis, offline, run **once per validation, before any network use**, reused by both passes |

## Two phases (E5) preserved
- **Structural analysis first:** `ValidationService.validate_pdf` runs `analyse_pdf` once, offline, before the collection pass. A document rejected at document level (limits, cycles, duplicated references, malformed form tree) raises there, with **no external request** (`test_a_structurally_rejected_document_makes_no_external_request`).
- **Online collection pass:** reuses that analysis, uses the guarded fetchers, and skips signatures that are unrecognized, document timestamps, or whose structure or integrity failed, because no evidence can change their verdict (`test_a_signature_with_broken_integrity_makes_no_external_request`). Its verdicts are discarded.
- **Definitive pass:** offline, at the one instant taken after collection, over all supplied and collected evidence, reusing the same analysis (`test_the_pdf_analysis_runs_once_for_both_passes`).
- The late-evidence regression (`test_late_evidence_revokes_an_earlier_signature`) now also checks that both signatures' `modifications` are `passed`.

## Modification classification (`modifications`)
Each signature judges **everything appended after its own revision**, against **its own** DocMDP (certification or `/Lock /P`). Restrictions are therefore cumulative for later changes and never retroactive.

| Situation (pyHanko diff analysis + Engine rules) | Result | Code |
|---|---|---|
| No revision after the signature (`ENTIRE_FILE`) | passed | — |
| `NONE`, `LTA_UPDATES`, or a level ≤ the signature's DocMDP (`FORM_FILLING` with P≥2, `ANNOTATIONS` with P=3 or no DocMDP) | passed | — |
| Level above the signature's DocMDP | failed | `DOCMDP_VIOLATION` |
| Generic review: `SuspiciousModification` (outside every category pyHanko's policy permits; pyHanko itself treats it like `OTHER`) | failed | `MODIFICATION_NOT_PERMITTED` |
| `ModificationLevel.OTHER` | failed | `MODIFICATION_NOT_PERMITTED` |
| Review with a FieldMDP in force (`/Reference` or `/Lock`): `SuspiciousModification` while the generic review accepted it | failed | `FIELDMDP_VIOLATION` |
| Analysis failure (exception) or unreadable restrictions (`/Reference`, `/Lock`, unknown P) | indeterminate | `MODIFICATION_UNCLASSIFIED` (D9) |
| `/Perms /DocMDP` changed after the certification, or pointing to a non-certification | failed | `MODIFICATION_NOT_PERMITTED` (certification signature and, document-level, all) |
| Signature removed, emptied or hidden in a later revision | failed | `SIGNATURE_REMOVED` |
| Structure failed (see below) | indeterminate | `NOT_EVALUATED` |

## Structure (`coverage`) and integrity
| Situation | Check | Code |
|---|---|---|
| ByteRange not `[0, a, b, c]` with `0 < a < b`, `c > 0`, `b + c ≤ len` | coverage failed | `BYTE_RANGE_INVALID` |
| Gap ≠ `/Contents`, or revision not covered (pyHanko coverage) | coverage failed | `COVERAGE_INCOMPLETE` |
| **Bytes after the last revision** that are not a revision (pyHanko still reports `ENTIRE_REVISION`) | coverage failed | `COVERAGE_INCOMPLETE` |
| Signature object redefined after signing; field showing another signature object; two fields sharing one object; certification that is not the first | coverage failed | `SIGNATURE_STRUCTURE_INVALID` |
| **Unsupported `/SubFilter`** (pyHanko's enumeration **skips such a signature silently**; the Engine reports it: `signature-not-recognized`) | coverage failed | `SIGNATURE_STRUCTURE_INVALID` |
| Digest of the covered bytes ≠ `messageDigest` / `messageImprint` | integrity failed | `DIGEST_MISMATCH` |
| Signature value invalid | integrity failed | `SIGNATURE_INVALID` |
| Integrity impossible to establish (no certificate in the CMS, malformed CMS, unsupported algorithm) | integrity indeterminate | `INTEGRITY_NOT_VERIFIED` |

A revoked or untrusted signer is **not** corrupted bytes:
- integrity and modifications stay `passed`;
- the trust checks (`chain`, `revocation`) fail or are indeterminate.

Tests: `test_a_revoked_signer_is_not_corrupted_bytes`, `test_an_untrusted_signature_is_not_corruption`.

## Document timestamps
- **What is checked:** a `/DocTimeStamp` gets its integrity (token signature and `messageImprint`), coverage and modifications from the analysis.
- **What is not claimed:** `timestamp` stays `indeterminate/TIMESTAMP_NOT_EVALUATED` and its decision is at best `indeterminate`. A mathematically valid token is **not** temporal trust.

## Consolidating the document
- **Per signature:** `decide(checks)`, where any failed check makes it invalid and otherwise any indeterminate check makes it indeterminate.
- **Document:** invalid if any signature is invalid, otherwise indeterminate if any is indeterminate, otherwise valid. Without signatures it is invalid (D5).
- **Nothing is dropped, and the report is in revision order:** current, unrecognised and removed signatures are sorted by signed revision. A removed signature whose object is unreadable comes first.
- **Expected certificate (D4), by semantics, not by position** (`service.expected_targets`): it is compared with the signer signature(s) of the **latest signed revision**.
  - A `/DocTimeStamp` is never a target: its certificate is the TSA's.
  - Removed and unrecognised signatures stay candidates, so when the latest signature cannot be evaluated, an earlier one is never compared in its place.
  - Several signer signatures in the same revision (structurally ambiguous) are all compared; none is chosen silently.
  - With an expected certificate but no signer signature at all (only a document timestamp), the document is `invalid` with the diagnostic `expected-signature-not-found`, never "TSA ≠ expected".
- **Removed or unrecognised signature without a signer certificate:** the existing D14 rule applies (`DOCUMENT_INVALID`, a fingerprint is never invented).

## P0 compatibility
- No contract change. `Check.code` is free text (`^[A-Z][A-Z0-9_]*$`, ≤ 64 characters).
- The new codes enter the closed Engine mapping `P0_CODES`: `BYTE_RANGE_INVALID`, `SIGNATURE_STRUCTURE_INVALID`, `INTEGRITY_NOT_VERIFIED`, `MODIFICATION_NOT_PERMITTED`, `DOCMDP_VIOLATION`, `FIELDMDP_VIOLATION`, `MODIFICATION_UNCLASSIFIED`, `SIGNATURE_REMOVED`.
- `MODIFICATIONS_NOT_EVALUATED` stays in the mapping only to decode reports persisted before E6.
- Every report in the tests is validated against the P0 `ValidationReport` schema.
- Diagnostics (`signed-revision:N`, `kind:…`, `signature-removed`, `last-seen-revision:N`, `signature-not-recognized`) are internal: they are not part of P0.

## Changed behaviour of existing tests
- **`test_later_revisions_are_not_approved_before_e6` (E5b)** was replaced by `test_bytes_after_the_last_revision_are_uncovered`. The pre-E6 result was `modifications=indeterminate/MODIFICATIONS_NOT_EVALUATED`; the effective result is `coverage=failed/COVERAGE_INCOMPLETE` and decision `invalid` (plan §6.2).
- **E6a timestamp test:** it now tampers with a covered byte of the timestamp's `/Filter` instead of its `/SubFilter`. Since E6b, an unknown `/SubFilter` is itself a structural failure, and it would mask the `messageImprint` check that test is about.
- **Revision limit (64):** now also applies to validation, before the expensive work.
- **Obsolete logic removed:** `_coverage` in `validation/signatures.py` used to derive `modifications` from pyHanko's coverage. In the definitive pass `modifications` now always comes from the analysis, so `_coverage` returns only `coverage`, and `MODIFICATIONS_NOT_EVALUATED` appears only in the online collection pass, whose verdicts are discarded.

## Tests (`tests/integration/test_multi_signature_validation.py`, 33, plus regressions in other files)
| Requirement | Tests |
|---|---|
| One signature | `test_a_single_signature_has_effective_modifications` |
| Several valid signatures, distinct certificates | `test_several_valid_signatures_with_distinct_certificates` |
| Certified + permitted later signature | `test_certified_document_with_a_permitted_later_signature` |
| One invalid signature among valid ones | `test_an_invalid_signature_among_valid_ones` |
| Indeterminate / untrusted; revoked ≠ corrupted | `test_an_untrusted_signature_is_not_corruption`, `test_a_revoked_signer_is_not_corrupted_bytes` |
| Forbidden changes | `test_forbidden_change_after_a_signature` |
| DocMDP and FieldMDP, cumulative and not retroactive | `test_docmdp_of_a_lock_is_cumulative_and_not_retroactive`, `test_fieldmdp_violation`, `test_cumulative_restrictions_across_three_signatures`, `test_a_repointed_certification_invalidates_the_document` |
| Unclassifiable changes; `OTHER`; unreadable restrictions | `test_unclassifiable_changes_are_indeterminate`, `test_an_other_level_change_is_not_permitted_not_a_docmdp_violation`, `test_unreadable_restrictions_make_modifications_indeterminate` |
| Document-level inconsistency reaching a later signature | `test_a_signature_made_after_perms_was_broken_is_still_invalid` |
| Changes after the last signature | `test_bytes_after_the_last_revision`, `test_bytes_after_the_last_revision_are_uncovered` (E5b file) |
| Hidden or removed signatures | `test_a_hidden_signature_is_reported_not_dropped` |
| Unsupported `/SubFilter` | `test_a_signature_with_an_unsupported_subfilter_is_reported_not_dropped`, `test_an_unsupported_subfilter_is_a_structural_failure_in_the_shared_analysis` |
| DocTimeStamp | `test_document_timestamp_integrity_is_not_temporal_trust` |
| Identity of each signature | `signed-revision`/`kind` diagnostics in `test_several_valid_signatures_with_distinct_certificates`; E6a identity tests |
| P0 reports, persistence and recovery | `assert_reported` in several tests; `test_multi_signature_reports_survive_a_restart` |
| Online collection with shared evidence | `test_late_evidence_revokes_an_earlier_signature`, `test_the_pdf_analysis_runs_once_for_both_passes` (`test_revocation_fetching.py`) |
| One interpretation | `test_validation_and_incremental_signing_share_one_analysis` |
| S1 and E5-REV regressions | the E5 suites, unchanged and passing |

## Review E6b-R01 to E6b-R05
Each item lists whether it was a **gap** (fixed, with a regression that fails on the code before the fix) or **already met** (code and test identified). The 8 regressions marked "gap" were run against the previous E6b code in the isolated worktree and all 8 failed there.

### E6b-R01 — Selecting the expected signature
**Gap, fixed.** The comparison used the last position of the list, so a `/DocTimeStamp` after the last approval had its TSA certificate compared with the expected signer. The analysis also enumerated in `/Fields` order, so "the certification is the first signature" depended on field order. Fixes: `service.expected_targets` (see *Consolidating the document*) and the analysis sorted by signed revision (`_embedded`).

| Case | Status | Test |
|---|---|---|
| Fields in a different order from the revisions | gap | `test_field_order_differs_from_revision_order` |
| Removed signatures | gap (an earlier signature was compared in place of the removed latest) | `test_a_removed_latest_signature_is_still_the_expected_one` |
| Reused names | already met (signatures identified by object) | `test_a_reused_field_name_keeps_both_signatures` |
| DocTimeStamp after the last approval | gap | `test_a_later_document_timestamp_is_never_the_expected_signer` |
| Only a DocTimeStamp, with an expected signer | gap | `test_a_document_with_only_a_timestamp_never_matches_an_expected_signer` |
| Several signatures in the same revision | gap (ambiguity was resolved silently by position) | `test_expected_targets_never_choose_silently` (a real PDF cannot carry two valid signatures of one revision: each would have to cover the other's `/Contents`) |
| Latest signature with an unsupported `/SubFilter` | already met by coincidence (unrecognized signatures were appended last) | `test_an_unrecognized_latest_signature_is_still_the_expected_one` |
| Earlier signature with an unsupported `/SubFilter` | gap (it was appended last and compared) | `test_an_unrecognized_earlier_signature_is_not_the_expected_one` |

### E6b-R02 — Historical inventory
**Already met, made structural.** Removed signatures are found by scanning every revision with a historical resolver and keyed by **signature object reference** (`_removed`), never by name. E6b's validation now iterates the analysis's own inventory, so the previous matching of pyHanko's enumeration to the analysis by field name is gone.

| Case | Behaviour | Test |
|---|---|---|
| AcroForm entry removed (hidden) | reported, `SIGNATURE_REMOVED` | `test_a_hidden_signature_is_reported_not_dropped` |
| `/V` replaced, or the signature object redefined | structure failed (value changed / redefined after signing) | E6a `test_an_update_cannot_hide_replace_or_misassociate_a_prior_signature`, `test_a_later_redefinition_of_the_reference_is_refused`, `test_a_field_cannot_take_over_another_signature` |
| Removed, then reinserted | current again (not "removed"), but the changes after it are not permitted | `test_a_removed_then_reinserted_signature_is_not_approved` |
| Name reused by a new field | both signatures reported, distinct objects and certificates | `test_a_reused_field_name_keeps_both_signatures` |
| Duplicated reference in `/Fields` | document refused (`DOCUMENT_INVALID`) | `test_a_duplicated_field_reference_is_refused`; E6a `test_cyclic_field_hierarchy_is_refused` |
| Two fields sharing one signature object | structure failed | E6a `test_two_fields_sharing_one_signature_object_are_refused` |
| Unknown `/SubFilter` | reported, structure failed | `test_a_signature_with_an_unsupported_subfilter_is_reported_not_dropped` |

### E6b-R03 — Meaning of the modification results
**Already met; documented.** The codes do not claim fraud. Only the integrity check (`DIGEST_MISMATCH`, bytes provably different from those signed) states that signed bytes were altered.

| Distinction | Result |
|---|---|
| DocMDP violation shown | pyHanko classified the level, and it is above the signature's own DocMDP → `failed/DOCMDP_VIOLATION` |
| FieldMDP violation shown | the generic review accepted the change and the review with the FieldMDP in force rejected it → `failed/FIELDMDP_VIOLATION` |
| Rejected by the conservative policy | generic `SuspiciousModification` or level `OTHER` → `failed/MODIFICATION_NOT_PERMITTED`: "not permitted by the policy", not "forged" |
| Permissibility cannot be determined | exception in the diff analysis of the untrusted input, or unreadable restrictions → `indeterminate/MODIFICATION_UNCLASSIFIED` |
| Internal execution failure | `ValidationExecutionError` or timeout → report `status=failed`, `decision=null`, `execution-failed` (`test_execution_failure_is_status_failed`) |

The consolidation rule is unchanged (`_document_decision`, D5): invalid if any is invalid, otherwise indeterminate, otherwise valid; no signatures → invalid. The one addition is the document-level failure `expected-signature-not-found` (R01).

**Limitation:** an exception raised by pyHanko's diff analysis cannot be told apart from a pyHanko defect; both count as "cannot be determined", which is the conservative side.

### E6b-R04 — Timestamps and coverage
| Requirement | Status | Code / test |
|---|---|---|
| Recognized incremental revisions go through the modification analysis | met | `_modifications`; `test_several_valid_signatures_with_distinct_certificates`, `test_forbidden_change_after_a_signature` |
| Bytes outside recognized revisions rejected | met | `_coverage`; `test_bytes_after_the_last_revision` |
| DocTimeStamp stays in the inventory | met | `test_document_timestamp_integrity_is_not_temporal_trust` |
| Token integrity and `messageImprint` are not temporal trust | met | same test (`timestamp` indeterminate; decision at best indeterminate) |
| An invalid DocTimeStamp is not ignored in consolidation | met; assertion added | `test_document_timestamp_integrity_is_not_temporal_trust` (`r2.decision is INVALID`) |
| Integrity reported even when the structure fails | gap in the tests (see N63) | `test_integrity_is_reported_even_when_the_structure_fails` |

### E6b-R05 — Limits and E5 integration
| Requirement | Status | Code / test |
|---|---|---|
| 20 signatures, 64 revisions, 10,000 fields; cycles; depth | met | `field_names`, `_reader`, `_embedded` (count before any CMS is parsed); E6a `test_limits_signatures_revisions_and_fields`, `test_cyclic_field_hierarchy_is_refused`, `test_too_deep_field_hierarchy_is_refused` |
| No redundant structural analysis | **gap, fixed**: the validation parsed the PDF a second time through `reader.embedded_signatures` | one analysis per validation; `test_the_pdf_analysis_runs_once_for_both_passes` |
| No external request for a structurally rejected document | **gap, fixed**: the analysis ran only in the definitive pass, after the online collection | `test_a_structurally_rejected_document_makes_no_external_request`, `test_a_signature_with_broken_integrity_makes_no_external_request` |
| Two phases, definitive pass offline, one instant | met | `test_late_evidence_revokes_an_earlier_signature` and the E5-REV suites |
| Evidence consolidated for every signature | met | E5-REV-02 regression |
| Revocation regressions and S1 spike | met | E5 suites, unchanged and passing |

## Mutations (E6b)
Every run used the isolated git worktree with its own environment (`uv sync --locked --offline`); `src/` was restored byte-identical after every mutation, and the working tree was never modified while tests ran.

| ID | Mutation | Result |
|---|---|---|
| G01 | analysis recomputed in the collection pass (not shared) | detected |
| G02 | analysis integrity never downgrades pyHanko's | detected |
| G03 | structural failure ignored by validation | detected |
| G04 | modifications not taken from the analysis | detected |
| G05 | restriction problems not reported | detected (regression added in the first round) |
| G06 | removed signatures not reported | detected |
| G07 | unrecognized signatures validated as recognized | detected |
| G08 | removed signature not marked | detected |
| G09 | bytes after the last revision accepted | detected |
| G10 | unsupported SubFilter accepted | detected (regression added in the first round) |
| G11 | generic vs FieldMDP violation codes swapped | detected |
| G12 | DocMDP violation reported as generic | detected |
| G13 | indeterminate outcome reported as passed | detected |
| G14 | report not in revision order | detected |
| G15 | document-level outcome ignored | detected (regression added in the first round) |
| G16 | removed-signature detection disabled | detected |
| G17 | expected signature chosen by list position (R01) | detected |
| G18 | document timestamp compared with the expected signer (R01) | detected |
| G19 | missing expected signature ignored (R01) | detected |
| G20 | analysis in `/Fields` order, not revision order (R01) | detected |
| G21 | collection pass fetches for rejected signatures (R05) | detected |
| G22 | collection ignores broken integrity (R05) | detected |
| G23 | analysis not run before the collection pass (R05) | detected |
| G24 | one signature chosen silently among a tie (R01) | detected |
| G25 | unknown revision assumed earlier (R01) | detected |

G01 and G14 were retargeted to the restructured code; G17–G25 cover the review fixes.

**Earlier batteries**, re-run in the worktree. Five E5 mutations (N63, B15, B27, B28, C44) no longer matched the restructured text and were re-anchored to the same logic; all five are detected.

| Battery | Detected | Equivalent | Obsolete | Surviving, not equivalent | Pending |
|---|---|---|---|---|---|
| E6b | 25/25 | — | — | 0 | 0 |
| E6a | 39/39 | D06 (documented in the E6a note) | — | 0 | 0 |
| E5a | 32/32 | — | — | 0 | 0 |
| E5b | 29/29 | — | B21 | 0 | 0 |
| E5c | 49/50 | C50 (and the original C23, documented in E5) | — | 0 | 0 |

- **N63 reclassified: not equivalent, now detected.** In the previous round N63 ("pyHanko integrity not checked") was recorded as equivalent because the analysis computes the same integrity. That holds only when the analysis computes it. For a signature whose **structure** is already rejected (for example bytes after the last revision), the analysis does not compute integrity, and pyHanko's verdict is what reports altered signed bytes. `test_integrity_is_reported_even_when_the_structure_fails` covers that path, and N63 is detected. The earlier "equivalent" classification was wrong.
- **B21 is obsolete:** the logic it mutated (deriving `modifications` from pyHanko's coverage) was removed in E6b. G04 covers the replacement. It is neither counted as detected nor as equivalent.
- **Equivalent mutations are not counted as detected.** No test was written only to kill a mutation; every added regression asserts a property of the report or of the requests.

**Total detected:** E5 110 (32 + 29 + 49) + E6a 39 + E6b 25 = **174**. The 164 of the previous round is superseded by: +1 N63, +9 E6b (G17–G25). **Equivalent:** C50, original C23, D06. **Obsolete:** B21. **Surviving, not equivalent:** none. **Pending:** none.

## Results
| Check | Result |
|---|---|
| `ruff check`, `ruff format --check`, `pyright` (strict) | clean |
| Engine (`SIGNPORT_REQUIRE_OPENSSL=1`, `SIGNPORT_REQUIRE_LEGACY_ENGINE=1`) | 755 passed (719 before E6b + 36 E6b), 0 skipped |
| Protocol (P0) | 279 passed |
| `git diff --check` | clean |
| `uv.lock`, `pyproject.toml`, `packages/` | unchanged |

## pyHanko limitations found
- **Unsupported `/SubFilter`:** `collect_embedded_signatures` (and therefore `reader.embedded_signatures`) **skips a signature with an unsupported `/SubFilter` silently**, with only a log warning. Relying on it alone would drop signatures from a report. The Engine enumerates all filled signature fields itself.
- **Bytes after the last revision:** `evaluate_signature_coverage` reports `ENTIRE_REVISION` for a signature followed by bytes that are not a revision.
- **Earlier E6a limitations:**
  - B9: FieldMDP and `/Lock` are not enforced when signing;
  - S2.3: the `StandardDiffPolicy` is not designed for P=3;
  - S2.6: `fieldmdp` ignores `/Lock`;
  - `review_file` takes one FieldMDP at a time.

## Residual risks and limitations
- **Fail-closed, not omniscient:** unknown, suspicious or unanalysable changes are never permitted, but the diff analysis is pyHanko's heuristic. Not every possible PDF manipulation is guaranteed to be detected.
- **S2.3:** annotations added after a P=3 certification are reported `failed/MODIFICATION_NOT_PERMITTED`, a known false negative for legitimacy and the conservative direction.
- **Temporal trust:** no timestamp is validated (P1). Signature times are neither established nor trusted, and validity is judged at the validation instant (D3).
- **No compliance claim:** no ICP-Brasil policy is evaluated (E7). `policy` is never `passed`, and a valid report is not a statement of ICP-Brasil compliance.
- **Removed or unrecognised signature without a certificate:** the whole request is refused (`DOCUMENT_INVALID`, D14), because a fingerprint cannot be reported. That is conservative but not granular.
- **Cost:** the analysis inspects every revision, which is bounded by the limits (64 revisions, 20 signatures, 10,000 fields). Online validation runs it once.
