# P1/E6 — Review E6-REV-01 to E6-REV-05

Date: 01/12/2026. Draft PR #5, reviewed head `d42d6959dde6dda3be66b38f75f21ac2bbc55eba`, branch `feat/engine-incremental-signatures`. This is the direct review of `pdf/prior_signatures.py`, `validation/signatures.py` and `validation/service.py`.

All corrections stay inside the single interpretation of the PDF rules (`pdf/prior_signatures.py`). Nothing new reads PDF structures elsewhere. Synthetic PKI and PDFs only. The P0 contracts, `uv.lock` and `pyproject.toml` are unchanged, and no dependency was added.

**Evidence method.** Every new regression was also run against the reviewed head (`d42d695`, isolated worktree):
- **19 failed there.** These are the confirmed gaps.
- **The others passed there.** They are evidence that an existing control already handled the case.

The new tests are in `tests/integration/test_e6_review.py`, plus parametrizations and a boundary test in `tests/integration/test_incremental_signatures.py`.

## Verdicts
| Item | Verdict |
|---|---|
| E6-REV-01 — integrity not evaluated | **Confirmed, fixed** |
| E6-REV-02 — historical continuity | **No undue approval:** every scenario is caught by an existing control (evidence below). **One misclassification fixed:** a signature moved to a field created after it was reported `restrictions=indeterminate` instead of a structural failure |
| E6-REV-03 — historical limits | **Confirmed, fixed** (form-tree limits for every revision, distinct historical signatures, preparation/validation limit semantics) |
| E6-REV-04 — malformed restrictions | **Confirmed, fixed** (lenient `int()` conversion, `/Lock` without `/Action` read as no lock, malformed `/Perms` read as no certification, unchecked FieldMDP `/Action` and `/Fields`) |
| E6-REV-05 — timeout scope | **Confirmed, documented**, no isolation implemented in this stage; backlog recorded for E10 (plan §19, ROADMAP) |

## E6-REV-01 — A dimension never reported as passed unless evaluated
**Finding.**
- In `analyse_document`, `structure`, `integrity`, `restrictions` and `modifications` started as `OK`. When the structure failed, `_integrity` was skipped, so `integrity` stayed `OK`.
- `_document_timestamp` passed `Check.passed()` as its base integrity, and `_unrecognized_signature` mapped `a.integrity` directly.
- So a structurally invalid DocTimeStamp, or an unsupported `/SubFilter` with an invalid structure, reported `integrity=passed` **without any integrity check having run**.

**Correction.**
- Only `structure` is always evaluated. The other three start as `UNEVALUATED`: `indeterminate`, code `NOT_EVALUATED`, reason "not evaluated: the signature structure was rejected". Each becomes `OK` only when its check actually runs and passes:
  - integrity through `integrity_outcome`;
  - restrictions after `_describe` succeeds;
  - modifications before `_modifications` runs.
- `validation/signatures._pdf_checks`:
  - **Executed but inconclusive or failed** (`INTEGRITY_NOT_VERIFIED`, `DIGEST_MISMATCH`, `SIGNATURE_INVALID`): the worse of the two verdicts wins, as before.
  - **Not executed** (`NOT_EVALUATED`): it neither downgrades nor promotes. pyHanko's own validation, which **was** executed, establishes integrity on that path. This is the second independent check the review requires us not to block, and it keeps the N63 regression (`test_integrity_is_reported_even_when_the_structure_fails`) valid.
  - **No second layer** (`_document_timestamp`): the analysis's own outcome is reported as-is. A DocTimeStamp with a rejected structure reports `integrity=indeterminate/NOT_EVALUATED`.
  - **Unrecognized signatures:** they report `NOT_EVALUATED` on that path through `_as_check(a.integrity)`.
- **E6a is unaffected:** it refuses on `structure` before reading the other outcomes.

| Regression | Gap on `d42d695`? |
|---|---|
| `test_a_rejected_structure_leaves_the_other_dimensions_unevaluated` | yes |
| `test_a_structurally_invalid_document_timestamp_does_not_report_integrity` | yes (`passed`) |
| `test_an_unsupported_subfilter_with_an_invalid_structure_does_not_report_integrity` | yes (`passed`) |
| `test_integrity_that_could_not_be_computed_is_not_passed` (analysis raises; pyHanko passed → `indeterminate/INTEGRITY_NOT_VERIFIED`) | no — already correct |
| `test_integrity_rejected_by_the_second_layer_is_failed` (analysis computes `SIGNATURE_INVALID`; pyHanko passed → `failed`) | no — already correct |
| `test_an_executed_second_layer_still_establishes_integrity` (structure rejected: intact → `passed` by pyHanko, altered → `DIGEST_MISMATCH`) | no — guards the correction against over-reach |

The two layer tests replace the analysis's CMS check (`pdfsig.validate_sig_integrity`) with a stub. A real CMS whose integrity pyHanko accepts while a second implementation of the same check rejects it cannot be built, and pyHanko's own validation is untouched.

## E6-REV-02 — Historical continuity of signatures
`_removed` keys signatures by object reference, and a reference present in the current revision is not listed as removed. A discontinuity in an intermediate revision is therefore **not** reported by `_removed`. Each scenario was reproduced to identify the control that does catch it:

| Scenario | Detecting control | Result | Test |
|---|---|---|---|
| Field removed from `/Fields` and the same reference reinserted, **without** a later signature | the signature's diff analysis (`_modifications`; pyHanko `review_file` over each later revision) | `modifications=failed/MODIFICATION_NOT_PERMITTED`, document `invalid` | `test_a_signature_hidden_only_in_an_intermediate_revision_is_not_approved` |
| Same, with a later signature | diff analysis of both signatures | both `failed` | `test_a_removed_then_reinserted_signature_is_not_approved` (E6b) |
| `/V` removed in one revision and restored in the next | diff analysis | `failed/MODIFICATION_NOT_PERMITTED` | `test_a_value_unset_then_restored_is_not_approved` |
| Same signature object redefined with another CMS | structure: `get_introducing_revision(/V) != signed_revision` (`_coverage`) | `coverage=failed/SIGNATURE_STRUCTURE_INVALID` | `test_the_same_object_redefined_with_another_cms_is_a_structural_failure`; E6a `test_a_later_redefinition_of_the_reference_is_refused` |
| Field associated with another signature object | structure (the new object is not covered: `COVERAGE_INCOMPLETE`), **and** `_removed` (the original object is no longer reachable) | current `coverage=failed`, original `SIGNATURE_REMOVED` | `test_a_field_reassociated_with_another_signature_object_is_reported`; E6a `test_a_field_cannot_take_over_another_signature`, `test_an_update_cannot_hide_replace_or_misassociate_a_prior_signature` |
| Signature object moved to a field **created after** the signature (old field dropped, object still current) | structure: the field did not exist at the signed revision (`_describe`). **Before:** the historical lookup raised, fell into the generic `except`, and gave `restrictions=indeterminate` with structure `passed`: not approved, but misclassified. **Now:** `coverage=failed/SIGNATURE_STRUCTURE_INVALID` ("signature field missing at its signed revision") | `test_a_signature_moved_to_a_field_created_after_it_is_a_structural_failure` (gap on `d42d695`) |
| Field name reused by a new field after removal | `_removed` (by object reference, not name) | both reported; old one `SIGNATURE_REMOVED` | `test_a_reused_field_name_keeps_both_signatures` (E6b) |
| Field value shared by two fields | structure (`two signature fields share the same signature object`) | `coverage=failed` | E6a `test_two_fields_sharing_one_signature_object_are_refused` |

**Verdict:** no undue approval. The protection against intermediate discontinuities is the diff analysis, and every scenario above except the moved signature also passed on `d42d695`.

**Point correction** in `_describe`, with no new interpretation of the rules:
- a field that cannot be resolved at the signed revision is "missing at its signed revision" (structure);
- so is a field that had no `/V` at the signed revision.

**Limitation inherited from R05:** the diff analysis is pyHanko's heuristic. A discontinuity it classified as permitted would not be caught by `_removed`. None of the reproducible scenarios does that.

## E6-REV-03 — Limits for every revision
**Finding.**
- `field_names` applied the field limit, depth, cycles and malformed-entry checks **to the current revision only**.
- `_removed` called pyHanko's `enumerate_sig_fields` directly on every historical tree. That call has no cycle protection and is unbounded in fields.
- Distinct historical signatures (removed ones included) were not limited before their CMS was parsed (`EmbeddedPdfSignature` in `_removed`).
- `MAX_PRIOR_SIGNATURES` limited the **existing** filled signatures at preparation (≤ 20). A document with 20 could be prepared into one with 21, which validation then refused.

**Correction.**
- **`_walk_fields(root)`** (the former body of `field_names`) runs on the catalog of **every** revision, through `get_historical_resolver(rev).root`, so nested references resolve at that revision. It applies the same checks: ≤ 10,000 fields, depth ≤ 32, cycles and duplicated references, entries that are not indirect references to dictionaries, malformed `/AcroForm`.
- **`_history`** does that walk for each revision **before** pyHanko enumerates the tree, and it collects the signature objects filled in each revision by reference. It refuses more than `MAX_PRIOR_SIGNATURES` **distinct** signatures over the whole history, still before any `EmbeddedPdfSignature` (and therefore any CMS) is constructed. `_removed` now only builds the removed entries from that scan.
- **Semantics of `MAX_PRIOR_SIGNATURES = 20`:** the maximum number of signatures of a **document**, removed ones included, for preparation and validation alike.
  - Validation and the analysis refuse more than 20.
  - Preparation refuses when the document already has 20 (`check_new_field`: "too many signatures to add another one").
  - So the Engine never produces a document it would refuse.

| Regression | Gap on `d42d695`? |
|---|---|
| `test_too_many_fields_in_an_earlier_revision_are_refused` (current revision has 1 field) | yes |
| `test_a_too_deep_hierarchy_in_an_earlier_revision_is_refused` | yes |
| `test_a_malformed_form_tree_in_an_earlier_revision_is_refused[duplicated-reference, direct-dictionary]` (defect only in an intermediate revision, repaired later) | yes |
| `test_removed_signatures_count_towards_the_limit_before_any_cms_is_parsed` (spy: no `EmbeddedPdfSignature` built) | yes |
| `test_many_fields_sharing_one_signature_object_are_refused_before_parsing`: 21 filled fields, one distinct object, so the per-field limit in `_embedded` still applies before parsing | no — existing control; test added because the history limit alone would not cover it |
| `test_signature_limit_boundary_the_engine_never_produces_what_it_refuses`: with the real limit, 19 → prepared and finalized into 20, accepted; 20 → preparation refused; 21 → refused | yes |

The tests for revision limits lower the module limits (`MAX_FIELDS`, `MAX_FIELD_DEPTH`, `MAX_PRIOR_SIGNATURES`) with `monkeypatch`, so they run fast; the code reads them at call time. The boundary test uses the real limit of 20.

**Cost:** the walk inspects at most 10,000 fields per revision, over at most 64 revisions, before any CMS is parsed.

## E6-REV-04 — Malformed restrictions
**Finding.**
- **`_mdp`** used `MDPPerm(int(value))`, so a string `"2"` or a real `2.5` was accepted as level 2.
- **`/Lock`** without `/Action` (only `/P`), and a `/Lock` that is not a dictionary, were read silently as "no FieldMDP lock".
- **FieldMDP:** a `/Action` given as a string, rather than a name, was accepted by pyHanko's `FieldMDPAction`. `/Fields` was not checked: non-string entries reached `is_locked`.
- **`_perms_docmdp`:** a `/Perms` that is not a dictionary was read as "no certification".

**Correction.**
- **`_mdp`:** accepts only a PDF integer (not a boolean) equal to 1, 2 or 3. Anything else gives `indeterminate/MODIFICATION_UNCLASSIFIED`.
- **`_fieldmdp`:** a strict reading used for both `/Reference` FieldMDP and `/Lock`. It requires a dictionary, a `/Action` that is the **name** `/All`, `/Include` or `/Exclude`, and, unless `/All`, a `/Fields` array of text strings.
- **`/Lock` in `_describe`:** when present, it must be a dictionary with `/Action` (ISO 32000, `/Action` is required).
- **`/Perms` in `_perms_docmdp`:**
  - a dictionary without `/DocMDP` means no certification;
  - a `/Perms` that is not a dictionary, or a `/DocMDP` that is not an indirect reference, is unreadable. For the current catalog that is a document-level refusal (`DOCUMENT_INVALID`).

**Tests.**
- `test_malformed_restrictions_at_the_signed_revision_are_refused` gains 11 cases:
  - `permission-string`, `permission-real`, `permission-boolean`, `permission-0`;
  - `no-action-only-p`, `empty-lock`, `action-not-a-name`, `include-without-fields`, `fields-not-an-array`, `fields-not-strings`, `lock-not-a-dictionary`.

  Eight of them failed on `d42d695`. `permission-boolean`, `permission-0` and `include-without-fields` were already refused.
- `test_a_malformed_perms_is_not_read_as_no_certification[array]` was a gap. `[direct-docmdp]` was already refused.
- `test_a_perms_dictionary_without_docmdp_is_not_a_certification` checks the valid case: approval, valid.

**Note:** a real `2.0` is written by pyHanko's writer as `2`, so the real-number case uses `2.5`, which the old `int()` truncated to 2.

## E6-REV-05 — Timeout scope
`analyse_pdf` runs **before** `asyncio.timeout(validation_timeout_seconds)` in `ValidationService.validate_pdf`.
- It is synchronous and CPU-bound, and is not covered by the current timeout.
- `asyncio.timeout()` cannot interrupt synchronous CPU-bound work in any case, including the pyHanko and CMS work inside the block.
- Today the analysis is bounded only by the structural limits (64 revisions; 20 signatures per document; 10,000 fields and depth 32 per revision; cycles and malformed references) and by `max_pdf_bytes`.

This is now stated next to the call in `service.py` and in plan §19. No subprocess, sandbox or new isolation is implemented in this stage.

**E10 backlog** (plan §19, ROADMAP):
- effective CPU limits;
- memory limits;
- a deadline for the whole processing;
- isolation of untrusted documents.

**Relation to P8:** those controls depend on packaging (Compose, the Windows service/MSI), meaning container or cgroup limits, an unprivileged user, a read-only filesystem and a network policy. E10 defines the application's controls and configuration points; P8 applies and documents them per platform.

## Mutations
Runs used isolated git worktrees, one per battery and each with its own environment (`uv sync --locked --offline`), executed in parallel. `src/` was restored byte-identical after every mutation, and the working tree was never modified while tests ran.

**New battery E6R** (targets the corrected controls):

| ID | Mutation | Result |
|---|---|---|
| H01 | unexecuted dimensions start as passed | detected |
| H02 | an unevaluated analysis integrity overrides an executed one | detected |
| H03 | document timestamp integrity assumed passed | detected |
| H04 | earlier revisions' form trees not walked | detected |
| H05 | historical signature count not limited | detected |
| H06 | preparation may produce one signature too many | detected |
| H07 | DocMDP level converted with `int()` | detected |
| H08 | FieldMDP `/Action` not checked strictly | detected |
| H09 | FieldMDP `/Fields` entries not checked | detected |
| H10 | `/Lock` without `/Action` read as no lock | detected |
| H11 | malformed `/Perms` read as no certification | detected |
| H12 | field created after the signature read as unreadable restrictions | detected |

**Strict checks that are not mutated, and why.**
- **Example:** a `/Lock` that is not a dictionary. These checks reject inputs that the old code also ended up rejecting, through the generic `except` in `_describe`, once they caused an exception later. Mutating them would be equivalent.
- **The gaps were the values accepted silently,** such as `"2"`, `2.5`, `/Lock` without `/Action`, or `/Action` as a string. Those are what H07–H11 mutate.

**All batteries** (the single canonical table for E6; the E6b note points here):

| Battery | Detected | Equivalent | Obsolete | Surviving, not equivalent | Pending |
|---|---|---|---|---|---|
| E6R | 12/12 | — | — | 0 | 0 |
| E6b | 25/25 | — | — | 0 | 0 |
| E6a | 39/39 | D06 | — | 0 | 0 |
| E5a | 32/32 | — | — | 0 | 0 |
| E5b | 29/29 | — | B21 | 0 | 0 |
| E5c | 49/50 | C50 (and original C23) | — | 0 | 0 |

**Changes in the E6a battery:**
- **D35** ("unknown `/Reference` method accepted") and **D36** ("signature count checked after parsing") were masked by the corrections:
  - D35: an unknown method with **empty** parameters is now refused by the strict `_fieldmdp`.
  - D36: the history limit covers distinct signatures.

  Both gained a legitimate case rather than an artificial one, and both are detected again:
  - an unknown method with plausible FieldMDP-like or DocMDP-like parameters must still be refused (`test_reference_entries_are_parsed_strictly`);
  - 21 filled fields sharing **one** signature object are refused before any parse (`test_many_fields_sharing_one_signature_object_are_refused_before_parsing`). That is a real amplification shape the history limit does not cover.
- **D09, D39 and G02 (E6b)** were re-anchored to the edited lines, and all are detected.
- **D26 is detected (final verification).** D26 turns the generic `except` in `_describe` (unreadable restrictions → indeterminate) into a permissive default. After the strict readers, no input we could build reaches that `except`, so the previous round recorded D26 as surviving and not equivalent.
  - **The barrier is kept on purpose.** It is fail-closed against unexpected failures while restrictions are read.
  - **The new test injects a fault.** `test_an_unexpected_failure_reading_restrictions_is_never_no_restriction` uses `monkeypatch` to replace **a dependency** that `_describe` calls, either `_references` (interpreting `/Reference`) or `_fieldmdp` (interpreting the field's `/Lock`). The replacement raises a `RuntimeError` while a **valid** signature is read; the `except` itself is not touched.
  - **The test proves five things:**
    - the injected dependency ran and failed inside `_describe`;
    - no restriction set was produced (`prior is None`), with `restrictions=indeterminate/MODIFICATION_UNCLASSIFIED` ("prior signature restrictions could not be read") and `modifications=NOT_EVALUATED`;
    - the signature's own structure and integrity stay `passed`, so it is not mistaken for corruption;
    - incremental preparation is refused (`DOCUMENT_INVALID`);
    - the definitive report gives `indeterminate` for the signature and the document, whereas the same document without the fault is `valid`.
  - **D26 was re-run against that test** in the isolated worktree and is detected. H07, H10 and H12, the mutations directly related to `_describe`, were re-run as well and are still detected.

**Total detected:** E6R 12 + E6b 25 + E6a 39 + E5a 32 + E5b 29 + E5c 49 = **186**.
- **Equivalent:** C50, original C23, D06.
- **Obsolete:** B21.
- **Surviving, not equivalent:** none.
- **Pending:** none.

## Results
| Check | Result |
|---|---|
| `ruff check`, `ruff format --check`, `pyright` (strict) | clean |
| Engine (`SIGNPORT_REQUIRE_OPENSSL=1`, `SIGNPORT_REQUIRE_LEGACY_ENGINE=1`) | **789 passed**, 0 skipped (755 before this review + 34) |
| Protocol (P0) | **279 passed** |
| `git diff --check` | clean |
| `uv.lock`, `pyproject.toml`, `packages/` | unchanged |

## Residual risks
**Accepted limitations, unchanged:**
- **pyHanko's diff analysis is heuristic.** Fail-closed, but not every manipulation is guaranteed to be detected.
- **Annotations under DocMDP P=3:** rejected by `StandardDiffPolicy` (S2.3), which is the conservative side.
- **D14:** a removed or unrecognized signature without a certificate refuses the whole request.
- **No temporal trust in the TSA.** For a supported `/DocTimeStamp`, the **mathematical integrity** of the token is evaluated: the token signature and the `messageImprint` against the ByteRange digest. **Temporal trust** is not implemented: the TSA chain, the time-stamping policy and use of the time as evidence. So `timestamp` stays `indeterminate/TIMESTAMP_NOT_EVALUATED`, and a document timestamp is never approved (E7).
- **No effective CPU or memory limits yet**, nor isolation: planned for E10/P8 (plan §19).

**From this review:**
- **Diff analysis is heuristic** (R05): intermediate discontinuities rely on pyHanko's diff analysis; not every manipulation is guaranteed to be detected.
- **No isolation or effective resource limits yet** (REV-05, E10/P8): a document within the structural limits can still be costly to analyse, and the analysis is outside the validation timeout.
- **Integrity on a rejected structure:** it comes from pyHanko alone; the analysis's second layer does not run there, by design.
- **Strict reading is conservative:** a `/Lock` or `/P` written loosely by a third-party producer is reported `indeterminate` (validation) or refused (preparation). It is never relaxed.
