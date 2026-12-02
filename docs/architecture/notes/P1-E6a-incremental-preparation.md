# P1/E6a — Preparing new signatures over already-signed PDFs

Date: 30/11/2026. Branch `feat/engine-incremental-signatures`, created from `main` at `2575413` (E5 merged). The plan is `docs/plans/P1-E5-E6-validation-incremental-signatures.md` §§4–5, 7, 17.2 (E6) and §18, which records the spike S2 findings and the adjustments made to this stage.

All PDFs and certificates are synthetic: pyHanko's own signer creates the prior signatures in memory during the tests. No real certificate or document is used, and no PDF is stored in Git.

## Review E6-R01 to E6-R06 (01/12/2026)
| Item | Verdict | Code | Tests |
|---|---|---|---|
| **R01** — historical resolution | **Changed.** `/Reference`, `/Lock` and `/Perms /DocMDP` were read from the latest revision. They now come from the revision each signature protects, through `get_historical_resolver` / `get_historical_root` | `_describe`, `_references`, `_perms_docmdp`, `_inspect` | `test_restrictions_come_from_the_signed_revision[relax-p, remove-lock]`, `test_a_later_redefinition_of_the_reference_is_refused`, `test_wrong_perms_docmdp_association_is_refused[approval, nothing]`, `test_certification_must_be_the_first_signature`, `test_malformed_restrictions_at_the_signed_revision_are_refused[unknown-action, permission-7, permission-not-a-number]`, `test_reference_entries_are_parsed_strictly`, `test_a_later_lock_does_not_change_the_restrictions` |
| **R02** — identity | **Changed.** The post-condition compared names and count. It now compares `SignatureIdentity` (full name, field reference, signature object reference, `/ByteRange`, signed revision, SHA-256 of the CMS, kind). At finalization and recovery the expected identities are rebuilt from the authenticated prepared PDF, so nothing new is persisted | `SignatureIdentity`, `verify_prior_signatures`, `cms/bindings.py` | `test_identity_records_what_makes_a_signature_the_same`, `test_an_update_cannot_hide_replace_or_misassociate_a_prior_signature[hide, replace-value, duplicate-value]`, `test_finalization_compares_identities_against_the_prepared_pdf`, `test_two_fields_sharing_one_signature_object_are_refused` |
| **R03** — temporal scope and cumulative restrictions | **Kept, and covered by the matrix.** Each signature judges what comes after its own revision against its own DocMDP; the new change answers to all of them (cumulative). A later signature cannot relax an earlier one. An **integration** fixture with diverging `/Lock` and `/Reference`, both signed, now exists | `_modifications`, `check_new_field` | `test_docmdp_and_fieldmdp_combinations` (P1/P2/P3 × none/All/Include/Exclude, 12 cases), `test_divergent_lock_and_reference_fixture`, `test_cumulative_restrictions`, `test_an_existing_violation_of_a_prior_lock_is_refused` |
| **R04** — ByteRange and DocTimeStamp | **Strengthened.** The E4 rules are now explicit for prior signatures, on top of pyHanko's coverage: four integers, `[0, a, b, c]`, `0 < a < b`, `c > 0`, `b + c <= len`; gap = `/Contents`; revision covered; digest; mathematical integrity. A `/DocTimeStamp` is checked by token signature and `messageImprint` **only for integrity**: no temporal trust is claimed | `_byte_range`, `_coverage`, `_integrity` | `test_prior_byte_range_order_and_bounds[overlap, beyond-eof]`, `test_invalid_prior_byte_range_is_refused`, `test_prior_document_timestamp_is_verified`, `test_document_timestamp_imprint_must_match_the_byte_range`, `test_untrusted_but_intact_prior_signature_does_not_block` |
| **R05** — limits of the heuristic analysis | **Documentation corrected** (see residual risks): the policy is fail-closed for unknown or suspicious changes, but it does not guarantee that every manipulation is detected. Limitation S2.3 accepted; pyHanko's policy is not relaxed | — | — |
| **R06** — limits and stability | **Strengthened.** Limits now apply before any CMS is parsed (revisions → fields/depth/cycles → number of signatures). Malformed `/Fields`/`/Kids` entries are refused: **new finding** — pyHanko only skipped them when reading but hit an `AssertionError` when inserting the field, which escaped the error handling; pyHanko assertions during preparation now also map to `DOCUMENT_INVALID`. Mutations run in an isolated git worktree with its own environment | `field_names`, `_embedded`, `_reader`, `external_signing.py` | `test_cyclic_field_hierarchy_is_refused`, `test_too_deep_field_hierarchy_is_refused`, `test_malformed_field_references_are_refused[direct-number, indirect-number]`, `test_limits_signatures_revisions_and_fields` |

> **Review E6-REV-01 to E6-REV-05** (after this note): see `P1-E6-review.md`. Changes for preparation:
> - the form-tree limits apply to every revision;
> - the signature limit (20) counts every signature of the document, removed ones included, and a document that already has 20 cannot receive another;
> - `/Lock`, FieldMDP and MDP levels are read strictly.

## Architecture
| Piece | Role |
|---|---|
| `pdf/prior_signatures.py` (new) | Inventory of the prior signatures; their structural and cryptographic integrity; the cumulative DocMDP / FieldMDP / `/Lock` constraints; the post-conditions |
| `pdf/external_signing.py` | `prepare_external_signature` runs the pre-check before pyHanko and the post-condition on the prepared PDF. `certify=False` is explicit. The field name must be a single top-level partial name. Adds `signature_field_name()` |
| `cms/bindings.py` | `verify_signed_artifact` re-checks the prior signatures on the finalized PDF. The same function is used before recovery adopts an artifact found on disk |
| `service.py` | The preparation id is generated **before** preparing; the field is named `SignPort-<id without hyphens>` |

Everything is read through pyHanko's object model: `PdfFileReader`, `EmbeddedPdfSignature`, `FieldMDPSpec`, `read_certification_data`, `validate_sig_integrity` and the diff analysis. There is no byte-level parser.

## Incremental signing strategy
- **New field every time:** always a new top-level field, named `SignPort-<preparation id>` (41 ASCII characters, unique per preparation).
  - Empty fields already in the document are never reused (D8).
  - A name that already exists, as a full name or as the parent of a hierarchy, is refused (`DOCUMENT_INVALID`).
  - A field name with `.`, spaces or more than 200 characters never reaches pyHanko (`INTERNAL_ERROR`): it would be a programming error, because the name comes from the Engine.
- **Incremental update only:** pyHanko's incremental writer appends after the existing bytes; the previous revisions are never rewritten. The post-condition requires `prepared.startswith(original)`, and E4 already requires that the finalized PDF differs from the prepared one only inside the reserved `/Contents` region. Together these give **every byte of every previous revision preserved** (tested on the prepared PDF, on the finalized PDF, and after recovery).
- **AcroForm preserved:** the set of fully qualified field names after the update must be exactly the old set plus the new field, and the prior signatures must be the same, in the same order.
- **No certification:** `certify=False` is explicit, and an AST test makes sure it is the only `certify` argument and is `False`.

## Prior signatures (before preparing)
For each filled signature field, in signed-revision order (since E6b-R01; previously `/Fields` order, so "the certification is the first signature" depended on field order):
1. **Structure:** `EmbeddedPdfSignature.evaluate_signature_coverage()` must be `ENTIRE_FILE` or `ENTIRE_REVISION`. That means a standard `/ByteRange` whose gap is exactly the hex `/Contents`, ending at the `%%EOF`/`startxref` of the signed revision, with the xref covered. Anything else is refused.
2. **Cryptographic integrity**, with no trust involved (D7):
   - for approval and certification signatures, `validate_sig_integrity` checks the CMS signature over the signed attributes and `messageDigest` = ByteRange digest, for a detached `id-data` CMS;
   - for `/DocTimeStamp`, the token signature must verify and its `messageImprint` must equal the ByteRange digest.

   A missing signer certificate, a malformed CMS or an unsupported algorithm all make integrity impossible to establish, and the document is refused.
3. **Lack of current trust does not block:** an unknown CA, revocation or expiry belong to validation (E5/E6b), not to preparation (`test_untrusted_but_intact_prior_signature_does_not_block`).
4. **Changes already present after each signature** must be permitted by that signature (see the DocMDP and FieldMDP evaluation below). A document whose prior signature is already compromised by a later change is refused.

## DocMDP and FieldMDP evaluation
- **DocMDP:**
  - read from the certification signature (`/Perms /DocMDP`, which must point to a signature of the document) and from the `/Lock /P` of each signed field;
  - **cumulative** for the new change: the smallest P in force. P=1 → refused, before pyHanko.
- **FieldMDP:**
  - read from the signature's `/Reference` (via pyHanko) **and** from the signed field's `/Lock` (read by the Engine, because pyHanko ignores it; spike S2.6);
  - **cumulative** for the new change: if any of them locks the new field (`FieldMDPSpec.is_locked`, with full hierarchical names), the preparation is refused.
  - Semantics: `/All` locks everything, including a new field. `/Include [X]` locks only X and its descendants. `/Exclude [X]` locks everything except X and its descendants, so the new field is locked.
- **Diff analysis per signature:** every prior signature judges the **entire tail** after it, which includes the Engine's update.
  - pyHanko's `review_file` runs once per FieldMDP in force on that signature (`/Reference` and `/Lock`), with that signature's own DocMDP.
  - `SuspiciousModification`, an analysis failure or `OTHER` → refused (an unknown change is never assumed permitted).
  - A level above the signature's own DocMDP (certification or `/Lock /P`) → refused.
- **Why each signature judges against its own DocMDP:** an earlier change (for example the approval signature itself) is judged against the restrictions that existed when it was made, not against a later lock. The new change, which comes after every signature, is judged by all of them, so the effect is cumulative (`test_cumulative_restrictions`, `test_an_existing_violation_of_a_prior_lock_is_refused`).

## Post-conditions
`verify_prior_signatures(pdf, new_field_name, before, original)` runs on:
- **the prepared PDF:** prefix identical, fields = old ones + new one, signatures unchanged, every prior signature still intact, and diff analysis permitted;
- **the finalized PDF:** in `verify_signed_artifact`, before the artifact is published;
- **the artifact found by recovery:** in `verify_signed_artifact`, before it is adopted (M14).

A preparation persisted without these checks (for example by the previous Engine, which did not have them) is refused at finalization with `StateIntegrityError` (`test_finalization_rechecks_prior_signatures`).

## Tests (`tests/integration/test_incremental_signatures.py`, 84)
| Requirement | Tests |
|---|---|
| PDF without signatures | `test_unsigned_pdf_gets_a_new_unique_field` |
| One prior signature; byte-for-byte preservation | `test_one_prior_signature_is_preserved_byte_for_byte` |
| Several prior signatures, several signers | `test_many_prior_signatures_from_several_signers` |
| Untrusted but intact prior signature | `test_untrusted_but_intact_prior_signature_does_not_block` |
| Empty fields not reused | `test_empty_fields_are_never_reused` |
| Unique name per preparation (service) | `test_service_names_the_field_after_the_preparation` |
| Name collision, hierarchical names | `test_field_name_collision_is_refused[Taken, Taken.Child]`, `test_hierarchical_names_are_full_names`, `test_the_new_field_is_always_a_plain_top_level_name` |
| Invalid prior ByteRange; invalid CMS; tampered signature | `test_invalid_prior_byte_range_is_refused`, `test_invalid_prior_cms_is_refused`, `test_tampered_prior_signature_is_refused` |
| Prior document timestamp (intact and tampered) | `test_prior_document_timestamp_is_verified` |
| DocMDP P=1, P=2, P=3 | `test_certified_p1_is_refused_before_pyhanko`, `test_certified_p2_and_p3_accept_a_new_signature` |
| FieldMDP All, Include, Exclude | `test_fieldmdp_of_a_prior_approval[all, include-other, exclude-other]` |
| Hierarchical fields | `test_fieldmdp_with_hierarchical_names[include-parent, exclude-parent]` |
| Approval locks (`/Lock /P 1`, `/Lock` alone) | `test_lock_p1_of_a_prior_approval_is_refused`, `test_lock_alone_is_enforced` |
| Several restrictions at once | `test_cumulative_restrictions[p2+include, p3+all, p3+lock-p1, include+exclude]` |
| Forbidden structural changes | `test_forbidden_structural_change_after_a_prior_signature`, `test_annotation_after_a_certification_is_refused`, `test_an_existing_violation_of_a_prior_lock_is_refused` |
| Post-conditions (prefix, fields, new field) | `test_postconditions_detect_changed_prefix_and_fields` |
| Preparation then finalization; re-check after finalization | `test_service_prepare_and_complete_over_a_signed_document`, `test_finalization_rechecks_prior_signatures` |
| Persistence and recovery (M14) | `test_recovery_over_a_signed_document` |
| Independent verification with OpenSSL | `test_openssl_verifies_the_prior_and_the_new_signature` (prior signature checked over the preserved prefix; new signature over the whole file) |
| No certification | `test_the_engine_never_certifies` |
| Signature value corrupted, digest intact | `test_corrupted_prior_signature_value_is_invalid` |
| Document timestamp: imprint different from the ByteRange | `test_document_timestamp_imprint_must_match_the_byte_range` |
| Diff analysis returns `OTHER` or fails | `test_an_unclassified_or_failed_diff_analysis_is_never_permitted`: replaces pyHanko's `review_file` with results its API can return but the fixtures cannot provoke |
| Post-condition as a second layer at preparation time | `test_preparation_post_condition_catches_what_the_pre_check_missed` |
| Unreadable `/Lock` (later revision) | `test_unreadable_lock_is_never_assumed_permissive` |

## Mutations (E6a)
| ID | Mutation | Result |
|---|---|---|
| D01 | tampered prior accepted (intact ignored) | detected |
| D02 | invalid prior signature value accepted | detected |
| D03 | prior ByteRange coverage not checked | detected |
| D04 | document timestamp imprint ignored | detected |
| D05 | field name collision not checked | detected |
| D07 | cumulative DocMDP P=1 not checked | detected |
| D08 | FieldMDP of prior signatures not checked | detected |
| D09 | field /Lock FieldMDP not read | detected |
| D10 | field /Lock /P not read | detected |
| D11 | cumulative DocMDP ignores /Lock /P | detected |
| D12 | suspicious modification accepted | detected |
| D13 | OTHER modifications accepted | detected |
| D14 | own DocMDP ceiling ignored | detected |
| D15 | diff analysis failure accepted | detected |
| D16 | prefix post-condition removed | detected |
| D17 | form-field post-condition removed | detected |
| D18 | missing new field accepted | detected |
| D19 | prepare pre-check removed | detected |
| D20 | prepare post-condition removed | detected |
| D21 | finalization re-check removed | detected |
| D22 | fixed field name in the service | detected |
| D23 | Engine certifies | detected |
| D24 | hierarchical field names allowed | detected |
| D25 | own field not excluded from inspection | detected |
| D26 | unreadable restrictions assumed permissive | detected |
| D27 | restrictions read from the latest revision | detected |
| D28 | later redefinition of the signature object accep | detected |
| D29 | /Perms /DocMDP change after certification accept | detected |
| D30 | certification not required to be first | detected |
| D31 | prior signature identities not compared | detected |
| D32 | shared signature object accepted | detected |
| D33 | explicit ByteRange order/bounds removed | detected |
| D34 | malformed field reference skipped | detected |
| D35 | unknown /Reference method accepted | detected |
| D36 | signature count checked after parsing | detected |
| D37 | revision limit removed | detected |
| D38 | field cycles not detected | detected |
| D39 | field value replaced after signing accepted | detected after an added regression (masked by an earlier layer) |
| D40 | pyHanko assertion escapes as internal error | detected after an added regression (masked by an earlier layer) |

**Result: 39/39 detected, 1 equivalent (D06).** The runs used an isolated git worktree with its own environment, never the working tree, and `src/` was restored byte-identical after every run.
- **D06 is equivalent:** the hierarchical collision clause was redundant, so it was removed from the code and is not counted.
- **Survivors that needed a regression:**
  - first round: D02, D04, D13, D15, D20, D26;
  - E6-R review: D39 (field value replaced) and D40 (pyHanko assertion), each masked by an earlier layer.

  Each now has a targeted test.

**E5 batteries re-run after E6a**, in the worktree: E5a 32/32, E5b 30/30, E5c 49/50. The only survivor is C50, the equivalent already documented in `P1-E5-review.md`.

## Results
| Check | Result |
|---|---|
| `ruff check`, `ruff format --check`, `pyright` (strict) | clean |
| Engine (`SIGNPORT_REQUIRE_OPENSSL=1`, `SIGNPORT_REQUIRE_LEGACY_ENGINE=1`) | 719 passed (635 + 84), 0 skipped |
| Protocol (P0) | 279 passed |
| `git diff --check` | clean |
| `uv.lock`, `pyproject.toml`, `packages/` | unchanged |

## pyHanko limitations found (0.38.2)
- **B9 / S2.4–S2.5:** when signing, `PdfSigner` enforces only DocMDP P=1 of a certification. It does not enforce the FieldMDP or `/Lock` of approval signatures. The Engine does.
- **S2.6:** `EmbeddedPdfSignature.fieldmdp` ignores the field's `/Lock`. The Engine reads it.
- **S2.3:** `StandardDiffPolicy` was not designed for DocMDP P=3. An annotation added after a P=3 certification is reported as `SuspiciousModification` and is therefore refused. This is conservative: legitimate P=3 documents with later annotations cannot receive a new signature.
- **ByteRange that leaves out the final newline:** pyHanko still accepts it as `ENTIRE_REVISION` coverage. The Engine refuses that case on the integrity check (digest), not the structural one.
- **`review_file` takes one FieldMDP at a time.** The Engine runs it once per FieldMDP in force (`/Reference` and `/Lock`).

## Residual risks and limitations
- **Diff analysis is pyHanko's heuristic** (corrected after E6-R05). The policy is fail-closed: unknown, suspicious or unanalysable changes are refused, and legitimate exotic documents may be refused. There is **no absolute guarantee** that every possible PDF manipulation is detected; the analysis is limited to what pyHanko's `StandardDiffPolicy` models. Limitation S2.3 (annotations under P=3) is accepted, and the policy is not relaxed to gain compatibility.
- **`/Lock` different from `/Reference`:** pyHanko writes both identically when signing. An integration fixture now builds them different and signed (`sign_with_divergent_lock`: while the fixture is being built, pyHanko reads a different `/Lock` than the one written). The Engine enforces both.
- **Historical resolution is a second layer.** A later rewrite of `/Lock` or `/P` of a signed field is first refused by the diff analysis as a forbidden change. The historical reading is tested directly (`_describe` on the document with the later revision).
- **Guard without a dedicated fixture:** a DocMDP `/Reference` on a signature that is not the certification (`_describe`). It cannot be built without breaking other checks first; it remains a defensive guard.
- **Seed values (`/SV`)** of prior fields are not evaluated. They only constrain whoever signs **that** field, and the Engine always creates a new one.
- **Algorithms of prior signatures:** a prior signature whose algorithm pyHanko does not support, or considers weak, cannot have its integrity established and blocks the preparation.
- **Limits:** at most 20 prior signatures, 64 revisions, 10,000 fields and a form-field depth of 32.
- **Validation is not in scope here.** Validating documents with several signatures (classification of `modifications` and coverage per signature) is E6b.
