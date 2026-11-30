# P1/E5b — Validation reports, certificate services and encrypted persistence

Date: 30/11/2026. Branch `feat/engine-validation`, on top of E5a (`978da2d`…`dd4cd46`). Plan: `docs/plans/P1-E5-E6-validation-incremental-signatures.md` (§17).

Constraints:
- synthetic PKI and documents only; no network access (every test runs under the `no_network` guard);
- no P0 contract change; `uv.lock` and `pyproject.toml` are unchanged (aiohttp is E5c);
- no HTTP layer (E9).

## Architecture
| Module | Role |
|---|---|
| `validation/report.py` | Report model (`ValidationReport`, `SignatureResult`), strict sealed encoding, explicit P0 mapping (`P0_CODES`), deterministic field-name substitutes (D14) |
| `validation/service.py` | `ValidationService` (`validate_pdf`, `validate_artifact`, `get`), `CertificateService` (`inspect`, `validate`), `open_validation(env, engine)` |
| `validation/signatures.py` | Adds coverage and modifications to the E5a assessment, plus the D14 search for a signer certificate missing from the CMS |
| `persistence/repository.py` | `ValidationRow`, `ValidationStatus`, `ValidationRepository` protocol, and `EngineRepository` = preparations + validations |
| `persistence/sqlite.py` | Migration v2 (`validations` table), catalog format 2, validation-report counters, validation row MAC, retention tombstones, rewrap support, schema-version guard, `pending_migrations()` |
| `service.py` | Lifecycle integration: rewrap, cleanup/retention, key usage, `operation()` (shared lock + freshness for other services), `validation_aad()`, migrations only under the exclusive lock |
| `crypto/keys.py`, `crypto/envelope.py` | New HKDF purpose `validation-report` and new envelope kind `VALIDATION_REPORT = 4`. Kinds 1–3 keep their meaning |

## Report model
The report keeps these concepts separate:

| Concept | Representation |
|---|---|
| Execution status | `completed` (validation ran to the end) or `failed` (it could not run or finish: library failure, timeout). `failed` carries no decision, no `checked_at` and no signatures. **`completed` never means `valid`** |
| Result | `decision` = `valid` / `invalid` / `indeterminate` |
| Integrity | `integrity`: pyHanko `intact` + `valid` |
| Coverage | `coverage`: `ENTIRE_FILE` or `ENTIRE_REVISION` → passed; otherwise failed `COVERAGE_INCOMPLETE` |
| Chain trust, validity, revocation, key usage | E5a dimensions (`chain`, `validity_period`, `revocation`, `key_usage`), with the E5a codes |
| Document modifications | `modifications`: passed only when no revision follows the signature; otherwise indeterminate `MODIFICATIONS_NOT_EVALUATED` until E6. A later revision is **never** approved automatically |
| Expected policy | `policy`: `not_applicable` without `expected_policy`; indeterminate `POLICY_NOT_EVALUATED` with it (**ICP-Brasil is never "passed" before E7**); failed `EXPECTED_CERTIFICATE_MISMATCH` when the last signature's certificate differs (D4: identity, not integrity) |
| Timestamp | `timestamp`: `not_applicable` when there is none. When a signature carries a signature timestamp, or the document has a document timestamp: indeterminate `TIMESTAMP_NOT_EVALUATED`. A timestamp that is present but not validated is **never** temporal evidence: the validation instant is always the validation time. A document timestamp is reported, never dropped, never approved |
| Diagnostics | Internal reasons (evidence classification, library outcome, `no-signatures`, `execution-failed`, `document-timestamp`) kept **only** in the sealed report, never in the P0 view |
| Original context | `ReportContext` sealed with the report and never recomputed: trust bundle id, version and manifest hash, profile, revocation source (`offline`, or `online` from E5c), digests of the evidence used, expected certificate. A historical report read through a service configured with another bundle still shows its original context (tested) |

Decisions:
- **Per signature:** any `failed` → `invalid`; else any `indeterminate` → `indeterminate`; else `valid`.
- **Per document:**
  - no signature → `invalid` (D5);
  - otherwise any `invalid` → `invalid`; else any `indeterminate` → `indeterminate`; else `valid`.

Model invariants (enforced by the constructors):
- a `completed` report carries a decision and `checked_at`; a `failed` one carries neither and has no signatures;
- `completed` with no signatures must be `invalid`;
- every signature carries exactly the 9 P0 dimensions and a real SHA-256 signer fingerprint.

Requests that are refused, with **no** report persisted:

| Situation | Error |
|---|---|
| Hash mismatch | `DOCUMENT_HASH_MISMATCH` |
| Unparsable or encrypted PDF | `DOCUMENT_INVALID` |
| Oversize input, too many signatures or evidence items | `PAYLOAD_TOO_LARGE` |
| Malformed evidence or unknown policy | `VALIDATION_FAILED` |
| A signature whose signer certificate cannot be identified unambiguously (D14) | `DOCUMENT_INVALID` |

How D14 is applied:
- **Signer certificate missing from the CMS:**
  - the Engine first looks for an *unambiguous* match of the SignerInfo identifier (issuer+serial or SKI) among the explicitly supplied certificates;
  - when found, the signature is reported with that fingerprint, but `integrity` is indeterminate `SIGNER_CERTIFICATE_EXTERNAL`: pyHanko cannot verify it, so it is never approved;
  - fingerprints are never invented and signatures are never dropped.
- **Field names:** a name that is not a valid P0 `ShortText` (control characters, more than 200 characters, or a duplicate) is reported as `field-<n>-<sha256-prefix>`. The substitute is deterministic and collision-checked. The real name is still used internally.

## Mapping to P0
| P0 field | Source |
|---|---|
| `validation_id` | UUIDv7 generated by the Engine |
| `status` | `completed` / `failed` (`pending` is never persisted: validation is synchronous until E9) |
| `artifact_sha256` | SHA-256 of the validated bytes (equal to `expected_sha256`) |
| `policy` | `expected_policy`, when given |
| `decision` | document decision; `null` when `failed` |
| `signatures[].field_name` | name or D14 substitute |
| `signatures[].signer_certificate_sha256` | SHA-256 of the signer certificate DER (never invented) |
| `signatures[].checks.<9>` | `{status, code}`; `code` mapped **explicitly** through `P0_CODES` (an unmapped code raises; a test asserts that every internal code is mapped and fits the P0 64-character pattern) |
| `trust_bundle_version` | the loaded trust bundle's `version` |
| `checked_at` | validation instant; `null` when `failed` |
| `CertificateInfo` | `CertificateService.inspect`: subject/issuer as `DisplayText` (control characters escaped, at most 500 characters), lowercase hex serial, key algorithm and size, key usage in P0 names. `icp_brasil_holder_cpf` is **never** emitted before E7 |
| `CertificateValidation` | `CertificateService.validate`: the four E5a dimensions, `trust_bundle_version`, `checked_at`. Client-supplied roots are ignored |

All of these are validated against the P0 JSON Schemas in tests, in every state (valid, invalid, indeterminate, no signatures, failed).

## Data model and migration v2
- **Table `validations`** (`STRICT`):
  - columns: `validation_id`, `status`, `decision`, `artifact_sha256`, `created_at`, `report_envelope`, `report_key_id`, `report_removed_at`, `mac_key_id`, `row_mac`;
  - CHECKs tie envelope ⇔ key and envelope-absent ⇔ removed (a tombstone).
- **Row MAC:** HMAC with the active key's metadata subkey over the installation, every column and the SHA-256 of the envelope. It is verified on every read.
- **Not persisted:** the submitted PDF and the report in clear. Reports are sealed.
- **Migration v2 — one transaction, under the exclusive maintenance lock** (revised after the E5b review):
  1. `pending_migrations()` is read under the shared lock. If a migration is pending, the repository is opened under the **exclusive** lock. With no migration pending, startup keeps taking only the shared lock.
  2. **A single SQLite transaction** then does all of the following, and commits only once everything succeeded:
     - verifies the previous catalog (format 1, its MAC, entries, counters, installation) and the keyring identities;
     - applies the DDL;
     - creates the missing `validation-report` counters at 0 (existing counters are never touched);
     - rewrites the authenticated catalog in **format 2**, with generation + 1;
     - records the migration.

     Fresh installations do the same: DDL, instance binding, key registration, counters and the format-2 catalog in one transaction.
  3. **No committed state ever pairs schema v2 with a format-1 (or missing) catalog.**
     - Before the commit, nothing is visible: a crash, a DDL failure or a catalog-update failure leaves schema v1 and the format-1 catalog exactly as they were. The previous Engine may legitimately keep using that v1 database (tested).
     - After the commit, everything is in place.
- **Incompatible processes:**
  - format 2 is authenticated under a different label, so the **previous Engine (`9dfa036`) refuses to open a migrated database** (`StateIntegrityError`);
  - a previous Engine **already running** when the migration commits cannot operate either: its next operation fails its catalog check (`INTERNAL_ERROR`) and writes nothing. Both are tested by running that code from Git;
  - the new Engine refuses a schema newer than its own (`ConfigurationError`).
- **Preserved** (tested on a database produced by the previous Engine): preparation rows and MACs, event chains, key registry, the retired key's history, existing counters, the installation id. All preparations read, artifacts decrypt, pending preparations can be cancelled.
- **Tests:**
  - crash before the commit (inside the transaction);
  - an error while writing the catalog;
  - a DDL failure;
  - a crash right after the commit (complete v2, idempotent restart);
  - the previous Engine opening a migrated database;
  - a previous Engine already running;
  - a newer schema;
  - migration blocked while the lock is held shared;
  - counters and data preserved.

## Cryptographic strategy
- **Cipher:** AES-256-GCM in envelope v2, kind `VALIDATION_REPORT`.
- **HKDF purpose:** a dedicated `validation-report` purpose, with its own subkey and its own durable nonce counters (catalogued and authenticated, REV-15/18).
- **AAD binds:**
  - the installation;
  - the `validation_id`;
  - the purpose (through the envelope kind);
  - the document SHA-256;
  - the execution status;
  - the creation time.

  A report cannot be moved to another validation, document, installation or purpose (tested).
- **On read:**
  - the decrypted report must agree with its authenticated metadata (id, status, decision, document hash, creation time), even when the row MAC is valid (defence in depth, tested);
  - decoding is strict: unknown or duplicate fields, an unknown format or out-of-domain values → integrity failure.

## Lifecycle integration
| Mechanism | Integration |
|---|---|
| Rewrap | Paged and idempotent; reports are re-sealed with the active key and rows re-authenticated. Tombstones are only re-MACed |
| Key usage / retirement | `key_ids_referenced` includes report keys and row MAC keys; retiring a key still used only by a report is refused |
| Maintenance lock and freshness | Every persist and read goes through `engine.operation()` (shared lock + generation check). A process with an outdated keyring can neither persist nor read reports |
| Restore recovery | `recover_after_restore` requires an active key that never reserved a nonce for any purpose, `validation-report` included |
| Cleanup and retention | `ENGINE_VALIDATION_RETENTION_SECONDS` (default 7 days, from creation) removes the sealed report and leaves an authenticated tombstone. `ENGINE_VALIDATION_TOMBSTONE_RETENTION_SECONDS` (default **30 days after the removal**) purges the tombstone, so tombstones are never kept indefinitely. Outcomes: retention removal (tombstone present) → `NOT_FOUND` "removed by the retention policy"; unknown or purged identifier → `NOT_FOUND` "Validation not found."; unexpected loss or tampering → `INTERNAL_ERROR`. Neither clock is restarted by rewrap or key maintenance, because `created_at` and `report_removed_at` are never rewritten (tested across two rotations) |
| Timeouts | `ENGINE_VALIDATION_TIMEOUT_SECONDS` (default 60) bounds the whole validation; exceeding it → `status=failed` |

## Integration checks (E5b review)

| Check | Result / test |
|---|---|
| Lock and generation | Every persist and read goes through `engine.operation()`: the shared lock, with the keyring generation verified **inside** the lock |
| Nested operations | An enclosing operation plus another holder of the shared lock do not deadlock (`flock` shared locks are compatible). With maintenance in progress, the wait is bounded and the result is `SERVICE_UNAVAILABLE` (`test_nested_operations_do_not_deadlock`) |
| `validate_artifact` | The reference must match the preparation's artifact. `read_artifact` verifies the decrypted bytes against the recorded hash, and the report's `artifact_sha256` is the hash of exactly those bytes |
| Cleanup during reads | Concurrent readers during a retention cleanup only ever see the report or `NOT_FOUND` (retention), never an integrity error (`test_reads_during_retention_cleanup_are_consistent`) |
| Key maintenance | Rewrap, retirement and backup-restore recovery preserve reports (`test_rotation_…`, `test_restore_recovery_preserves_reports`) |
| Semantics | Confirmed by tests: `completed` ≠ `valid`; `failed` = execution failure; unavailable evidence → completed/indeterminate; expected certificate divergence does not invalidate integrity; a normative policy is never approved; without an expected policy a generic cryptographic evaluation can be `valid`; no invented fingerprint; closed P0 mapping |

## Compatibility with E3–E4
- All previous tests pass. Two assertions changed because a purpose was added:
  - the counter rows of a new key now include `validation-report`;
  - the subkey separation test counts `2 × len(Purpose)`.
- The cleanup statistics gained two keys.

## Tests (this stage)
- **Unit:** `tests/unit/test_validation_report.py` covers invariants, the strict codec, the P0 view without diagnostics, and the code mapping completeness.
- **Integration:** `tests/integration/test_validation_reports.py` covers:
  - P0 contracts in every state;
  - completed ≠ valid;
  - invalid evidence never reported as proven revocation;
  - failed executions (library failure and timeout);
  - expected policy and expected certificate;
  - request errors with no report;
  - artifacts by reference;
  - the PDF is never persisted;
  - no sensitive data in clear in the database files (signer name, certificate DER, field name, fingerprint);
  - D14 names and the missing signer certificate;
  - later revisions never approved;
  - certificate services and `DisplayText` sanitisation;
  - five tamper cases;
  - envelope swaps and installation, document and purpose binding;
  - retention vs loss;
  - concurrency between validations and cleanup;
  - rotation, paged and idempotent rewrap, and premature retirement;
  - a stale process;
  - restore recovery;
  - the trust bundle being mandatory;
  - report/metadata consistency;
  - the dedicated nonce counter;
  - an older genuine envelope put back after a rewrap;
  - retention tombstones being rewrapped so the old key can be retired.
- **Migration:** `tests/integration/test_migration_v2.py` builds the legacy database with the previous Engine (`9dfa036`, from `git archive`, in a subprocess), then covers:
  - migration preserving everything;
  - the previous Engine refusing a migrated database;
  - a newer schema being refused;
  - a crash after the DDL;
  - a failed DDL transaction;
  - no migration while the maintenance lock is shared.
- **CI:** the `engine` job now checks out the full history (`fetch-depth: 0`) and sets `SIGNPORT_REQUIRE_LEGACY_ENGINE=1`, so the legacy test can never be silently skipped.

## Mutation checks (E5b)
Run one at a time against the validation, migration and E3–E4 lifecycle tests, with `SIGNPORT_REQUIRE_LEGACY_ENGINE=1`; the sources were restored byte-for-byte after each one.

**First run:** 22 of 24 detected; the 2 survivors were real test gaps.
- **B04:** an *older genuine* envelope for the same validation (the pre-rewrap one) passes AEAD and AAD; only the envelope hash inside the row MAC detects it. New test: `test_genuine_older_envelope_cannot_replace_the_current_one`.
- **B07:** the MAC-only branch of the rewrap query only matters for retention tombstones, and no test rotated keys across a tombstone. New test: `test_retention_tombstones_are_rewrapped_so_old_keys_can_retire`. B07b (the whole query disabled) was added.

**Result: 25/25 detected.**

**After the E5b review:** B25–B29 cover the single-transaction migration, tombstone retention, timestamps and the sealed context.

**Final result: 30/30 detected.** The E5a battery (N43–N74) was re-run after these changes: 32/32 detected.

| # | Mutation | Result |
|---|---|---|
| B01 | AAD omits the document hash | Detected |
| B02 | AAD omits the installation | Detected |
| B03 | Validation row MAC not verified | Detected |
| B04 | Row MAC omits the envelope hash | Detected (after the new test) |
| B05 | Retention removal not distinguished | Detected |
| B06 | Report/metadata consistency not checked | Detected |
| B07 | Rewrap skips MAC-only rows (tombstones) | Detected (after the new test) |
| B07b | Rewrap skips every validation report | Detected |
| B08 | Key usage ignores validation reports | Detected |
| B09 | Migration skips validation-report counters | Detected |
| B10 | Catalog format 2 under the format 1 label | Detected (the previous Engine would open the database) |
| B11 | Newer schema accepted | Detected |
| B12 | Migration under the shared lock | Detected |
| B13 | Document without signatures not invalid | Detected |
| B14 | Expected policy approved before E7 | Detected |
| B15 | Expected certificate ignored | Detected |
| B16 | Timeout not reported as failed | Detected |
| B17 | Invalid field names not substituted | Detected |
| B18 | Missing signer accepted (fingerprint invented) | Detected |
| B19 | Retention cutoff ignored | Detected |
| B20 | Reports sealed under the state purpose | Detected |
| B21 | Coverage beyond the revision approved | Detected |
| B22 | External signer integrity approved | Detected |
| B23 | Catalog upgrade not detected | Detected |
| B24 | Unknown P0 code passes through | Detected |
| B25 | Catalog upgrade outside the migration transaction | Detected |
| B26 | Tombstones kept only as long as reports | Detected |
| B27 | Signature timestamp reported as not applicable | Detected |
| B28 | Document timestamps not handled (the whole run failed) | Detected |
| B29 | Validation context not sealed | Detected |

## Limitations and residual risks
- **No HTTP API:** `pending` is never used (synchronous validation); asynchronous jobs and the HTTP API are E9.
- **Modifications:** later revisions and DocMDP/FieldMDP belong to E6. Until then such documents are never approved automatically.
- **Signer certificate supplied outside the CMS:** integrity cannot be verified. Never approved.
- **Coordinated rollback:** reports are subject to the same accepted coordinated-rollback risk as the rest of the database (REV-04/REV-02), and to the same remanence limits (WAL, backups).
- **Single host:** retention concurrency relies on SQLite write serialisation and the local advisory lock.
- **Policy and certificate data:** `policy` never passes before E7; `icp_brasil_holder_cpf` is pending E7.
- **Timestamps** are not validated in the P1. They are reported and never trusted.
- **`CertificateService`** persists nothing and therefore takes no maintenance lock.
