<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# MVP-5: laboratory validation profile (implementation record)

Status: development and tests only. It authorizes nothing and relaxes nothing. `OperationalSigning` stays `false`, the PKCS#11 allow-list stays empty. A result here means **valid under the synthetic laboratory PKI**, never ICP-Brasil conformity or legal validity.

## 1. Cause of the `indeterminate` (confirmed in code)

The Engine answered `indeterminate` for a correctly signed synthetic PDF in three dimensions at once, from one root cause:

1. The HTTP validation operation accepts no revocation evidence, and the harness ran with `ENGINE_REVOCATION_FETCH=off`. (With it on, the guarded client refuses loopback and private addresses by design.)
2. With no CRL or OCSP for the intermediate and the end entity, `async_validate_path` cannot close the path: `LibraryOutcome` is not `OK`, so `chain` is `indeterminate` (`CHAIN_NOT_EVALUATED`) and `revocation` is `indeterminate` (`REVOCATION_SOURCE_UNAVAILABLE`) (`validation/certificate.py`, `combine_revocation`, `_chain`).
3. With no validated path there is no trust anchor, so the policy rule `TRUST_ANCHOR` is `indeterminate` (`POLICY_TRUST_NOT_EVALUATED`, `policies/icp_brasil/evaluator.py`).

`decide()` turns any indeterminate dimension into `indeterminate`. The decision was correct. There was no defect to fix in the validator.

## 2. Solution

`validation/lab_evidence.py` lets a laboratory profile supply **CRLs issued by the laboratory CAs** as pinned supplied evidence. The existing validator evaluates it like any supplied evidence: issuer signature, scope, `thisUpdate`, `nextUpdate`, and a revoked serial stays revoked. No second validator, no new trust, no check removed.

Evidence is a directory of CRL files and a manifest, pinned by `ENGINE_LAB_REVOCATION_SHA256`, with the same discipline as the trust bundle: regular files only, no symlinks, bounded sizes, every file hashed, no unlisted file. There is no AIA, no URL discovery and no network.

## 3. Isolation (each one a startup refusal)

| Rule | Refused when |
|---|---|
| laboratory evidence only in `ENGINE_PROFILE=test` | `production` or `development` |
| laboratory evidence only with a laboratory trust bundle | bundle id or version is not `lab-*` |
| a laboratory trust bundle only in `test` | any other profile, even without evidence |
| no half-laboratory bundle | `lab-` in only one of id and version |
| evidence is pinned and closed | wrong hash, altered file, unlisted file, directory without hash |
| the report names the laboratory | `trust_bundle_version` starts with `lab-` |
| no material in the package | test fails on any `.crl`, `.pem`, `.der`, key or PKCS#12 under `src` |

The synthetic PKI, keys and CRLs are generated at test time, as before; nothing operational is versioned. Nothing is installed in the system trust store.

## 4. Evidence

- Real Engine, real signing path: `apps/hub/tests/Integration/LabValidationTest.php`, reproduced by `tools/dev/lab-demo.sh`. Report `valid`, signature `valid`, every dimension `passed` including the policy `icpbr-pades-rb`, `trust_bundle_version` `lab-2026.12`. The artifact file equals the reported SHA-256. OpenSSL (`cms -verify`, no pyHanko) verifies the PDF.
- Negative matrix, `apps/engine/tests/integration/test_lab_profile.py`: revoked leaf (`invalid`, `REVOKED`); revoked intermediate; expired leaf (`invalid`); root outside the bundle, even with its own CRL pinned; missing intermediate; no evidence (`indeterminate`); stale CRL (`indeterminate`); CRL signed by another key; PDF altered after signing; other bytes than expected (`DOCUMENT_HASH_MISMATCH`); another expected certificate; an expected policy the document does not declare; every isolation row above.
- Hub level: another expected certificate is not `valid`; an artifact digest mismatch is refused; a report of another validation is refused by the client (PR #107).

**Finding for publication.** Without expectations in the request, the Engine returns `valid` with no `policy` and no signer comparison. Publication must therefore require that the stored validation request carried `expected_policy` and `expected_certificate_sha256` (design record §4).

## 5. H-1 compatibility (no CPF collection here)

- The Engine already returns `icp_brasil_holder_cpf` in `inspectCertificate`, read only from the natural-person otherName `2.16.76.1.3.1`, only when well formed. The Hub's `CertificateInfo` already carries it. Verified here with a synthetic number with valid check digits: read; a legal person's responsible (`3.4`) gives none; all-zero is "not informed"; a wrong check digit or another layout is malformed.
- It is structural. The decision needs the chain: the same certificate signs and validates `valid` in the laboratory.
- **Before preparation** (policy timing 2 of H-1): the Hub calls `inspectCertificate` and `validateCertificate` on the selected DER, compares the CPF to the stored expectation (keyed hash), and refuses on a mismatch, a missing or ambiguous identity, an unvalidated chain or unavailable revocation evidence. No contract change is needed.
- **Before publication** (timing 3): the report carries `signer_certificate_sha256` but not the holder. The check is made on the certificate whose hash equals that value, which the Hub recorded at selection. If the Hub should not trust its own record alone, a Protocol addition could return the holder status in the report; that is not needed for the first journey and is not proposed here.
- The expected value is never shown as verified identity before this check passes.
- `CertificateService` receives the same gated laboratory evidence, so `validateCertificate` proves non-revocation honestly in the laboratory and the H-1 journey needs no laboratory-specific skip (review SR-02; tested, including a revoked and an evidence-less case).

## 6. Adapter for `FinalizationEngine` (after #107 merges; part A is PR #111)

New class `App\Infrastructure\Engine\EngineFinalizationAdapter implements App\Domain\Finalization\FinalizationEngine`, bound in `SignPortServiceProvider` in place of `UnconfiguredFinalizationEngine`. It owns an `EngineClient`, a deadline factory and no state.

| Port method | Calls | Mapping |
|---|---|---|
| `complete(preparation, attempt, signature, certificateSha256, key)` | `completePreparation` once | `Success` (bound by the client) to `CompletionResult::completed(ref, sha, size)`; `Rejected` 422, 410 to `refused(code)`; `Rejected` 409 `IDEMPOTENCY_CONFLICT` to `contradiction`; `Rejected` 409 `CONFLICT` to `contradiction` always (`Finalizer` already settles a cancelled attempt before it calls `complete`); 401, 403 to `misconfigured`; 413 to `refused`; 404 to the port's "preparation gone" meaning (a hold for reconciliation, to be settled in 44.2.3); 429, 503 and a failure that never reached the Engine to `later` (amended 27/12: a short outage must not use up the bounded retries); 500, `Invalid`, `Undeclared` and any other `TransportFailure` to `unknown`. An `InvalidArgumentException` from the client (bad key, id or request schema) is a Hub defect: hold, never an unhandled throw |
| `startValidation(ref, sha, policy, certificate, key)` | `createValidation` once, with both expectations always set | `Success` to `accepted(id)`; `Rejected` 422 `DOCUMENT_HASH_MISMATCH` or `STORAGE_REF_INVALID` to `refused`; 401, 403, 429, 503 to the new `later` outcome (below); everything else, including `Undeclared` 409, to `unknown` |
| `readValidation(id, sha)` | `getValidation` (safe read) | status `pending` to `running`; `failed` to `failed`; `completed` to `decided(decision, signatureValid, certificateBound, policyPassed, dimensions, reasonCodes)`; 401, 403, 429, 503 to `later`; `Invalid` (including a report whose status and decision disagree), 404, 422, 500, `Undeclared`, transport failure to `unknown` |

Rules the adapter must keep:

- `certificateBound` = exactly one signature entry carries the attempt's `signer_certificate_sha256`, and the stored request applied that expectation (the Engine picks its target from the latest signed revision, so an earlier signature by the same certificate must not count). `policyPassed` = that entry's `checks.policy.status` is `passed` and `report.policy` equals the expected policy (a missing `policy` is `unknown`). `signatureValid` = that entry's `decision` is `valid`.
- The adapter records `trust_bundle_version`, and publication refuses a `lab-*` version unless the Hub runs in Development or Testing mode, so a laboratory Engine reachable from another Hub can never publish.
- Defence in depth (review SR-01): a Hub in Production mode that receives `valid` with a `lab-*` trust bundle version is `unknown`, never publishable; a test with a scripted report covers it.
- The call deadline is `min(finalization window, remaining lease minus a margin)`, and the lease is at least `createTimeout` (130 s) plus a margin: today the lease is 120 s, so a `Retry-After` could stall a worker and cause duplicate sends.
- The artifact reference is accepted only as `artifacts/<preparation>/<sha>.bin`, already checked by the client.
- Retries stay in `Finalizer`: same key `fin-<attempt>`, same sealed signature, bounded. The adapter never repeats a mutation.
- Lock timeouts, deadlocks and `57014` come from the database, not the adapter: `Finalizer::process` classifies them as unknown (retry), never a crash and never a definitive failure.
- `later` is new in the port: an outage or a rotated token (401, 403, 429, 503) waits until the deadline without counting towards the eight-repeat hold, which would otherwise make a ten-minute outage a permanent hold.
- Reason codes are the Engine's check codes only; no signature, token or document data.

Tests: contract tests of every row against the scripted fixture; a real-Engine test under the laboratory profile that runs `Finalizer` from admitted result to `signed` and reads the published artifact; crash tests at each step; a test that the unconfigured adapter still fails closed when the profile is absent.

Incompatibilities found: none blocking. `FinalizationEngine::complete` has no deadline parameter, so the adapter takes the remaining finalization window from its factory. `startValidation` must always send both expectations (see finding).

## 7. Plan for round 44.2.3 (connect, fix findings, validate MVP-5)

0. First, in this order: error classification in `Finalizer` and the in-database deadline check, because the real-Engine crash tests depend on them.
1. Merge `main` (with #107 and the lab profile) into #111 and #112 (`git merge --signoff`), then run the full Hub suite on each.
2. Implement the adapter of section 6 and its tests; add the laboratory-profile real-Engine journey from admitted result to `signed` and download.
3. Fix the open findings of the 44.2 handoff, in this order:
   - publish only inside `finalization_deadline`, enforced in the database (the guard trigger or the publishing transaction checks `clock_timestamp() < finalization_deadline`, since the worker's check can be a few seconds stale); past it, hold for reconciliation. Also hold, not fail, a validation still running past the deadline;
   - artifact reference tied to the preparation, plus no `fopen` after a link swap (open with `O_NOFOLLOW`, compare `fstat` and hash);
   - the report digest stored from the Engine's answer, not from the Hub's own value;
   - `55P03`, `40P01`, `57014`: retry or hold as unknown, never crash the worker or fail definitively;
   - wipe the sealed signature in every terminal state, keeping it only while an operation is inconclusive. The `signing_results_wipe` trigger allows a wipe only after the artifact is recorded, so this needs an additive migration and reconciliation must wipe too;
   - web download: authorize and read in one transaction under the recovery lock; audit preview and download as different events; throttle `/assinado`;
   - one finalization status mapper shared by App, Console and API;
   - revalidate the Console developer authorization on every protected request;
   - store the expectations with the validation key before the call and fill `validation_reports.expected_*` from that stored request, not from the Hub's rows at read time; refuse a report whose `policy` does not echo the expected one.
4. Verify the six equivalent-mutant justifications with a test or a code argument each, and add mutations for every new fix.
5. Browser evaluation at 1280, 768 and 390 for the ten states, list, home, document page and Console; screenshots outside the repository.
6. Focused security and architecture review, Targeted CI, then Full Milestone once. The `hub` job takes about 111 of its 120 minutes: shard mutations first (`CI-milestone-optimization.md`).
7. H-1 enforcement before preparation and publication as its own step; the sandbox keeps saying that identity is not verified until then.
