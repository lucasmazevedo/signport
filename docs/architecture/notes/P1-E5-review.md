# P1/E5 — Review of Draft PR #4 (E5-REV-01 to E5-REV-04)

Date: 30/11/2026. Reviewed head: `dd100ab`. Related notes:
- `P1-E5a-validation-foundation.md`
- `P1-E5b-validation-reports.md`
- `P1-E5c-online-revocation-fetching.md`

All four findings were **confirmed**. Each one has a reproducible test that fails on `dd100ab`, a fix, and targeted mutations. No P0 contract changed; `aiohttp==3.14.5` is unchanged; historic validation is unchanged (offline only).

## E5-REV-01 — Time reference of online validation
**Verdict: confirmed.**

**Evidence:**
- `ValidationService.validate_pdf` captured `created` before any network operation, and `CertificateService.validate` likewise captured `moment` before fetching.
- `build_validation_context` passed `moment=None` online, so the library used its own "now", while `assess_certificate` classified fetched items against the instant captured at the start.
- An OCSP response signed during the request has `producedAt` later than that instant, and was classified `NOT_CURRENT`.

**Reproduction:** `test_ocsp_produced_during_the_operation_is_current`. The lab responder signs at request time, after a delay that crosses a clock second. On `dd100ab` the result was `revocation = indeterminate / REVOCATION_EVIDENCE_NOT_CURRENT`.

**Fix: separate online collection from definitive evaluation.**
1. **Collection** (online, `ValidationService._collect`, and the first pass of `CertificateService.validate`): walks every signature or the certificate with the guarded fetchers, only to gather evidence. **Its verdicts are discarded.**
2. **Definitive instant:** taken **after** every fetch has finished (`created = clock.now()` / `moment = clock.now()`). The same instant is used by:
   - the library (offline `ValidationContext` with `moment=T`);
   - the complementary classification;
   - the report (`created_at` / `checked_at`).
3. **Definitive evaluation:** **offline** (`fetchers=None`) over the supplied evidence plus everything collected (`collected=`). The library verdict of this pass is authoritative and is still never promoted (D2): a conclusive rejection can never become `valid`.

**What did not change:**
- No time tolerance was introduced. A responder whose clock runs ahead of the Engine still produces `NOT_CURRENT`, which is correct, conservative and documented.
- Historic validation (`validation_time` given) never fetches and is unchanged.

## E5-REV-02 — Consolidation of evidence
**Verdict: confirmed.**

**Evidence:**
- `assess_pdf_signatures` assessed signatures one after the other, and the fetchers accumulated evidence along the way.
- Signature 1 was therefore decided before evidence fetched for signature 2 existed.

**Reproduction:** `test_late_evidence_revokes_an_earlier_signature`.
- Two synthetic signatures from the same CA.
- Signer 1 has no CRL DP; signer 2's DP serves the CA's CRL, which lists signer 1 as revoked.
- On `dd100ab`, signature 1 was `indeterminate / REVOCATION_SOURCE_UNAVAILABLE` although the proof of its revocation had been fetched.

**Fix:** the same separation as REV-01.
- The definitive evaluation runs once, offline, over **all** evidence gathered for **all** signatures, so the order of evaluation no longer matters.
- A permanent revocation proven by any gathered item is applied to every certificate it concerns: signature 1 is now `failed / REVOKED`, decision `invalid`.
- Collected evidence is bounded by the network budget (attempts and bytes), not by the client-supplied evidence limits. It enters both:
  - the pyHanko/certvalidator context, as `evidence=combined`;
  - the classification.

**Not exhaustive:** online collection is **not** an exhaustive query of every possible revocation source. Only these are consulted, within the budget (20 attempts, 32 MiB, 30 s):
- the CRL distribution points of the certificates on the paths built;
- the OCSP responders declared in their AIA.

Indirect CRLs, delta CRLs, sources reachable only through AIA `caIssuers`, and sources beyond the budget are not consulted. Missing evidence stays `indeterminate`.

**Found while resolving this review — spike S1 online.** certvalidator stops at the first "good". With a certificate that declares both an OCSP responder and a CRL DP, the collection pass obtained the OCSP "good" and **never fetched the CRL**, so a published permanent revocation could not reach the definitive pass. The E5a protection against S1 only worked for *supplied* evidence.
- **Fix:** in the collection pass, `assess_certificate` also calls `GuardedFetchers.collect_crls` for every certificate on the path that declares a CRL DP. It uses the same fetcher, the same URL cache and the same budget; a source that cannot be obtained stays missing.
- **Test:** `test_collected_crl_revocation_is_not_hidden_by_a_collected_ocsp_good`. Without the fix the result is `valid`; with it, `failed / REVOKED`.

**Failed collection.** A failure of the collection pass (`ValidationExecutionError`, or exceeding the network budget `ENGINE_REVOCATION_TOTAL_TIMEOUT_MS`) no longer aborts the validation. The definitive evaluation still runs over what was gathered (`test_a_failed_collection_still_evaluates_the_gathered_evidence`, for PDF and certificate validation). The overall `validation_timeout_seconds` still covers both phases.

**Cost:** online validation runs the signature checks twice (collection and definitive). CPU only; the network is used once. Not in scope: modifications and later revisions (E6).

## E5-REV-03 — Cumulative budget
**Verdict: confirmed (partially).**

**Evidence:** in `_request`, the per-response check ran **before** the chunk was added to the cumulative budget.
- The chunk that caused a rejection was therefore never counted.
- An exhausted budget only failed the next chunk, not the next attempt.

The overshoot per oversized response was at most one chunk (64 KiB). Successive oversized responses were still bounded by the 20-attempt limit, but each one could deliver up to its per-response limit plus one uncounted chunk.

**Fix** (`network/client.py`, `_Budget`):
- `count_raw` counts **every body chunk the stream delivers, first**, including the one that then causes a rejection. `count_decoded` counts only kept bytes.
- `take()` refuses **every new attempt** once the raw or decoded budget is exhausted, before connecting.
- `Content-Length` is checked against the per-response limit **and** against the remaining cumulative budget; a body that would not fit is refused **unread**. The early protection is preserved.

**What exactly is counted:**
- **Counted:** HTTP body bytes as delivered by aiohttp's stream (after chunked de-framing; there is no decompression).
- **Not counted, and not part of the guarantee:**
  - status line and headers (bounded by aiohttp's parser limits);
  - chunk framing;
  - TLS and TCP overhead;
  - request bytes and DNS;
  - read-ahead that aiohttp buffers for a connection but never hands over (bounded per connection; each connection is closed after its response).
- **Overshoot of the counters:** at most one chunk (64 KiB) per in-flight request; at most 4 in flight.

**Tests:**
- `test_the_chunk_that_causes_a_rejection_is_counted`
- `test_an_exhausted_byte_budget_refuses_new_attempts`
- `test_declared_length_beyond_the_remaining_budget_is_refused_unread`
- `test_repeated_oversized_responses_cannot_bypass_the_budget`
- `test_cumulative_byte_budget_is_shared_by_concurrent_requests` (its bound is now "limit + one chunk per in-flight request")

### Final review — definitive exhaustion (head `566d2cb`)
**Verdict: confirmed (two gaps).**

**Evidence, reproduced before the fix:**
1. `fetch()` called `budget.take()` before waiting for the process slot and the per-validation semaphore. A request that was **waiting** while another one exhausted the raw budget then **connected**: the lab server received it, and it was refused only afterwards, by the `Content-Length` check.
2. `count_decoded()` rejected the excess without recording the exhaustion. With a decoded limit lower than the raw limit, the next attempt was still allowed.

**Fix** (`network/client.py`, `_Budget`):
- **Definitive flag:** `exhausted` is set by `count_raw` and by `count_decoded` as soon as either budget is exceeded. It is definitive for that validation, whatever the relative values of the two limits.
- **`ensure_open()`:** refuses once `exhausted` is set or either counter has reached its limit. It is called by `take()` (no new attempt) and again **right before `_request()`**, after every wait, without counting the attempt again.
- **Decoded counter:** the rejected excess is still not counted as delivered, because it was never handed over.

**Tests:**
- `test_a_waiting_request_never_connects_after_the_budget_is_exhausted[semaphore|process-slot]`:
  - the waiting request never connects (the server sees only the first request);
  - each attempt is counted exactly once (`used == 2`);
  - the process slots are released.
- `test_decoded_exhaustion_before_raw_is_definitive`: once the decoded budget is exhausted, no later request connects. The rejected bytes are counted as raw (`raw == 1200`) but not as delivered (`decoded == 600`).

**Mutations:**
- **C38** (`take()` does not check exhaustion), **C48** (no re-check before connecting) and **C49** (decoded exhaustion not recorded) are detected.
- **C50** (raw exhaustion not recorded in the flag) is **equivalent**: the raw counter itself already exceeds its limit, so `ensure_open()` refuses anyway. The flag is a redundant guard for that path, and C50 is reported as equivalent, not counted.

## E5-REV-04 — Cancellation of DNS and Happy Eyeballs
**Verdict: no defect found.** The behaviour is confirmed by tests. One part remains a documented limitation.

**Evidence:**
- With `use_dns_cache=False`, aiohttp awaits `resolver.resolve` directly, without shielding it (`connector.py`, `_resolve_host`).
- Cancelling the fetch therefore cancels the `await` inside `GuardedResolver.resolve`. Nothing after the `await` runs:
  - no resolution is recorded;
  - no candidate is produced;
  - no connection starts.

**Test `test_cancelled_dns_resolution_never_connects`:** the lookup runs in an executor thread, like `getaddrinfo`, and cannot be interrupted. The fetch is cancelled while the thread is pending, and the thread finishes afterwards. The test checks that:
- the late answer was never recorded;
- no socket was created and the server saw nothing;
- the process slot and the semaphore were released.

**Test `test_multiple_candidates_are_each_checked_and_failed_sockets_closed`** (deterministic, several candidates): the resolver returns `127.0.0.2` (nothing listening, so the kernel refuses) and `127.0.0.1`. The test checks that:
- both candidates were pre-checked and created through the guarded socket factory;
- aiohttp moved to the second one;
- **every** socket created, the refused one and the used one, is closed afterwards.

"No forbidden candidate reaches `connect`" is covered by the NET-R02 tests (four layers).

**Limitations:**
- Cancelling the coroutine does **not** interrupt the system DNS resolution: `getaddrinfo` keeps running in its thread until it returns. Its result is discarded. The thread itself is bounded only by the system resolver's own timeouts, not by ours.
- A real Happy Eyeballs race between two *reachable* addresses, where the loser is cancelled mid-connect, is not reproduced. The lab cannot provide two listening addresses with controlled latency without widening the test infrastructure. Closing the losing sockets is aiohappyeyeballs' behaviour (`impl.py`, `_connect_sock` closes in `except`).

## Final verifications (requested in the review)
| Requirement | Code | Test |
|---|---|---|
| The definitive phase never accesses the network | `assess_pdf_signatures(..., collected=...)` / `assess_certificate(..., collected=...)` without `fetchers`; the context is offline whenever `fetchers is None` (AST hygiene test) | `test_two_phase_contract_of_an_online_pdf_validation` (no fetchers), hygiene tests |
| All signatures use the same explicit instant | One `moment=created` for the whole definitive call; `t` is shared by every signature | `test_two_phase_contract_of_an_online_pdf_validation`, `test_ocsp_produced_during_the_operation_is_current` |
| All supplied and collected evidence available to the definitive pass | `combined = evidence.merged(collected)` in the library context and in the classification | `test_late_evidence_revokes_an_earlier_signature`, `test_collected_crl_revocation_is_not_hidden_by_a_collected_ocsp_good`, two-phase contract (digests) |
| No provisional collection verdict used as the final decision | The services discard the collection result; only the definitive result is reported | `test_late_evidence_revokes_an_earlier_signature` (the provisional verdict was `indeterminate`, the final one `invalid`) |
| A conclusive definitive rejection is never promoted to valid | Unchanged D2 rule in `assess_certificate` / `assess_pdf_signatures` | `test_incoherent_*_never_promotes_a_library_revocation`, `test_fetched_evidence_goes_through_e5a_controls` |
| Historic validation remains offline | `online = ... and validation_time is None` | `test_historic_validation_never_fetches` |
| Collection failures do not prevent evaluating the evidence already gathered | `try/except` around the collection pass in both services | `test_a_failed_collection_still_evaluates_the_gathered_evidence` |
| An exhausted budget prevents new connections | `_Budget.take` | `test_an_exhausted_byte_budget_refuses_new_attempts` |
| Every chunk delivered by the stream is counted | `_Budget.count_raw` before any other check | `test_the_chunk_that_causes_a_rejection_is_counted` |
| Persistence records the instant actually used | `created_at` / `checked_at` = the definitive `moment` | `test_two_phase_contract_of_an_online_pdf_validation` (report and stored row) |

## C23 — Resolution
- **Original mutation:** "fetched evidence not classified" removed the block of `assess_certificate` that added `fetchers.fetched_evidence()` to the classification.
- **Why it became equivalent:** after the two-phase change, that block only ran in the collection pass, whose verdict is discarded. The definitive pass already receives the same items through `collected`. No test can tell the mutant apart, because no observable behaviour differs.
- **Resolution:** the redundant block was **removed** from the code, and C23 was **retargeted** to the control that matters: the classification of the definitive pass must use supplied **and** collected evidence (`classify_path(path, crls=combined.crls, ...)`). The mutant classifies only the supplied evidence.
  - It is detected by `test_collected_crl_revocation_is_not_hidden_by_a_collected_ocsp_good`: the library stops at the collected OCSP "good", and only the classification sees the collected revoking CRL, so the mutant returns a **false `valid`**.
  - That test is not artificial: it reproduces spike S1 with online evidence, and it was the test that exposed the missing CRL collection above.
- The original form is recorded as **obsolete/equivalent** and is not counted as a detected mutation.

## Mutations (targeted, new)
| ID | Mutation | Result |
|---|---|---|
| C23 | classification ignores collected evidence (definitive | detected |
| C37 | rejected chunk not counted | detected |
| C38 | exhausted byte budget allows new attempts | detected |
| C39 | declared length vs remaining budget unchecked | detected |
| C40 | PDF: definitive instant taken before fetching | detected |
| C41 | certificate: definitive instant taken before fetching | detected |
| C42 | PDF: collected evidence ignored by the definitive pass | detected |
| C43 | library context ignores collected evidence | detected |
| C44 | pyHanko context ignores collected evidence | detected |
| C45 | declared CRLs not collected when the library stops ear | detected |
| C46 | PDF: a failed collection aborts the validation | detected |
| C47 | certificate: a failed collection aborts the validation | detected |
| C48 | no budget re-check before connecting | detected |
| C49 | decoded exhaustion not definitive | detected |
| C50 | raw exhaustion flag not set | equivalent (not counted) |

**Final count (re-run after all the review changes, `src/` restored byte-identical after every run):**

| Battery | Detected | Equivalent | Pending |
|---|---|---|---|
| E5a | 32/32 | 0 | 0 |
| E5b | 30/30 | 0 | 0 |
| E5c | 49/49 | 1 (C50) | 0 |

The total is **111 detected, 2 equivalent, 0 pending**:
- after the final review, C38 was retargeted and C48 and C49 were added;
- the original C23 form ("fetched evidence not classified") is **equivalent/obsolete** under the two-phase architecture and is not counted (see "C23 — Resolution" above);
- C50 (the raw exhaustion flag) is equivalent, because it is a redundant guard (see "Final review — definitive exhaustion").

Mutation targets that moved with this review:
- C32 and C33 now point to `count_raw` / `count_decoded`.
- B16 is anchored to the definitive `except`, because the same `except` clause now also appears in the two collection handlers.

## Final suite results
| Check | Result |
|---|---|
| `ruff check`, `ruff format --check`, `pyright` (strict) | clean |
| Engine (`SIGNPORT_REQUIRE_OPENSSL=1`, `SIGNPORT_REQUIRE_LEGACY_ENGINE=1`) | 635 passed, 0 skipped (632 before the final budget review) |
| Protocol (P0) | 279 passed |
| `git diff --check` | clean |
| `uv.lock`, `pyproject.toml`, `packages/` | unchanged in this review |

## Residual risks
- **Responder clock skew:** an OCSP responder whose clock runs ahead of the Engine still yields `NOT_CURRENT`. This is conservative, and no tolerance is applied.
- **Collection scope:** collection is not exhaustive (see REV-02). Missing evidence is `indeterminate`, never `valid`.
- **Double evaluation:** online validation costs about twice the signature-validation CPU. It remains bounded by `validation_timeout_seconds`.
- **Budget overshoot and uncounted bytes:** byte counters may exceed their limit by one chunk per in-flight request; headers, framing and buffers are outside the guarantee (see REV-03).
- **System DNS threads:** they outlive cancellation (see REV-04).
- **Happy Eyeballs race:** a race between two reachable addresses is not reproduced (see REV-04).
