# P3-D2 — contracts and host trust: implementation record

**Status: DEVELOPMENT-VALIDATED on synthetic evidence and INTEGRATED by PR #85 (branch `feat/p3-d2-contracts-host-trust`, base `c8eb6ee`, 19/12/2026). Not formally accepted.** The maintainer approved decisions D2-1 to D2-14 and the exception of plan P3 §6.3 on 18/12/2026, subject to the development gates of section 8, which passed except the items listed there as pending. Controlling plan: [plan P3](P3-browser-extension.md) §5, §6.1–§6.5, §7 D2; [ADR-0018](../architecture/ADR-0018-p3-overlap-with-p2-acceptance.md) decision 6. Development or synthetic integration is not formal P3 acceptance (D7 and an accepted P2 remain required).

| Level | State |
|---|---|
| Implemented | yes |
| Synthetically validated | yes: Protocol suite, Desktop suites on Windows and Linux, Linux mutation campaign 82/82 (section 8); automated UI evidence only |
| Integrated | yes, by PR #85 (development scope only) |
| Formally accepted | no; blocked by D7 and P2 |
| Operationally enabled | no; `StageGates.OperationalSigning` stays `false`, the PKCS#11 list stays empty |

## 1. Scope delivered

1. **Page bridge envelope** (`packages/protocol/schemas/v1/bridge/`, fixtures `fixtures/v1/bridge/`): request, response and results of envelope version 1, closed schemas; operations `detect`, `listCertificates`, `readCertificate`, `signHash` (the page never supplies `origin`); trust operations are not page operations.
2. **Request limit error contract** (P3-Q7): `RATE_LIMITED` on the new `bridge` surface of `errors/registry.json`; oversize envelopes are `INVALID_MESSAGE`. Numbers stay with each implementing stage.
3. **Protocol 2** (`packages/protocol/schemas/v1/native/protocol-2/`, fixtures `fixtures/v1/native/protocol-2/`): protocol 1 plus `getTrustStatus {issuer}` and `removeTrust {issuer, instanceId}`, an explicit extensible capability model, a reference negotiation client (`tests/support/reference-negotiation.mjs`, test-only) and the §6.5 matrix (`tests/protocol-2.test.mjs`).
4. **Host trust actions** (`apps/desktop`): `TrustActions` (Core), `WpfTrustRemovalPrompt` (Consent), protocol 2 dispatch and composition in `Program.cs`; protocol 1 answered exactly as before except `supportedProtocolVersions: [1, 2]`.
5. **§6.1 evaluation only** (§5 below). Nothing of it is implemented.

## 2. Decisions taken in this stage (approved by the maintainer on 18/12/2026)

| ID | Decision | Reason |
|---|---|---|
| D2-1 | Protocol 1 files are byte-for-byte unchanged (schemas, shared `common`/`errors` schemas, the seven fixture files); a Protocol test pins their normalized SHA-256 at `c8eb6ee` | plan §6.5 "protocol 1 does not change" made checkable |
| D2-2 | Protocol 2 schemas live in `schemas/v1/native/protocol-2/` and reuse protocol 1 `$defs` by reference | no copy that could drift; existing consumers glob `fixtures/v1/native/*.cases.json` non-recursively and are unaffected |
| D2-3 | `getVersion` is **not** a protocol 2 action: negotiation stays in the frozen protocol 1 request; a protocol 2 `getVersion` is `INVALID_MESSAGE` | one negotiation shape (SPEC §8.4); no second `getVersion` result |
| D2-4 | The protocol 1 `getVersion.capabilities` of a dual host lists protocol 1 actions only (its schema is closed); the protocol 2 action set is read with a protocol 2 `getCapabilities`, whose result adds `capabilities` | plan §6.5 "reads protocol 2 capabilities with a protocol 2 request" |
| D2-5 | Extensible capability model: names matching `^[a-z][A-Za-z0-9]{0,63}$`, unique, 1–32; an unknown name is valid and enables nothing; a client enables an action only if it implements it **and** the host lists it | §6.5 rows "unknown capability", "duplicate capability" |
| D2-6 | Protocol 2 adds **no error code**: errors are protocol 1 `NativeError`; `VERSION_UNSUPPORTED` is forbidden inside a protocol 2 envelope (its only conforming form is the protocol 1 failure); protocol 2 `requestId` is never null, so a protocol 2 request without a usable request id is refused `INVALID_MESSAGE` in a protocol 1 envelope with `requestId: null` | a new native code would change the protocol 1 `NativeErrorCode` enum |
| D2-7 | `removeTrust` outcomes: `{removed: true}`; `CONSENT_DECLINED` (cancel, close, expiry; fixed text "The removal was not approved."); `NATIVE_DISCONNECTED`; `INSTANCE_UNTRUSTED` (no record matches both issuer and instance id, or the displayed record changed before the write); `INTERNAL_ERROR` (store unreadable, inconsistent or not writable). `getTrustStatus`: `{trusted: false}` or `{trusted: true, instanceId}`; unreadable store `INTERNAL_ERROR` | INSTANCE_UNTRUSTED's registry meaning ("not in the trusted store") covers a displayed record that no longer exists as displayed |
| D2-8 | A host offers protocol 2 only where the trust actions are composed (`Program.cs`); test dispatchers without them stay protocol 1 only, so the protocol 1 golden file is unchanged | no protocol 2 without its actions |
| D2-9 | Page bridge errors use `BridgeErrorCode` = the native codes without `EXTENSION_MISSING` (an SDK reports it, no envelope carries it) plus `RATE_LIMITED`; registry `bridge` surface added to those entries; `RATE_LIMITED` origin `extension`, retryable `true` (nothing reached the host; never retried automatically) | P3-Q7 error contract; the protocol 1 `NativeErrorCode` is untouched |
| D2-10 | Bridge `VERSION_UNSUPPORTED` means only an unsupported envelope version and always carries `supportedVersions`; a native host without a common protocol is reported to the page exactly as a missing host (`HOST_MISSING`, or `host.available=false` for `detect`) | minimal disclosure: a page cannot tell an incompatible host from an absent one |
| D2-14 | A bridge refusal of an invalid request (`INVALID_MESSAGE`) or of an envelope version (`VERSION_UNSUPPORTED`) omits `operation` unless the request named a version 1 page operation; every other answer repeats it; an unknown, trust or other-version operation is never echoed | every page request has a conforming answer (security review F3) |
| D2-11 | `detect` returns extension version and host presence only (`available`, and when available `applicationVersion`, negotiated `protocolVersion`); no certificate, trust or capability data | plan §5 |
| D2-12 | Bridge certificate results reference the protocol 1 native result shapes as the maximum a page may receive; the disclosure policy reviewed before P3-D4 may narrow them | plan §5 certificate disclosure is a D4 decision |
| D2-13 | The removal window shows issuer, instance id and the number of pinned keys from the **stored** record, never key ids or thumbprints; title `SignPort — remover instalação confiada` (distinct from signing consent); focus and default on Cancel; removal enabled after 1.5 s; closes as a refusal after 120 s or on disconnection | plan §6.2 |

SPEC §8.4 still describes protocol 1 only. A SPEC text for protocol 2 and the page bridge envelope is **not** written here: it is a normative change for the maintainer to approve.

## 3. Host invariants (plan §6.2) and where they are enforced

| Requirement | Enforcement | Test (Core unless noted) |
|---|---|---|
| target by issuer **and** instance id; window only when exactly one record matches both | `TrustActions.Remove`, `Same()` | `TrustActionTests.No_window_opens_unless_one_record_matches_both_issuer_and_instance` (4 cases) |
| whole instance, never a key | protocol 2 schema and `RequestValidator2` (closed payload) | protocol fixtures "removeTrust with key id/thumbprint"; `ProtocolTests` parity; golden `keyInRemoval` |
| issuer only selects a stored record | ordinal equality, no normalization | `Status_reports_the_instance_of_a_trusted_issuer_and_nothing_else` |
| caller allow-list | unchanged `HostSession` gate before any request | `SessionTests.A_caller_that_is_not_allowed_never_reaches_the_trust_actions` |
| status: no listing, keys or thumbprints; unreadable store is an error | `TrustActions.Status`, result schema | `Status_of_an_unreadable_store_is_a_failure_never_untrusted`; result fixtures |
| native window, text from the stored record, focus on Cancel, delayed accept | `WpfTrustRemovalPrompt`, `TrustRemovalText` | `The_window_text_comes_from_the_stored_record...`; Windows `TrustRemovalWindowTests` (CI) |
| cancel, close, disconnect change nothing | `Remove` returns before `Update`; disconnect also checked under the lock | `A_declined_window_changes_nothing`, `A_disconnection_*` (2), `SessionTests.Closing_the_pipe_while_the_removal_window_is_open_changes_nothing`, Windows cancel/close/disconnect |
| every removal needs a new confirmation; repeat on absent record changes nothing | no state kept between requests | `Every_removal_needs_its_own_confirmation_and_a_repeat_changes_nothing` |
| no lock during the window; re-match the whole record (issuer, instance id, key set) under the lock; abort if changed | `TrustStore.Update` callback | `A_record_changed_while_the_window_was_open_is_left_as_it_is` (4 cases; the change itself is written by another writer while the window is open, which proves no lock is held) |
| new store = old minus exactly that record; temporary file and rename | the filter in the `Update` callback; existing `TrustStore.Update` | `Removal_confirms_the_stored_record_and_removes_exactly_it`, `Another_record_changed_while_the_window_was_open_is_kept` |
| unreadable store fails closed and is never overwritten | `TrustStore.Update` loads before writing | `A_store_that_became_unreadable_is_not_overwritten`, `An_unreadable_store_opens_no_window` |
| browser path reaches no `add`, `add-key` or HTTP client; `trust` command unreachable from a browser launch | composition and types | `ArchitectureTests.The_browser_trust_path_cannot_add_trust_or_reach_the_network`, `A_browser_launch_never_reaches_the_trust_command` |
| audit: event and result code only | `HostEvent.TrustStatus` (1011), `TrustRemoval` (1012) | `The_audit_holds_events_and_result_codes_only` |
| browser mode only reduces trust | one write, a filter of the stored list | architecture test + mutants "removal takes other records", "record not re-matched" |

`removeTrust` does not take or wait for the signing turn and adds no broad lock: the only lock is the existing trust writer lock, held for the final re-match and write.

## 4. §6.5 compatibility matrix

Client side: reference client in `packages/protocol/tests/protocol-2.test.mjs`. Host side: `ProtocolTests` (golden `apps/desktop/tests/golden/responses.protocol-2.jsonl`, validated by `validate-golden.mjs` against protocol 1 and protocol 2 schemas). The existing D1 extension client was checked against the dual-host golden answers with a temporary, uncommitted Vitest file (see §6).

| Case | Expected | Result |
|---|---|---|
| existing client, dual-version host | picks 1; nothing changes | pass: reference client; D1 extension client picks 1 (temporary check); host answers every protocol 1 request byte-identically except `[1,2]` (`A_dual_version_host_answers_protocol_1_as_before`) |
| new client, existing host | host `[1]`; trust actions unavailable, never emulated | pass: reference client reports `DRIVER_UNAVAILABLE` for both trust actions on a protocol 1 connection |
| new client, dual-version host | picks 2; protocol 2 `getCapabilities` | pass: reference client; golden line 2 |
| protocol 2 request to existing host | protocol 1 `VERSION_UNSUPPORTED` with `supportedProtocolVersions` and the request's `requestId`; client reports both lists, closes, no retry | pass: existing golden `versionUnsupported` (protocol 2 to a protocol 1 host); reference client, plus wrong-`requestId`, missing-list and null-`requestId` negatives |
| version-specific validation | protocol 2 action in protocol 1 request → `INVALID_MESSAGE` | pass: protocol schemas; `RequestValidator`; golden `trustActionInProtocol1`; `Each_protocol_refuses_the_other_protocols_requests` |
| cross-version confusion | version pinned per connection; another protocol → `INVALID_MESSAGE`, except the conforming protocol 1 `VERSION_UNSUPPORTED` | pass: reference client (4 cases); protocol 2 schema refuses `VERSION_UNSUPPORTED`; D1 client rejects every protocol 2 answer (temporary check) |
| known but unavailable action | `DRIVER_UNAVAILABLE` | pass: reference client; golden `listCertificates`/`signHash` in protocol 2 without catalog or signer |
| unknown operation | `INVALID_MESSAGE` | pass: schema, reference client, golden `unknownAction` |
| duplicate capability | rejected | pass: both versions |
| unknown capability | invalid in protocol 1; valid in protocol 2 and enables nothing | pass |
| malformed response | `INVALID_MESSAGE`, port closed | pass: reference client (6 shapes) |
| unsupported version on both sides | `VERSION_UNSUPPORTED`; client stops | pass: host `[3]`; client `[2]` versus host `[1]`; host answer to protocol 3 lists `[1,2]` |

Compatibility was preserved; no alternative had to be returned.

## 5. Evaluation of the §6.1 issuer-origin check (not implemented)

**Current behaviour, verified in source.** The Hub sets `claims.origin` and `iss` both to the installation's issuer origin and refuses an attempt recorded with another origin (`apps/hub/app/Domain/LocalAuthorization/IssueAuthorization.php`, "origin derives from the configured issuer origin"). The host checks `claims.iss` and `claims.instance_id` against the trusted record (`AuthorizationVerifier.cs`, `INSTANCE_UNTRUSTED`), `claims.origin` against the command origin (`ORIGIN_DENIED`) and `consent.instance.origin` against `claims.origin`; it never compares `claims.origin` with the record's issuer.

**What the check adds.** A trusted installation whose key signs an authorization for another origin (key misuse, a Hub defect or a future multi-origin Hub) is accepted today whenever the extension reports that origin. With the check it is refused with `ORIGIN_DENIED` before consent and nothing is consumed. It also makes trust status and removal keyed on the issuer describe exactly the origins that installation can sign for.

**Representation.** `claims.origin`, the stored issuer and the command origin are all `HttpsOrigin` (lowercase host, IDNA A-labels, no default port, no path, no trailing dot) in the claims schema, the trust store parser and the provisioner, so ordinal equality is sound and needs no normalization and no store migration.

**Effect on existing evidence.** Of the protocol vectors only "untrusted issuer" has `origin ≠ iss`, and it is refused earlier with `INSTANCE_UNTRUSTED`; its outcome does not change. `tests/integration/p2_signing.py` signs with `origin` equal to the issuer. **No supported configuration needs different origins today**, so no conflict had to be raised.

**Proposed implementation (needs its own authorization).** In `AuthorizationVerifier.Verify`, after the issuer/instance check: `claims.Origin != instance.Issuer` → `ORIGIN_DENIED` ("origin/issuer"). It runs in both verifications of the pipeline (before consent and before consumption). It is a named restriction of the current deployment model, recorded in the plan and in a code comment, **not** in a schema, the trust store format or a fixture's expected semantics, so a reviewed P3-Q12 decision can replace it (for example by a per-installation set of authorized origins from trusted CLI configuration) without a contract change.

**Proposed tests.** Issuer B with `origin` A (accepted today, refused after); `origin` with another port, explicit `:443`, uppercase and trailing-dot variants (schema-invalid, refused before the check); `consent.instance.origin` equal to the forged origin; the "untrusted issuer" vector unchanged; a Hub test pinning `origin` to `iss` (Hub change, separately authorized); `VerifierTests` and `PipelineTests` rerun; one mutant ("issuer-origin unchecked").

**Interaction with P3-Q12.** The check closes direct use by an application on another origin until P3-Q12 is decided; that is already true of the current Hub. Nothing in this stage writes the equality into schemas, the store or evidence: `getTrustStatus` and `removeTrust` take an `issuer`, and which origin the extension passes as issuer is a D3 decision.

**Recommendation.** Implement as a separately authorized, small change before D5 (the signing relay), with the tests above.

## 6. Evidence

Local (macOS, this workstation):

- Protocol: Vitest 805/805 (10 files) and Redocly lint, including the protocol 1 pins and the §6.5 matrix; `validate-golden.mjs`: 17 protocol 1 responses and 18 dual-host responses validated.
- Desktop: product projects (`Contracts`, `Security`, `Core`, `Consent`, `NativeHost` with Windows targeting) and `TestHost` build with warnings as errors; whitespace format check on every changed C# file; `eng/mutate.py --check` 82 anchors; each new mutant compiles (the CI run in section 8 is the mutation evidence).
- Extension (no product change): `pnpm run gen` regenerates **byte-identical** product validators; Vitest 571/571 (567 plus the permanent compatibility check of section 8), typecheck and Biome pass; the D1 client against the dual-host golden answers picks 1, rejects every protocol 2 answer and reads the protocol 1 `VERSION_UNSUPPORTED` with both lists.

Not run locally: the xUnit projects do not restore on macOS (NuGet signature verification stays on), so the Desktop suites, the Windows tests, `negative-controls.sh`, the mutation run and `tests/integration/p2_signing.py` ran in CI only; their results are in section 8.

**Hardware evidence pending:** the removal window's focus and visibility when a browser starts the host on Windows 11 (plan §6.2 residual, §12). Automated UI Automation evidence is not that.

## 7. Independent security review

One focused review by the `security-reviewer` subagent (read only) on `bc1872e`: no security defect in the host trust path (browser path, TOCTOU, unreadable store, disclosure, logs and out-of-scope areas verified). Findings and disposition:

| ID | Severity | Finding | Disposition |
|---|---|---|---|
| F1 | material | mutant "protocol 2 action accepted in protocol 1" was equivalent (each validator already checks its protocol number), so the mutation gate would fail | replaced by "protocol 2 action accepted in protocol 1" (protocol 1 validator) and "protocol 1 negotiation accepted in protocol 2", both killed by golden cases |
| F2 | low/material | a protocol 2 request without a usable request id was refused in a protocol 2 envelope with `requestId: null` | fixed (protocol 1 envelope); two golden cases; mutant "protocol 2 refusal without a request id" |
| F3 | material | no conforming bridge answer to a request with an unknown or trust operation | fixed (D2-14); fixtures added |
| F4 | low | `detect` description and fixture disagreed on an incompatible host | fixed (D2-10: reported as a missing host) |
| F5 | low | a byte comparison in the changed-record test could not fail; no "same key id, other coordinates" case | fixed; mutant "key coordinates not re-matched" |
| F6 | low | no test of the protocol choice on the `INTERNAL_ERROR` path; no pin on the store writers; the delay assertion of the window test is vacuous when the window appears late | store writers pinned by an architecture test; the other two stay open (the error path needs an injected failure; the window delay is hardware evidence) |
| F7 | note | `apps/extension/src/lib/errors.ts` comment on `RATE_LIMITED` is stale; trust actions are composed in every browser launch, also with signing closed (plan §6.3) | extension comment left for D3/D4 (extension not authorized here); the composition needs the maintainer's acknowledgement |

## 8. Closeout validation (18-19/12/2026)

Maintainer decisions: D2-1 to D2-14 approved; the §6.3 exception authorized (a browser-launched host composes `getTrustStatus` and `removeTrust` while `OperationalSigning` is false; caller authorization, native confirmation, exact stored-record re-match, no addition of trust or keys, no disclosure of keys, thumbprints or a list of installations). This enables neither operational signing nor page access to trust operations. D2-12 defines maximum result shapes, not an approved page certificate disclosure policy.

**Inherited P2 mutant (PR #86, main `d1d5835`).** After #84 the "late" server answered at 15 s and the mutant `consume deadline unused` cancels at 5 s + 10 s = 15 s: a tie, so the mutant survived on Linux. The answer now comes at 10 s, between the deadline and the mutant's. A delay longer than 15 s would not have worked (both clients give up first). Test file only; verified by a Linux targeted run (original passes, 59/59 mutants killed).

**Evidence on the final candidate** (run ids in the PR): every required class ran on both runners, named in the verbose test log (`STARTING` = `FINISHED`, 0 failed): `ProtocolTests` 65, `PipelineTests` 52, `ProvisioningTests` 33, `VerifierTests` 30, `TrustStoreTests` 22, `TrustActionTests` 22, `CallerPolicyTests` 22, `SchemaParityTests` 15, `ArchitectureTests` 9, `SessionTests` 5 (Core, Linux and Windows: 437 tests, 1 and 11 skipped for platform reasons outside this stage); Windows only: `NativeHostTests` 6, `FocusSpikeTests` 2, `TrustRemovalWindowTests` 5 (62 tests). Protocol suite 805/805 and `validate-golden.mjs` (17 + 18 responses). `negative-controls.sh`: 3 controls ran on each runner and failed as required. `tests/integration/p2_signing.py run` executed real signing flows (OK, REPLAY, CONSENT_DECLINED events) in the integration job. Extension unit tests 571/571 with the permanent D1-client compatibility check (`apps/extension/tests/unit/dual-host.test.ts`, test files only). Mutation campaign (Linux): **82/82 killed**, including all 23 mutants of this stage; no survivor, no equivalent or redundant mutant left in the list.

**Not run, or pending:**
- **The mutation campaign runs on Linux only**: the workflow has no Windows mutation step. This record claims no Windows mutation result. A Windows campaign would be a CI change (not made).
- Physical Windows 11 evidence of the removal window (focus and visibility when a browser starts the host). The automated UI Automation tests (5, on a hosted runner) are not that.
- The protected `chromium-runtime` job of the Browser campaign was waiting for the maintainer's approval and was not approved by the author of this change. The PR changes only extension unit-test files; the preparation job (build and artifact checks) passed.
- Package version `0.1.0-draft.3` kept: the change is additive; a bump would regenerate extension validators, which is not authorized here.
- F6: closed by ProtocolTests (protocol of an unexpected failure, 2 mutants) and by an injectable enable delay in `WpfTrustRemovalPrompt` (default unchanged; the composition line is pinned by `ArchitectureTests`). F7: the stale comment in `apps/extension/src/lib/errors.ts` stays for D3/D4.
- No delta security review: the changes after the review are tests, documentation and the constructor parameter above, which no product path uses. The one trust assumption touched is none.

## 9. Left for later stages

- **D2b** (design first, maintainer approval): revocation of in-flight operations (§6.4, P3-Q9), its guarantee, linearization point, entry identity or store generation and any store format change. D2's `removeTrust` does not wait for the signing turn and adds no broad lock; a removal committed after the pipeline's second trust read does not stop a signature (unchanged, T-16).
- **D3**: options-page onboarding and revocation, which origin is passed as issuer, origin entry and P3-Q13 (IP and loopback origins).
- **D4**: page bridge implementation, request limit numbers, certificate disclosure policy.
- **P3-Q12** stays open; §6.1 needs its own authorization.
