<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# P3-D5 readiness matrix (22/12/2026)

Status: survey only. D5 (`signHash` wiring and operational signing) is **not** implemented or authorized; `OperationalSigning` stays false and the PKCS#11 allow-list empty. Source of the controls: `docs/plans/P3-D5-prerequisites.md` §1 to §3, ADR-0019, ADR-0020, ADR-0022, the H-1 policy. "Existing code" was read on `origin/main` at `8acced8` plus the Desktop selection work; "automated evidence" is what CI runs today. Nothing here was run on hardware.

Legend: **Dev** = blocks D5 development/integration; **Prod** = blocks production. "Synthetic" = can be built and tested now with synthetic data only. "External" = needs hardware, a legal or normative decision, or a person outside the code.

## D5-LAB physical run and corrections (2026-12-27)

This section supersedes the statuses below. Integrated in main: the `signHash` relay (#132), selection withdrawal (#133), the decision record and matrix (#134), the synthetic acceptance host (#135), the rotation rehearsal and online-consumption guard (#136), a test fix (#137), the laboratory finalization with the real Engine (#138), the Windows laboratory (#139) and two regression tests (#140). `OperationalSigning` stays false and the PKCS#11 allow-list empty.

### Physical run, as reported by the maintainer

One assisted journey on Windows 11 with Chrome, synthetic data only, on `a92202a2` **with local adjustments to the laboratory**. Extension and Desktop connected, the synthetic certificate selected, web and native consent given, signature completed, PDF published and downloaded, and the download revalidated by the Engine: `status completed`, `decision valid`, `trust_bundle_version lab-2026.12`. SHA-256 of the signed PDF: `b0bc8ba6a9f9ab78fee2224d88e29abd1970d966d0818c90993f834e080fee2e`. The evidence was collected with a temporary correction of the `collect` query. The database reports: attempts signed 1; selections revoked 1 and accepted 1; validation reports valid 1. The operator withdrew the certificate and selected it again during the run, which explains the two receipts.

This is a successful synthetic journey with local adjustments. It does **not** show that `a92202a2` works as published: it did not. Still pending: a reproduction from a clean clone on the SHA that carries the corrections, without local changes, and confirmation that the browser profile was a new one.

| Found on Windows | Cause | Correction and regression check |
|---|---|---|
| Shell scripts with CRLF | clones made before `.gitattributes` keep the old endings | `lab.ps1 check` restores them in a clean clone; CI converts two before `up` |
| Blank page | behind Caddy the Hub built `http` URLs, refused by the page's own policy | `IssuerScheme`: HTTPS from the configured issuer origin, never from a forwarding header; `IssuerSchemeTest`; `lab.ps1 health` checks the page |
| Sign-in blocked | same cause, in redirects | same |
| No certificate selection | no `SIGNPORT_CONSOLE_ORIGIN` | the laboratory sets a Console host name of its own; `LabScriptTest` |
| `collect` failed | it read `selection_receipts.status`, which does not exist | status comes from the authorization; `LabScriptTest` and CI run the query |

Two selection receipts with one signed attempt are expected here: since migration `000047` a request keeps the receipt of a withdrawn selection, and at most one selection of a request is pending or accepted.

### Second physical run: clean clone (2026-12-27), as reported by the maintainer

Windows 11 build 26300, Docker 29.10.2, commit `27689c99999514e19729984ba2739e5d0591525f` (#143) without local changes, synthetic data only. The journey completed and the evidence was collected by the script as published: attempts signed 1; selections accepted 1; validation reports valid 1, `trust_bundle_version lab-2026.12`. SHA-256 of the signed PDF: `351e0e7f4d3e6e584a562383bd4a8e2380101ba1e8ef59f6d94d4e67989bb0ba`. `valid` is the Engine's decision under the synthetic PKI, not ICP-Brasil conformity.

This closes the reproduction left pending above. The maintainer confirmed on 27/12/2026 that the Chrome profile was a new one.

### Formal acceptance of D5-LAB (27/12/2026)

The maintainer accepted D5-LAB, in the synthetic scope only, on `27689c99999514e19729984ba2739e5d0591525f`, provided that every documented criterion is met. Each one, from ADR-0024 and "What each milestone needs" below:

| Criterion | Met by |
|---|---|
| Real integration of Hub, page, extension, Desktop and Engine | relay (#132), acceptance host (#135), real Engine finalization (#138) |
| Windows laboratory setup | #139, with the corrections of #142; CI on Windows in each change |
| One recorded run, with the PDF validated and downloaded | both physical runs above; the second on a clean, unchanged clone and in a new browser profile |
| Synthetic certificates and trust only | the laboratory's own PKI; the acceptance host refuses any other certificate |
| Rotation rehearsal and online-consumption guard | #136, in the Hub suite of the Full Milestone CI |
| Full Milestone CI | run 52197196924 on the accepted commit, 0 surviving mutants |

What the evidence does not show, stated so that the acceptance is not read as more: the physical runs are the maintainer's report with the script's output, not an automated check; and Targeted CI `extension` last ran on `dedb243b`, before a change that touched the Hub only.

This acceptance does not authorize D5-OPERACIONAL, nor any real signature.

### Synthetic rehearsals of the pilot host (ADR-0025, PR #145, integrated on 29/12/2026)

Two physical runs by the maintainer on Windows 11 (10.0.26300.0, Docker 29.10.2), with a synthetic certificate, document and accounts. The results are the maintainer's report with the script's output.

| | CNG key | CAPI type 1 key |
|---|---|---|
| Commit | `cc52f71fc9f0231080f9f142f68191c56965b318` | `30690f21593a0753cddd3d095dd859afb7cbefaa` |
| Database | attempt `signed` 1, selection `accepted` 1, validation `valid` 1 | the same |
| Engine | `completed`, `valid`, `lab-2026.12`; the eight applicable checks passed, timestamp not applicable | the same |
| PDF, SHA-256 | `5ab57dde04f33b937c1c889323f5272338ffa3f3a36c1d591190bdd4de038b0d` | `66f4f457e46024deae6fdc3ad7b22ae63f3c16d31bf5aa116b8f9a34f9efd80e` |
| Synthetic certificate, SHA-256 | `51d723c65e70bcb26c7425a5dfe6eb55c9c2953c3c9592bb987c2b67f0737dff` | `41bb3f261f9b600e019ba6431775b00f05e2dfffaa35338dc22b3dcb990aa50a` |
| Cleanup | complete after the pilot's browser was closed; the first `stop` found its profile in use | complete, no error |

Between the two commits neither the product nor the pilot host changed: only the kind of synthetic key, the review shown before the approval, and tests. After them the pilot host gained the lock for one authorized certificate and the scripts a new cleanup; the product's sources are the same. Those additions have automated tests only.

**Which provider signed.** What the store records and what signs are two things. In the second run the certificate names `Microsoft Enhanced Cryptographic Provider v1.0`, type 1. The host asks .NET for the key, and .NET 10 asks Windows with `CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG`, which uses CNG only; the recorded CSP is tried only if that fails. The type 1 provider has no SHA-256 of its own, so a valid SHA-256 signature is consistent with the CNG path alone. This is an inference from the code and the result: the host's log records outcomes, not the provider. Windows tests in PR #145 check it directly, and passed on Windows Server 2025 on 28/12/2026 (Targeted CI run 52268162774, `8585931d`): for keys recorded under CNG, CryptoAPI and the type 1 provider, the object that signs is CNG's (`RSACng`) and names the recorded provider, and the type 1 provider, asked by itself, signs SHA-1 and refuses SHA-256 (`NTE_BAD_ALGID`). That run as a whole failed, on an older test that pinned how many tests its child process runs; the count is corrected afterwards. How CNG serves such a key underneath is internal to Windows and is not claimed here.

**Automated on Windows since then.** On `b7d02edee7f4626b3aa0e869c7205b4682c5b28d` the Laboratory verification (run 52272737687) passed on `windows-2025` in Windows PowerShell 5.1 and PowerShell 7, with synthetic certificates only: a certificate already in the store is used and stays, with its private key; what an interrupted run leaves behind, reproduced at three moments, is cleaned up or reported, and a second cleanup is safe; another certificate and a session longer than one hour are refused. The interruption itself was not provoked, and the refusal of an expired session is covered by the portable tests, not here. This is not a run of the maintainer's machine, and the authorization of one real certificate (ADR-0025, amendment of 28/12/2026) came after it.

Neither run authorizes a real certificate.

### First signature with a real certificate (ADR-0025, 01/01/2027)

One authorized signature, by the maintainer on Windows 11, as reported with the script's output and the ITI's report. The report and the file stay with the maintainer, because they carry the holder's data.

| | Result |
|---|---|
| Commit | `dd6ca95b4ecf4369bddf63f66df15be06c41bde7` |
| Database | attempt `signed` 1, selection `accepted` 1, validation `valid` 1 |
| Certificate | ICP-Brasil A1 of a legal person, already in Windows; `eligibility` had shown its key as CAPI type 1 |
| ITI VALIDAR (conformity verifier 2.33.2, document validator 3.5.5) | approved on 01/01/2027, 22:37 (America/Sao_Paulo): one signature, one anchored; certification path, asymmetric cipher and digest approved; structure conforms; no alert |
| Policy and attributes | `PA_PAdES_AD_RB_v1_3.der`; policy identifier, content type, signing certificate v2, message digest and signature dictionary valid |
| Certificates in the report | four, each with "Assinatura" true and "Expirado (LCR)" false |

The ITI's report states an **offline** source of verification, so it is not evidence of an online revocation check. The pilot's official basis configures the Engine for online revocation and only `valid` is published; that the lists were fetched in this run is inferred from that, not read from a log. This is one certificate, one provider and one document; it accepts neither D7b nor D5-OPERACIONAL.

### Mutation campaign

No complete Hub campaign had passed since `aec2a742` (20/12): later runs were not made, and on `a92202a2` it stopped at a stale anchor left by #133. Run in full locally, it also had fourteen survivors: mutants of functions that migrations `000031`, `000040` and `000041` redefine, which changed nothing. They now target the definition in force and are killed. The campaign is split into four CI jobs: the last passing `hub` job took 111 of its 120 minutes.

| Milestone | State | Evidence and what is missing |
|---|---|---|
| D5-LAB implementation | integrated, with the corrections (#142) and the journey revision (#143), main `27689c99` | development and testing only; accepted 27/12/2026 |
| D5-LAB automated validation | passed on `27689c99` (27/12) | Full Milestone CI `signing-path` (run 52197196924; `hub` in four jobs of 149 mutations, 0 survivors). Targeted CI `extension` last ran on `dedb243b` (run 52165887087), before #143, which changed only the Hub; by design the full mode leaves out `extension` and `browser-acquisition`; no automated run covers Docker Desktop, the `Root` store prompts or the native windows |
| D5-LAB physical demonstration | succeeded (27/12) without local changes | repeated the same day on a clean clone of `27689c99`, unchanged, in a new browser profile |
| D5-OPERACIONAL | blocked | revocation per instance (decided, not implemented); Windows 11 window, provider and token with a real browser; trust directory audit; H-1 legal validation and enforcement; tamper-evident audit with alerts; KMS or HSM; signed installed binary; explicit authorization |

A D5-LAB result does not conclude D5 and enables nothing.

## Reconciliation (2026-12-27, main 92292e7c)

Superseded by the section above. Since `ac86b6b3`: the signing routes and their contract (#129, #130), the dispatch on attempt start and the signer pages (#131). Targeted CI `hub` and `integration` passed on main at `92292e7c`. The relay of `signHash` in the extension is in pull request #132, not on main. The synthetic acceptance host does not exist. No signature has crossed browser, Desktop and Engine. Full Milestone CI has not run, nothing ran on hardware, and `OperationalSigning` stays false.

### Controls named by the prerequisites as a gate on the signing relay

| Control (§1) | State | What is missing |
|---|---|---|
| Trust directory ACL, owner, reparse refusal | implemented (#125), CI on Windows | physical audit; decision on reparse ancestors |
| Stop issuing; refuse consumption and receipts of outstanding and revoked or retired `kid` | implemented (#124, #130): key revocation withdraws selections, cancels attempts and blocks consumption | instance = Hub installation (decided, not implemented: [plan](P3-D5-instance-revocation.md)) |
| Key rotation with a documented operator procedure | partial | procedure and end-to-end rehearsal |
| Hub signing key in a KMS or HSM class control | not implemented | required for D5-OPERACIONAL and production; waived for the synthetic laboratory only ([ADR-0024](../architecture/ADR-0024-p3-d5-laboratory-and-operational-milestones.md)) |
| Short lifetime, atomic online consumption, no offline mode | implemented | architecture guard against an offline mode |
| Tamper-evident audit and alerts; redacted Desktop logs | partial | no hash chain or external sink, no alerts |
| Native consent, no PIN storage, gates closed | implemented | physical evidence |
| Fail-closed store reported as inconsistency | implemented, validation pending | physical observation |

Merging the relay is therefore a maintainer decision to proceed ahead of the partial controls. With the product host composing no signer, it releases no signature.

### What each milestone needs (ADR-0024)

| Milestone | Requirements | Today |
|---|---|---|
| D5-LAB | relay (#132); synthetic acceptance host (#135); Windows laboratory setup; one recorded run Hub, page, extension, Desktop, Engine with the PDF validated and downloaded; rotation rehearsal; online-consumption guard; Full Milestone CI | met on `27689c99`; formally accepted 27/12/2026, synthetic scope only |
| D5-OPERACIONAL | revocation per instance; Windows 11 window, provider and token with a real browser; trust directory audit; H-1 validation; tamper-evident audit with alerts; KMS or HSM; explicit authorization | blocked by decision and environment |
| Production (beyond D5) | signed and installed binary (O-1), installer and update channel, incident and operator documents | blocked by decision |

A D5-LAB result does not conclude D5.

## D5 round update (2026-12-26, main ac86b6b3)

This table supersedes the statuses below. The Hub changes (#124) and the Desktop changes (#125) are on main. Targeted CI passed on main: desktop (Windows and Linux) on 1709a49; Hub and integration on ac86b6b3, after the dependency update of #127. Full Milestone CI has not run. Nothing here was run on hardware, and `OperationalSigning` stays false. The decisions for a synthetic end-to-end signature were accepted as design direction, with nothing implemented yet, in [ADR-0023](../architecture/ADR-0023-p3-d5-synthetic-signing-and-page-contracts.md).

| id | Requirement | Status | Note |
|---|---|---|---|
| 1 | Trust directory ACL and owner | implemented, validation pending | #125; Windows tests ran in CI; physical audit in [the procedure](P3-D5-trust-directory-audit.md). Refusing every reparse ancestor awaits a maintainer decision |
| 2 | Temporaries and reparse points | implemented, validation pending | #125, as above |
| 3 | Revocation of an instance | partial | #124: receipts and start refuse revoked keys. No per-instance revocation state exists (decision) |
| 4 | Outstanding authorizations refused | implemented, validation pending | #124: selection receipts and start refuse revoked and retired keys. Key revocation does not yet withdraw accepted selections or block consumption for attempts already started (decision) |
| 5 | Rotation and retirement of kid | partial | No end-to-end re-enrollment rehearsal, no operator procedure |
| 6 | Online single consumption, short lifetime, no offline mode | partial | No architecture guard against an offline mode |
| 7 | Hub key in KMS or HSM (production) | blocked by decision | |
| 8 | Tamper-evident audit, alerts, redacted logs | partial | #124 adds selection events; no hash chain, no alerts |
| 9 | Native consent, no PIN storage | implemented, validation pending | Physical evidence missing |
| 10a | H-1 holder enforcement | pending | |
| 10b | H-1 legal and normative validation | blocked by decision | |
| 11 | Windows 11 window, provider and token | blocked by physical environment | |
| 12 | Signed installed binary refuses inventory (O-1) | blocked by decision | Needs a signing certificate and an installer |
| X1 | Gates closed: `OperationalSigning`, empty PKCS#11 list | implemented and verified | |
| X2 | Fail-closed store reported as inconsistency | implemented, validation pending | |
| X3 | Production controls (profiles, updates, registration, multi-user, incident and operator documents) | pending | |
| issuer | Origin equals issuer | implemented and verified | #109 |
| ADR-0019 | Release gate, store format 2, pin ids | implemented and verified | #89 |
| ADR-0020 | Separate Console origin | implemented, validation pending | Enforced for selection only |
| ADR-0022 | Selection authorization and receipt | implemented, validation pending | Development and testing only |

Totals (20): 3 implemented and verified; 7 implemented, validation pending; 4 partial; 2 pending; 3 blocked by decision; 1 blocked by physical environment. The D3 Windows campaign listed in the prerequisites §3 was run and accepted with the merge of PR #90.

## D4 update (2026-12-25, main e627446)

The entries below retain the original survey baseline except where updated. The handoff (#110) limits worker digest bookkeeping to correlation. It cannot prove single use or consent. The dispatcher (#113) exposes selection only on protocol 2 with the trust actions and selection service composed. The Desktop checks authorization for signing selection and rechecks trust before disclosure. A selection does not authorize a signature.

- The Hub laboratory path (#117, #118) issues a selection JWS, accepts a receipt transactionally and binds the leaf fingerprint to the request. The key is ephemeral and the service is testing-only. This does not establish holder identity, operational key custody or possession.
- The distribution host inventory change (#105, decision O-1) is merged: the distribution host composes no catalog and answers `listCertificates` and `readCertificate` with `ORIGIN_DENIED`; only the dedicated acceptance host keeps enumeration. A signed, installed distribution binary has not been checked (O-1 A5/A6).
- D3 Windows evidence, extension stage 4, App integration and the physical selection window remain separate gates. A synthetic lifecycle diagnostic cannot satisfy the physical selection or signing gates. No D5 work or release is authorized.

## 1. Trust directory ACL and ownership
- **Requirement:** the trust directory, `trust.json`, `trust.anchor`, `trust.lock` and temporaries are user-only, owner checked, in non-roaming LocalAppData, checked at every read in the browser-launched host.
- **Component:** Desktop (`SignPort.Security`, `TrustStore`; `TrustCommandLine`).
- **Existing code:** atomic writes, anchor, lock and recovery (`TrustStore`); ACL, owner and reparse checks exist only for the PKCS#11 module path (`Pkcs11Modules`), **not** for the trust directory.
- **Automated evidence:** store behavior on Linux and Windows; a Windows ACL test exists for module files, none for the trust directory.
- **Physical evidence:** an ACL and owner audit on a real Windows 11 profile (roaming/redirection/sync-client cases).
- **Missing:** the whole check, in the browser host.
- **Dev:** blocks. **Prod:** blocks. **Now with synthetic data:** yes (temporary directories, reparse points and junctions created in the Windows job). **External:** only the roaming/redirection audit.

## 2. Temporary files and reparse points
- **Requirement:** temporaries created with the restrictive ACL, in the same directory, never followed through junctions, symlinks or reparse points; stray temporaries cleaned.
- **Component:** Desktop `TrustStore`.
- **Existing code:** `CleanStrayTemporaries` and temp-then-rename writes; no reparse refusal for the trust directory.
- **Automated evidence:** recovery and stray-copy tests (mutants killed).
- **Physical evidence:** none beyond item 1.
- **Missing:** reparse/junction refusal, ACL on temporaries.
- **Dev:** blocks. **Prod:** blocks. **Synthetic:** yes (Windows job). **External:** no.

## 3. Revocation of an instance
- **Requirement:** the Hub stops issuing for an instance **and** refuses consumption and receipts for outstanding authorizations; the Desktop removal (`removeTrust`) remains local only.
- **Component:** Hub (authority/operating mode), Desktop (local removal).
- **Existing code:** Hub `SuspendAuthority`, `StageGate`/`AuthorizationAction` operating-mode checks on issue and consume; Desktop `removeTrust` with native confirmation and G1 pin identity.
- **Automated evidence:** Hub tests of the operating mode and consume; Desktop removal and re-enrollment tests.
- **Physical evidence:** none required.
- **Missing:** to be confirmed by the Hub session that a revoked instance refuses consume **and selection receipts** for already issued tokens (limit (b) of M4). The laboratory ledger is internal. Outstanding-token refusal still needs verification at the deployed receipt boundary.
- **Dev:** blocks (consume part); receipts block the selection stage. **Prod:** blocks. **Synthetic:** yes. **External:** operator procedure text.

## 4. Refusal of pending authorizations
- **Requirement:** outstanding signing (up to 300 s + 30 s) and selection (180 s + skew) authorizations are refused at consume/receipt after revocation or kid retirement.
- **Component:** Hub.
- **Existing code:** consume checks status and `exp` with the Hub clock (`ConsumeAuthorization`).
- **Automated evidence:** consume refusal tests for operating mode; per-case coverage of "revoked while outstanding" to be confirmed.
- **Physical evidence:** none.
- **Missing:** end-to-end refusal at the receipt boundary for each outstanding state, including key retirement. The laboratory ledger alone cannot establish this.
- **Dev:** blocks. **Prod:** blocks. **Synthetic:** yes. **External:** no.

## 5. Rotation and retirement of kid
- **Requirement:** key rotation with a documented operator procedure; retired `kid` tokens refused; Desktop re-enrolls through the trust command.
- **Component:** Hub (keys), Desktop (provisioning).
- **Existing code:** Hub commands `GenerateKey`, `ActivateKey`, `RotateKey`, `QuarantineKey`, `RetireKeys`, `RevokeKey`; Desktop provisioning and pins.
- **Automated evidence:** Hub key lifecycle tests; Desktop provisioning tests.
- **Physical evidence:** none.
- **Missing:** an end-to-end rehearsal (rotate, outstanding token refused, Desktop re-enrolled) on synthetic data, and the written operator procedure.
- **Dev:** blocks (rehearsal). **Prod:** blocks (procedure). **Synthetic:** yes. **External:** the procedure needs an owner.

## 6. Atomic online consumption
- **Requirement:** consume before `signHash`, atomically, no offline mode (limit (d)), Hub clock for `exp`.
- **Component:** Hub (`ConsumeAuthorization`), Desktop (`HttpConsumeClient`, pipeline order).
- **Existing code:** both; the Desktop pipeline consumes after consent and before any key use.
- **Automated evidence:** `ConsumeTests`, `PipelineTests`, Hub consume tests, integration job with real flows (synthetic).
- **Physical evidence:** none.
- **Missing:** a guard that no offline consumption path can be added (architecture test on the pipeline), already partly covered by order tests.
- **Dev:** satisfied apart from the guard. **Prod:** satisfied apart from the same. **Synthetic:** yes. **External:** no.

## 7. Protection of the Hub's keys
- **Requirement:** the Hub signing key protected by KMS or an HSM-class control.
- **Component:** Hub infrastructure.
- **Existing code:** key management commands and sealing keys; no HSM/KMS integration found in `apps/hub`.
- **Automated evidence:** key lifecycle tests with software keys.
- **Physical evidence:** the deployment's key custody.
- **Missing:** a decision and an implementation for custody (infrastructure phase P8).
- **Dev:** does not block development with synthetic keys. **Prod:** blocks. **Synthetic:** the interface only. **External:** yes (provider/HSM decision).

## 8. Audit and alerts
- **Requirement:** append-only or tamper-evident Hub audit; alerts for receipts on unknown or superseded `jti`, consumption under a revoked instance or retired kid, "already used"; Desktop logs redacted.
- **Component:** Hub (`Domain/Audit`), Desktop `HostLog`.
- **Existing code:** audit events with retention pruning (minimum days); Desktop redacted log with fixed vocabulary.
- **Automated evidence:** Hub audit tests; Desktop log tests.
- **Physical evidence:** none.
- **Missing:** tamper evidence (chain or external sink), the alert rules and their tests.
- **Dev:** partly blocks (events for the named cases). **Prod:** blocks. **Synthetic:** yes for events; alert delivery needs infrastructure. **External:** alert channel and on-call.

## 9. Consent
- **Requirement:** native consent for every signature; the selection window distinct from the signing and removal windows; no PIN storage.
- **Component:** Desktop `SignPort.Consent`, `Consent.cs`, `Selection.cs`.
- **Existing code:** signing consent window, trust-removal window, selection window with issuer and fingerprint.
- **Automated evidence:** UI-automation tests of the windows on Windows; text tests; no PIN or key opened by the selection (tests and architecture rules).
- **Physical evidence:** focus, keyboard, screen reader, a real browser, real provider (Windows 11).
- **Missing:** the physical campaign.
- **Dev:** physical evidence blocks D5 integration; **Prod:** blocks. **Synthetic:** UI-automation already done. **External:** a person on Windows 11 (same campaign as D3).

## 10. H-1 holder policy
- **Requirement:** `expected_cpf` direction approved; legal, normative and operational validation before any real CPF; Hub-side enforcement through the Engine.
- **Component:** Hub, Engine; policy text.
- **Existing code:** policy document only (`P3-H1-holder-identity-policy.md`); no enforcement implemented.
- **Automated evidence:** none yet (a test matrix is specified in the document).
- **Physical evidence:** none.
- **Missing:** the enforcement (stage 5, MVP-4b session) and the validation.
- **Dev:** the enforcement blocks browser signing; a synthetic-CPF implementation can proceed. **Prod:** blocks (legal validation). **Synthetic:** the enforcement, with synthetic CPFs only. **External:** yes (legal, LGPD, normative).

## 11. Physical evidence
- **Requirement:** Windows 11 evidence of the window, the real provider and a real or dedicated test certificate; D3 human campaign (#90).
- **Component:** Desktop, extension, a person.
- **Existing code:** hardware acceptance host and procedures (unshipped).
- **Automated evidence:** none can replace it.
- **Missing:** the campaigns.
- **Dev:** blocks D5. **Prod:** blocks. **Synthetic:** no. **External:** yes.

## 12. Signed distribution
- **Requirement:** a signed, installed distribution binary that refuses the inventory (O-1 A5/A6), code signing, installer review, refusal of downgrade to pre-gate hosts, integrity of the native-messaging registration (HKCU path and `allowed_origins`).
- **Component:** Desktop packaging (P8), infrastructure.
- **Existing code:** developer registration scripts only; build-output evidence (`NativeHostTests` runs on the Windows job, 0 skipped).
- **Automated evidence:** registration test on build output.
- **Missing:** signing, installer, update channel.
- **Dev:** does not block (development uses the dev host). **Prod:** blocks. **Synthetic:** no. **External:** yes (certificate for code signing, release process).

## Summary
- **Can be implemented now with synthetic data:** 1, 2 (Desktop trust directory hardening, Windows job), 3 and 4 (Hub refusal of outstanding tokens, apart from the receipt endpoint), 5 (rotation rehearsal), 6 (offline-consumption guard), 8 (audit events), 10 (enforcement with synthetic CPF).
- **Needs hardware or an external decision:** 7, 9 (physical part), 10 (validation), 11, 12.
- **Order that unblocks D5 development:** 1 and 2, then 3 to 5, then the controls of 6 and 8; the physical items 9 and 11 gate integration, not development.
