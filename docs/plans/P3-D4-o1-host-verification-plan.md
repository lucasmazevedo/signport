<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# P3-D4 O-1: minimum verification plan for the distribution host and the hardware acceptance host

Status: a plan. **Nothing in it was run.** No physical hardware, token, real certificate or production system is involved in the automated items, and the items marked *physical* need a separate authorization and an authorized environment. The change itself (PR #105) stays a draft and is not activated by this plan.

## A. Distribution host (`org.signport.native`, `SignPort.NativeHost`)
Goal: show that the executable that would ship composes no catalog and refuses the inventory.

| # | Check | How | Kind |
|---|---|---|---|
| A1 | The host composes no `CertificateCatalog` and passes `InventoryAccess.Refused` | `InventoryCompositionTests` (source rules: only `Program.cs` builds the dispatcher, only `Signing.cs` and the selection provider `SelectionCertificates.cs` (the native window of ADR-0021, unreachable from the dispatcher) build a catalog, the token appears only in two files) | automated, every CI run |
| A2 | `listCertificates` and `readCertificate` are answered `ORIGIN_DENIED` in protocol 1 and 2, and are listed in no capability list | `InventoryRefusalTests` (Core) | automated |
| A3 | The same through the real process | `NativeHostTests` on the Windows job against the CI build output | automated, Windows CI only; **build output, not a signed artifact** |
| A4 | The session stays open after the refusal and serves the next request | A3 plus `InventoryRefusalTests` | automated |
| A5 | The release artifact, once one exists, shows the same behavior | run A3's two requests against the installed, signed binary on a clean Windows profile; record the file hash of the binary tested | manual, after a release candidate exists (no release is authorized now) |
| A6 | No flag, file, argument or environment variable changes the behavior | the composition test above plus one manual launch with `SIGNPORT_*` variables and extra arguments set, asserting the refusal is unchanged | manual with A5 |
| A7 | Frozen protocol 1 files and protocol 2 schemas are unchanged | `git diff` of `packages/protocol` against main is empty; protocol tests green | automated |

## B. Hardware acceptance host (`org.signport.hardwareacceptance`)
Goal: show that the separate harness keeps its own composition, still enumerates, and is not part of a distribution artifact.

| # | Check | How | Kind |
|---|---|---|---|
| B1 | The harness keeps `new CertificateCatalog(` and never uses `InventoryAccess` | `InventoryCompositionTests` | automated |
| B2 | `HardwareHost` and `hardwareacceptance` appear nowhere under `src` | `ArchitectureTests` | automated |
| B3 | The harness is published only by the test workflow step and by no release or packaging step | review of `.github/workflows` and the packaging scripts for any reference to `SignPort.HardwareHost` outside the test step | manual review, once per change to workflows |
| B4 | The harness still enumerates through its own host manifest and extension | `HardwareHarnessTests` on Windows (synthetic provider where the test supports it) | automated |
| B5 | A rerun of A1-02 and A1-03 through the harness, if the evidence is to be repeated | the P2 D7b procedure | **physical**, separate authorization; not requested |

## Not covered
Any claim about hardware, A3 or PKCS#11 behavior, the real-token flows, or a distribution installer. The OperationalSigning flag stays false and the PKCS#11 allow-list stays empty throughout.

## C. Inspection of 20/12/2026 (what was actually checked, and what remains)
**Distribution-host composition (source).** `SignPort.NativeHost/Program.cs` is the only file that builds a `Dispatcher`; it composes no `CertificateCatalog` and passes `InventoryAccess.Refused`. Product sources build a catalog only in `SignPort.Core/Signing.cs` (the signing services, reached through the signing path) and in `SignPort.Cryptography/SelectionCertificates.cs` (the selection provider of ADR-0021, used only by the unwired selection service and never by the dispatcher). The refusal is an enum constant of the executable: no file, argument, environment variable or flag selects it, and `InventoryCompositionTests` scans the product sources for any other reader.

**`NativeHostTests` in CI (run 50656756546, Windows job, `SIGNPORT_ALLOW_REGISTRATION=1`).** The test `Developer_registration_allows_the_development_extension_and_removal_denies_it` finished (it is not reported as skipped) in 3.4 s; it registers the build output for the current user, launches `SignPort.NativeHost` with the development extension's origin, asserts that the first frame lists neither `listCertificates` nor `readCertificate`, that a request for either is answered `ORIGIN_DENIED` and that removal of the registration denies the origin. Also finished there: `Without_a_browser_argument_the_executable_serves_nothing`, `The_command_line_lists_the_empty_trust_store`, `A_configured_runtime_dump_stops_the_host_before_it_reads_anything` (both variables) and `A_startup_hook_from_the_environment_is_not_loaded`. The Windows job reported 71 tests, 0 skipped. The only skips in the Core run are the SoftHSM tests (module not installed on that job) and the Windows-only module-permission test; none belongs to `NativeHostTests`. Elsewhere (a developer machine without `SIGNPORT_ALLOW_REGISTRATION=1`) the registration test is skipped on purpose and is never reported as evidence.

**Separate hosts.** `SignPort.HardwareHost`, `SignPort.HardwareProbe`, `SignPort.TestHost` and `SignPort.FocusSpike` live under `apps/desktop/tests`, are referenced only by the test solution, the test workflow and documentation (no packaging or release script exists that names them), and `ArchitectureTests` forbids the strings `hardwareacceptance` and `HardwareHost` anywhere under `src`. They keep composing their own catalog and are not part of any distribution artifact. They are approved probes and harnesses, not browser-reachable products.

**Classification of the historical hardware evidence (P2 D7 / D7b).** A1-02 (enumeration) and A1-03 (fingerprint and DER) were gathered through the hardware acceptance extension and probe: they remain valid for that harness and say **nothing** about the distribution host, which no longer enumerates. The official-basis A1 and VALIDAR runs are affected only if they consumed a `certificate.json` produced by `readCertificate` in a browser. A3 and PKCS#11 are untouched (allow-list empty). None of this evidence is revalidated by this change.

**Exact remaining obligations (none run).**
1. A5 and A6: the same two requests and the environment and argument checks against a signed, installed distribution binary, when a release candidate exists.
2. B5: repeat A1-02 and A1-03 only through the separate hardware host or the probe, if the evidence must be refreshed; physical, separately authorized.
3. The extension stage must stop using `listCertificates` and `readCertificate` and use `selectCertificate`; until then no browser journey of a distribution artifact selects a certificate.
4. Decide whether PR #105 is merged (a behavior change for any client that enumerated through the distribution host) and the P2 rerun policy; not decided here.

## D. Consumers of `listCertificates` and `readCertificate` and when #105 can be integrated (22/12/2026)
Read-only inspection of `origin/main` (8acced8), the D3 candidate (PR #90, read only) and this branch. No campaign was run and the P2 evidence was neither revalidated nor discarded.

| Class | Where | Calls the action at runtime? | Effect of #105 |
|---|---|---|---|
| Product, distribution host | `Dispatcher.cs` handlers and capability lists, `Protocol.cs`, `RequestValidator*.cs` | It is the handler side | This is the change: the distribution host composes no catalog, lists neither action and answers `ORIGIN_DENIED` in protocols 1 and 2. The validators and constants stay (the actions remain in the protocol). |
| Product extension, main | `apps/extension/src` | No (no hit) | None |
| Product extension, D3 candidate (#90) | `apps/extension/src` (trust actions of protocol 2 only; "certificate" appears in comments and the generic `Operation` type) | No | None. Stage 4 must keep it so: it uses `selectCertificate`, never the two actions. |
| Product build tooling | `apps/extension/scripts/gen-validators.mjs` | Generates result validators only | None; the schemas keep the results |
| Tests, Desktop | `CertificateTests`, `ProtocolTests`, `NativeHostTests`, `HardwareHarnessTests`, golden files, `validate-golden.mjs`, `InventoryRefusalTests` (this branch) | Through the test host or a synthetic catalog | `NativeHostTests` and `InventoryRefusalTests` assert the refusal; the others use a synthetic dispatcher with a catalog, not the distribution composition |
| Tests, extension | `tests/unit/host.test.mjs`, `host-protocol2.test.mjs` (D3), `validators.test.ts`, `tests/browser/fixtures.mjs`, `tests/host/host.mjs` | Against synthetic hosts | None; they never reach the distribution host |
| Tests, protocol | `packages/protocol/tests/*`, fixtures under `fixtures/v1/native` and `bridge` | Contract checks | None; the contract still defines the actions (the bridge already refuses them) |
| Integration | `tests/integration/p2_signing.py` | Through `SIGNPORT_TEST_HOST` (SoftHSM test host) | None; not the distribution host |
| Hardware tools | `SignPort.HardwareHost`, `SignPort.HardwareExtension`, `SignPort.HardwareProbe`, `SignPort.TestHost` probes | Yes, deliberately | None; they keep enumeration under `org.signport.hardwareacceptance`, unshipped |
| Historical documents | `P2-desktop-agent.md`, `P2-D7-hardware-acceptance.md`, `P3-D2-contracts-host-trust.md`, `P3-browser-extension.md`, `CHANGELOG.md`, SPEC tables | Record of what was true | Left as written; they describe P2 behavior and its evidence |

Result: no supported flow on `main` or in the D3 candidate calls either action, so #105 breaks nothing that exists today. What it removes is the browser-facing enumeration that ADR-0021 O-1 decided to remove.

**Conditions for integration** (all must hold; none is a physical campaign except where noted):
1. The maintainer decides the behavior change of #105 and the P2 rerun policy (open decision, section C item 4).
2. The branch is synchronized with `main` after the Desktop dispatcher wiring (#113) and the targeted Desktop run is green again; `Program.cs` is the file both touch, and the result must still compose no catalog in the distribution host while composing the selection service.
3. The D3 integration and the stage 4 extension keep using `selectCertificate` and never `listCertificates` or `readCertificate` (to be checked on the stage 4 diff; no code needs to change before that).
4. The hardware acceptance host and its documentation stay the only place that enumerates; any physical P2 re-run (A1-02, A1-03) must use that host, which this change does not touch.
5. Not required for merging the code, required before any release claim: items A5 and A6 against a signed, installed distribution binary (physical or release evidence, separate authorization).
