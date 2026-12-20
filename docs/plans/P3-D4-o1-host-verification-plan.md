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
