# Publication gates
- [ ] Confirm rights holder, license grants, root file scopes, SPDX/REUSE and DCO.
- [ ] Compare bundled license reference texts against official sources; resolve third-party notices and SBOM.
  - Evidence 27/11/2026: `LICENSES/Apache-2.0.txt` and `packages/protocol/LICENSE` are byte-identical to https://www.apache.org/licenses/LICENSE-2.0.txt (SHA-256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`).
  - Evidence 09/12/2026 (v0.1.0 preparation): `LICENSES/GPL-3.0-or-later.txt` is byte-identical to https://www.gnu.org/licenses/gpl-3.0.txt (SHA-256 `3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986`) and `LICENSES/CC-BY-4.0.txt` to https://creativecommons.org/licenses/by/4.0/legalcode.txt (SHA-256 `9ba9550ad48438d0836ddab3da480b3b69ffa0aac7b7878b5a0039e7ab429411`). **Open:** `LICENSES/AGPL-3.0-or-later.txt` differs from https://www.gnu.org/licenses/agpl-3.0.txt (official SHA-256 `0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0`) in whitespace only (155 lines: leading indentation and double spaces removed); the license requires verbatim copies, so replacing it with the official text needs maintainer approval.
  - Engine runtime dependency inventory recorded in `THIRD_PARTY_NOTICES.md` (v0.1.0 candidate); per-artifact SBOM still pending.
- [ ] Confirm name/brand, personal repository owner, registry names, reporting channel and store policies.
- [ ] Provide corresponding source per GPL/AGPL artifact, including build/install scripts and runtime source link as applicable.
- [ ] Validate Bird ID terms, BYOC, costs and publication of adapter; local functionality remains independent.
- [ ] Verify cryptographic policy, actual hardware, ITI validation evidence, privacy and threat model.
- [ ] Test clean installation, upgrade, backup/restore, build provenance and signed releases.
- [ ] Verify build-tool provenance beyond SHA-256 (e.g. GitHub artifact attestations for uv, pnpm and Actions) before any release; P1 E0–E2 accepted SHA-256 only.
- [ ] Authorization Foundation (P1.5): concurrency and replay tests for single-use consumption, revocation and expiration pass in CI.
- [ ] Validate the terms of the WiX Toolset version used for the MSI installer (Inno Setup contingency only).

## v0.1.0 publication prerequisites (release candidate)
- [ ] External review and approval of the release-preparation PR; separate publication authorization (tag `v0.1.0`, GitHub release marked pre-release, final notes from `docs/releases/v0.1.0.md`).
- [ ] Decide the AGPL text replacement above, the copyright holder/year in `NOTICE` and the root license scopes, or explicitly accept them as open pre-alpha publication items.
- [ ] Enable GitHub private vulnerability reporting or publish a private contact in `SECURITY.md` (currently disabled / pending).
- No package, container image or installer is published for v0.1.0.

## Gate separation
Public pre-alpha repository: confirm rights and actual license grants, notices, brand, private security reporting and absence of secrets. Production releases additionally require technical, provider (for cloud only), distribution and compliance gates above. Do not block local development on Bird ID.
