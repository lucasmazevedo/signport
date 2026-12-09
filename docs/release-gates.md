# Release and publication gates

A gate is complete only with recorded evidence. A gate is never waived silently: a requirement leaves its category only with an explicit maintainer decision recorded here. SPEC §23 items (L01–L15) are cross-referenced; SPEC §23 states that L01–L12 gate the first public distribution and that L13–L15 apply to distribution and production where relevant.

Legend: [x] completed and verified · [~] partially verified, remainder listed · [ ] open · N/A not applicable to a source-only release.

## A. Source-only v0.1.0 publication (GitHub pre-release of source code)

- [x] **Ownership (L01).** On 09/12/2026 the maintainer, Lucas Azevedo, confirmed that he holds the rights over his original contributions (decision D-R01). The declaration is `Copyright (c) 2026 Lucas Azevedo` in `LICENSE` and `NOTICE`. The Git history has a single author: 97 commits, all `Lucas Azevedo`, no co-author trailers. This is the rights holder's declaration, not a legal opinion.
- [x] **Formal license grants (L02).** On 09/12/2026 the maintainer authorized the formal grants under the approved strategy (decision D-R02); they are recorded in `LICENSE` (per-path index) and `NOTICE`. No component was relicensed, and third-party material is excluded. Component `README`/`AGENTS` files state the granted license, and package metadata agrees: `apps/engine/pyproject.toml` AGPL-3.0-or-later, `packages/protocol/package.json` Apache-2.0. SPDX headers: 158 AGPL-3.0-or-later (Engine, tools) and 13 Apache-2.0 (Protocol).
- [x] **Contribution model (L10).** DCO 1.1 sign-off, no CLA and no copyright assignment (`CONTRIBUTING.md`, `GOVERNANCE.md`). Per-file SPDX coverage is partial: Engine, Protocol and tools carry headers, documentation and configuration do not, and there is no REUSE metadata. Full SPDX/REUSE coverage remains part of L11.
- [~] **Component licensing scopes (L03).** The per-path matrix is in `LICENSE`. **Open:** root-level documents (`README*`, `SPEC.md`, `ROADMAP.md`, `CHANGELOG.md`, `AGENTS.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `GOVERNANCE.md`, `SECURITY.md`) and repository configuration (`.github/`, `.claude/`, dotfiles) have no approved scope rule. SPEC §22.1 assigns CC-BY-4.0 to `docs/` only. **Maintainer decision required.**
- [x] **Official license texts.** Evidence 27/11/2026: `LICENSES/Apache-2.0.txt` and `packages/protocol/LICENSE` are byte-identical to https://www.apache.org/licenses/LICENSE-2.0.txt (SHA-256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`). Evidence 09/12/2026:
  - `LICENSES/GPL-3.0-or-later.txt` is byte-identical to https://www.gnu.org/licenses/gpl-3.0.txt (SHA-256 `3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986`).
  - `LICENSES/CC-BY-4.0.txt` is byte-identical to https://creativecommons.org/licenses/by/4.0/legalcode.txt (SHA-256 `9ba9550ad48438d0836ddab3da480b3b69ffa0aac7b7878b5a0039e7ab429411`).
  - `LICENSES/AGPL-3.0-or-later.txt` was replaced under decision D-R03. The official text was retrieved over HTTPS from https://www.gnu.org/licenses/agpl-3.0.txt (HTTP 200, TLS verified) and copied byte for byte; `cmp` confirms they are identical. Both files have SHA-256 `0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0` (34,523 bytes, ASCII, unchanged since the earlier audit). The earlier copy differed in whitespace only.
- [~] **Third-party notices and dependency licenses (L04, L05).** The Engine runtime dependency inventory is in `THIRD_PARTY_NOTICES.md`: 38 packages, no third-party GPL/AGPL, and MPL-2.0 only in `certifi` (transitive). Protocol has no runtime dependencies. A per-artifact SBOM belongs to section B.
- [x] **Private vulnerability reporting.** Enabled under decision D-R06. `gh api repos/lucasmazevedo/signport/private-vulnerability-reporting` returned `{"enabled":false}` before and `{"enabled":true}` after the `PUT` (HTTP 204, 09/12/2026 11:55 UTC). `SECURITY.md` points to https://github.com/lucasmazevedo/signport/security/advisories/new. No other security setting was changed, and no advisory or report was created.
- [~] **Repository content and secret review (L08).** Scanned tracked files: none is a key, PFX/P12, certificate, PDF, CPF/CNPJ pattern or credential token. The two `BEGIN CERTIFICATE` matches are synthetic negative-test placeholders. ICP-Brasil roots, LPAs and policies are not in the repository, and E8 evidence is sanitized. **Open:** a scan of the full Git history (`gitleaks` or equivalent) has not been run.
- [x] **Version consistency.** Engine `0.1.0`. Protocol stays draft under decision D-R05: package `0.1.0-draft.1`, OpenAPI `1.0.0-draft.1`, `/v1`, Native Messaging `1`, namespace `https://signport.invalid/schemas/v1/`. SPEC remains 2.3.1.
- [x] **Accurate release documentation.** README EN/PT-BR, CHANGELOG, ROADMAP and the release notes drafts in `docs/releases/`.
- [~] **Build-tool provenance beyond SHA-256** (existing gate; matrix below). uv, managed Python, pnpm and the pinned Actions are verified. **Node.js is only partially verified:** CI downloads a repackaged archive without a checksum pin or attestation. **Maintainer decision required** (see "Provenance decision").
- [ ] **Brand (L09).** INPI, domain and namespace searches and a brand policy are not done. **Maintainer decision required:** complete it or accept it explicitly for a source-only pre-release.
- [ ] **Legal review (L12).** No professional legal review and no final `ADR-0001-license.md` exist. **Maintainer decision required:** complete it or accept it explicitly for a source-only pre-release.
- [ ] External review and approval of PR #45, merge, and successful `main` CI on the merge commit.
- [ ] Separate authorization for the tag `v0.1.0` and for the GitHub release, marked **pre-release**, with final notes from `docs/releases/`.

N/A for source-only: L06 (Redis/MinIO — no Compose distributed), L07 (drivers and installer — none distributed).

### Build-tool provenance matrix (audit 09/12/2026)

| Tool | Version | Source | Mechanism | Command | Result | Limitations |
|---|---|---|---|---|---|---|
| uv (CI) | 0.13.10, `x86_64-unknown-linux-gnu` | https://github.com/astral-sh/uv/releases/download/0.13.10/ | SHA-256 pin in CI (`astral-sh/setup-uv` `checksum`) + GitHub artifact attestation | `shasum -a 256`; `gh attestation verify uv-x86_64-unknown-linux-gnu.tar.gz --repo astral-sh/uv` | SHA-256 `bf65ac1a…4526c` = published `.sha256` = CI pin; SLSA provenance v1 verified, signer `astral-sh/uv/.github/workflows/release.yml@refs/heads/main`, source digest `e3e7c1ea…` | Built from a branch ref, not a tag ref |
| uv (local gate) | 0.13.10, `aarch64-apple-darwin` | same release | Attestation + binary comparison | `gh attestation verify uv-aarch64-apple-darwin.tar.gz --repo astral-sh/uv`; SHA-256 of the extracted binary vs the local binary | Attestation verified; local binary identical (`4ff271e4…2ab3`) | — |
| Python (CI) | CPython 3.13.18 (python-build-standalone 20261124, `x86_64-unknown-linux-gnu`, install_only_stripped) | `releases.astral.sh` mirror used by uv; GitHub release `astral-sh/python-build-standalone` | Release `SHA256SUMS` + GitHub artifact attestation + mirror comparison | `gh attestation verify … --repo astral-sh/python-build-standalone`; `cmp` mirror vs GitHub asset | SHA-256 `b56ceb4f…6692` matches `SHA256SUMS`; SLSA provenance v1 verified (`release.yml@refs/heads/main`); mirror byte-identical | uv's embedded checksum was not inspected independently; macOS local build not verified separately |
| Node.js (CI) | 22.19.0 linux-x64 | CI log: `actions/node-versions` release `22.19.0-17311483029` (repackaged); official https://nodejs.org/dist/v22.19.0/ | Official `SHASUMS256.txt` GPG signature + content comparison | `gpg --verify SHASUMS256.txt.sig SHASUMS256.txt` (key `5BE8A3F6C8A5C01D106C0AD820B1A390B168D356`, listed as a releaser in the nodejs/node README); `sha256` of all files in both archives | Good signature; official tarball `d36e5699…a96d` matches; the repackaged archive (`d18cbf51…2160`) has 4,670 files byte-identical to the official tarball plus an extra `setup.sh` | **No checksum pin or attestation for the archive CI actually downloads**; verification is retrospective for the current asset. The local gate used Node 22.20.0 (nvm), not verified |
| pnpm (CI) | 12.4.2 (`pnpm`, `@pnpm/exe.linux-x64`) | npm registry, via `pnpm/action-setup` | Registry signatures + npm provenance attestations | `npm audit signatures` on a scratch install | Registry signatures verified; attestations verified (SLSA provenance v1) | Local gate used Homebrew pnpm 12.4.2, not verified |
| GitHub Actions | `actions/checkout` v7.0.1, `actions/setup-node` v7.1.0, `pnpm/action-setup` v6.1.1, `astral-sh/setup-uv` v10.4.0 | GitHub repositories | Full-SHA pins + tag resolution + commit signature | `gh api repos/<repo>/git/ref/tags/<tag>`; `gh api repos/<repo>/git/commits/<sha>` | Each pinned SHA is the commit of its commented tag; each commit has a valid GitHub signature | Actions have no artifact attestations; a valid signature proves the commit came through GitHub, not a review of the action code |
| Python dependencies | `uv.lock` | PyPI | Lockfile hashes (`uv sync --locked`) | — | Integrity only | PyPI attestations (PEP 740) not verified |
| npm dependencies (Protocol, dev only) | `pnpm-lock.yaml` | npm registry | Lockfile integrity (`--frozen-lockfile`) | — | Integrity only | Registry signatures not verified |

**Provenance decision.**
- **Verified:** uv, managed Python, pnpm and the pinned Actions, which covers the tools the gate names.
- **Not verified:** a pin or attestation for the Node.js archive that CI downloads; dependency-level provenance.
- **Effect on source-only v0.1.0:** the release distributes source only, so no Node-built artifact ships; Node only runs the Protocol contract checks.
- **Required decision:** the maintainer either accepts the Node.js residual for the source-only pre-release or requires a CI change that pins the Node.js archive (a separate, authorized CI change). This audit does not mark the gate complete.

## B. Future artifact distribution (when artifacts are actually distributed)

Not applicable to v0.1.0: no package, container image, installer or extension is distributed, and none of these items is declared complete.

- [ ] Per-artifact SBOM and license map (L04, SPEC §20).
- [ ] Corresponding source per GPL/AGPL artifact, including build and install scripts and a runtime source link where applicable (L11, SPEC §22.1).
- [ ] Build provenance and artifact attestations for SignPort's own artifacts; checksums and signed releases.
- [ ] Signed binaries and installer signing; terms of the WiX Toolset version used for the MSI installer (Inno Setup contingency only) (L07).
- [ ] Distribution registries and store policies: PyPI, npm, Packagist, GHCR, Chrome Web Store and Edge Add-ons (L14).
- [ ] Package and container publication; reproducible builds where required.

## C. Production deployment

- [ ] Linux concurrency and aggregate-memory staging measurements (only development-host P95 exists; `docs/architecture/notes/P1-E10-security-hardening.md` §10).
- [ ] Deployment resource limits (cgroups/`MemoryMax`, `KillMode=control-group`) and external supervision escalating to SIGKILL.
- [ ] TLS and reverse-proxy configuration with header and body timeouts; separate Engine and Hub users; `flock` on shared storage.
- [ ] Clean installation, upgrade, backup and restore validation.
- [ ] Operational security review, threat model, privacy (LGPD) and cryptographic policy review (L15).
- [ ] Production readiness and supported-deployment documentation, including a supported platform matrix.

## D. Feature-specific and normative gates

- [ ] P1.5 Authorization Foundation: concurrency and replay tests for single-use consumption, revocation and expiration pass in CI.
- [ ] External anchoring and reconciliation of Engine state (coordinated-rollback residual risk).
- [ ] Real A3 interoperability (P2) and real hardware evidence.
- [ ] Timestamping and RT/ACT; LTV.
- [ ] Additional real ICP-Brasil CAs; redistributable trust bundle (L08 rights); ITI institutional confirmations.
- [ ] Bird ID: terms, BYOC, costs, publication of the adapter (L13); local functionality remains independent.

## Gate separation
A public pre-alpha source release needs section A. Distributing artifacts adds section B. Production use adds sections C and D. Do not block local development on Bird ID.
