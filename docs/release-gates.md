# Release and publication gates

A gate is complete only with recorded evidence. A gate is never waived silently: a requirement leaves its category only with an explicit maintainer decision recorded here. SPEC §23 items (L01–L15) are cross-referenced; SPEC §23 states that L01–L12 gate the first public distribution and that L13–L15 apply to distribution and production where relevant.

Legend:

- [x] verified, with evidence
- [~] partially verified; the remainder is listed
- [R] accepted residual risk (explicit maintainer decision, scope stated)
- [D] explicitly deferred (explicit maintainer decision, scope stated)
- [B] blocked by external evidence or by a pending maintainer decision
- [ ] still open
- N/A not applicable to a source-only release

Maintainer decisions of 09/12/2026: D-R01 ownership, D-R02 formal grants, D-R03 official AGPL text, D-R05 draft contract versions, D-R06 private vulnerability reporting, D-R08 Node.js provenance in CI, D-R09 preliminary brand research and policy, D-R10 deferral of professional legal review, D-R11 licensing of root files and configuration, D-R12 Git-history secret scan, D-R13 accepted dependency-provenance residual risk.

## A. Source-only v0.1.0 publication (GitHub pre-release of source code)

> Recorded on 14/12/2026: the [v0.1.0 pre-release](https://github.com/lucasmazevedo/signport/releases/tag/v0.1.0) was published on 09/12/2026 (tag on `efd3bd9`, no assets). The checklist below is the state at preparation and is not updated retroactively: the repository holds no record of the separate publication authorization, so that item stays unticked. This publication authorizes no further release.

- [x] **Ownership (L01).** On 09/12/2026 the maintainer, Lucas Azevedo, confirmed that he holds the rights over his original contributions (decision D-R01). The declaration is `Copyright (c) 2026 Lucas Azevedo` in `LICENSE` and `NOTICE`. At the audit the Git history had a single author: 97 commits, all `Lucas Azevedo`, no co-author trailers. This is the rights holder's declaration, not a legal opinion.
- [x] **Formal license grants (L02).** On 09/12/2026 the maintainer authorized the formal grants under the approved strategy (decision D-R02). They are recorded in `LICENSE` (per-path index), `NOTICE` and `REUSE.toml`, and consolidated in [ADR-0001](architecture/ADR-0001-license.md). No component was relicensed, and third-party material is excluded. Component `README`/`AGENTS` files state the granted license, and package metadata agrees: `apps/engine/pyproject.toml` AGPL-3.0-or-later, `packages/protocol/package.json` Apache-2.0. SPDX headers: 159 AGPL-3.0-or-later (Engine, tools, including `tools/ci/install-node.sh`) and 13 Apache-2.0 (Protocol).
- [x] **Contribution model (L10).** DCO 1.1 sign-off, no CLA and no copyright assignment (`CONTRIBUTING.md`, `GOVERNANCE.md`, ADR-0001).
- [x] **Licensing scopes (L03).** Decision D-R11 (09/12/2026) approved the matrix for root documents and repository configuration, in addition to the component scopes (no approved component license changed). The matrix is in `LICENSE`, `REUSE.toml` and ADR-0001 §5. Inventory of the 322 tracked files plus the new files of this change:
  - All files fit an approved category.
  - `CODE_OF_CONDUCT.md` was inspected: it is an original two-line draft with no upstream template or attribution, so it is root documentation (CC-BY-4.0).
  - `THIRD_PARTY_NOTICES.md` is original prose that lists third-party components without quoting their notice texts, so it is root documentation (CC-BY-4.0).
  - `docs/references/icp-brasil/sources.json` is an original manifest that stores no third-party file. `docs/architecture/notes/evidence/P1-E10-p95.json` is original measurement data. Both are under `docs/`.
  - No existing SPDX header conflicts with the matrix: the 158 + 13 existing headers are all inside their component's scope.
  - `NOTICE` (formal copyright declaration): the maintainer authorized CC0-1.0 for its original project-authored text only (09/12/2026). The dedication does not extend to the components, referenced licenses, third-party material or trademarks.
- [x] **SPDX/REUSE metadata (part of L11).** `REUSE.toml` (REUSE Specification 3.3, `version = 1`) has five annotations with paths that do not overlap. Each uses `precedence = "closest"`, so per-file headers stay authoritative. Validation: `reuse` 6.3.0 from PyPI, installed in an isolated uv-managed Python 3.13.18 virtual environment from a hash-locked requirements file (`reuse==6.3.0`, sdist SHA-256 `5a6ca437057c07ca22a67256520e2783ab03b5524d3a4535603c3d49e3d4b001`, 10 hash-pinned packages, `uv pip install --require-hashes`); not a project dependency. Command: `reuse lint` from the repository root. Result on the final tree:
  - Every file has copyright information.
  - 319/319 files with license information; 0 bad, 0 deprecated, 0 missing and 0 unused licenses, 0 invalid SPDX expressions; licenses used: AGPL-3.0-or-later, Apache-2.0, CC-BY-4.0, CC0-1.0, GPL-3.0-or-later.
  - **Compliant with REUSE 3.3** (after the CC0-1.0 treatment of `NOTICE`, 09/12/2026).
  - Not covered, by the specification: `LICENSES/*`, `LICENSE`, `packages/protocol/LICENSE` and `REUSE.toml`.
  - The `LICENSES/` file names (`<SPDX id>.txt`) satisfy REUSE without change.
  - Under `precedence = "closest"`, REUSE reads prose lines that quote the notice (`Copyright (c) 2026 Lucas Azevedo` in README, SPEC, CHANGELOG and similar files) as that file's copyright statement. They name the same holder and year, so the result does not change.

  Corresponding-source and per-artifact notices (the rest of L11) belong to section B.
- [x] **Official license texts.** Evidence 27/11/2026: `LICENSES/Apache-2.0.txt` and `packages/protocol/LICENSE` are byte-identical to https://www.apache.org/licenses/LICENSE-2.0.txt (SHA-256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`). Evidence 09/12/2026:
  - `LICENSES/GPL-3.0-or-later.txt` is byte-identical to https://www.gnu.org/licenses/gpl-3.0.txt (SHA-256 `3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986`).
  - `LICENSES/CC-BY-4.0.txt` is byte-identical to https://creativecommons.org/licenses/by/4.0/legalcode.txt (SHA-256 `9ba9550ad48438d0836ddab3da480b3b69ffa0aac7b7878b5a0039e7ab429411`).
  - `LICENSES/AGPL-3.0-or-later.txt` was replaced under decision D-R03. The official text was retrieved over HTTPS from https://www.gnu.org/licenses/agpl-3.0.txt (HTTP 200, TLS verified) and copied byte for byte; `cmp` confirms they are identical. Both files have SHA-256 `0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0` (34,523 bytes, ASCII, unchanged since the earlier audit). The earlier copy differed in whitespace only.
  - `LICENSES/CC0-1.0.txt` (added 09/12/2026 for `NOTICE`) is byte-identical to https://creativecommons.org/publicdomain/zero/1.0/legalcode.txt, the official plain-text form of https://creativecommons.org/publicdomain/zero/1.0/legalcode (HTTPS 200, TLS verified, ASCII, 7,048 bytes). SHA-256 `a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499`. A repeat download is identical, and `cmp` confirms the committed file is identical. It is also byte-identical to SPDX license-list-data `text/CC0-1.0.txt`.
  - Re-checked at the final audit: all earlier hashes are unchanged, and no license text was modified (`git diff 65ff34c -- LICENSES packages/protocol/LICENSE` is empty).
- [~] **Third-party notices and dependency licenses (L04, L05).** The Engine runtime dependency inventory is in `THIRD_PARTY_NOTICES.md`: 38 packages, no third-party GPL/AGPL, and MPL-2.0 only in `certifi` (transitive). Protocol has no runtime dependencies. A per-artifact SBOM belongs to section B.
- [x] **Private vulnerability reporting.** Enabled under decision D-R06. `gh api repos/lucasmazevedo/signport/private-vulnerability-reporting` returned `{"enabled":false}` before and `{"enabled":true}` after the `PUT` (HTTP 204, 09/12/2026 11:55 UTC). The setting was re-checked and is still enabled. `SECURITY.md` points to https://github.com/lucasmazevedo/signport/security/advisories/new. No other security setting was changed, and no advisory or report was created.
- [x] **Repository content and secret review (L08, source-release scope).**
  - Tracked files: none is a key, PFX/P12, certificate, PDF, CPF/CNPJ pattern or credential token. The two `BEGIN CERTIFICATE` matches are synthetic negative-test placeholders. ICP-Brasil roots, LPAs and policies are not in the repository, and E8 evidence is sanitized.
  - **Git history (D-R12, 09/12/2026):** see "Git history secret scan" below. No genuine secret was found and no finding is unresolved.
  - Still open, as a feature gate (section D): redistribution rights for trust bundles and normative artifacts.
- [x] **Version consistency.** Engine `0.1.0`. Protocol stays draft under decision D-R05: package `0.1.0-draft.1`, OpenAPI `1.0.0-draft.1`, `/v1`, Native Messaging `1`, namespace `https://signport.invalid/schemas/v1/`. SPEC remains 2.3.1: D-R11 fills the scope that §22.1 and L03 had left open, and no requirement changed.
- [x] **Accurate release documentation.** README EN/PT-BR, CHANGELOG, ROADMAP and the release notes drafts in `docs/releases/`.
- [x] **Build-toolchain provenance in CI** (existing gate; D-R08; matrix below). uv, managed Python, Node.js, pnpm and the pinned Actions are verified. Since this change, CI installs Node.js only from the official distribution and enforces a pinned signing key, the signed checksum manifest and the archive SHA-256 before extraction. `actions/setup-node` is no longer used.
- [R] **Dependency publisher provenance (D-R13).** Accepted as a residual risk **for the source-only v0.1.0 pre-release only**: Python dependency publisher provenance is not verified through PyPI attestations (PEP 740), and npm publisher provenance is not verified for every transitive dependency. Lockfile integrity stays mandatory and enforced: `uv sync --locked`/`uv run --locked` (hashes in `uv.lock`) and `pnpm install --frozen-lockfile` (integrity in `pnpm-lock.yaml`), with exact pins unchanged. This acceptance does not cover unpinned dependencies, checksum mismatches or compromised packages, and it does not extend to future distributed artifacts or production releases, which must reassess provenance, SBOM and supply chain (section B).
- [B] **Brand (L09).** Preliminary research (D-R09) is in [docs/brand/L09-preliminary-search.md](brand/L09-preliminary-search.md), and the policy is in [BRAND.md](../BRAND.md). **Blocked, not resolved.** A materially similar name is in use: "Signport" by Knowit is a Swedish eIDAS e-signature and identification service with a PDF/XML signing API. A UK SIGNPORT application (UK00004284225, classes 9 and 42 among others) was also reported. INPI, WIPO, UKIPO and TMview could not be queried (interactive session or CAPTCHA). **Maintainer decision required** on the name, and on manual searches of the official databases. No registration, purchase or reservation was made.
- [D] **Legal review (L12).** [ADR-0001](architecture/ADR-0001-license.md) is final (D-R10, D-R11). **No professional legal review has taken place.** The maintainer explicitly deferred it for the source-only v0.1.0 pre-release (D-R10). This deferral is not a legal opinion or a trademark clearance. The review remains required before artifact distribution (section B), any commercial distribution and production use (section C).
- [ ] External review and approval of PR #45, merge, and successful `main` CI on the merge commit.
- [ ] Separate authorization for the tag `v0.1.0` and for the GitHub release, marked **pre-release**, with final notes from `docs/releases/`.

N/A for source-only: L06 (Redis/MinIO — no Compose distributed), L07 (drivers and installer — none distributed).

### Git history secret scan (D-R12, 09/12/2026)

- **Tool:** Gitleaks 8.30.1, the official GitHub release `gitleaks/gitleaks` v8.30.1 (tag commit `83d9cd684c87d95d656c1458ef04895a7f1cbd8e`), asset `gitleaks_8.30.1_linux_x64.tar.gz`.
  - Its SHA-256 `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb` matches the release's `gitleaks_8.30.1_checksums.txt` (SHA-256 `061476c21adaf5441516f96f185c1a4706a83cd6329b9b38762271b3d4a52fae`).
  - Limitation: the project publishes no signature or GitHub artifact attestation (the attestations API returned 404), so integrity rests on the release checksums obtained through the authenticated GitHub API.
  - It was run from a scratch directory and is not a project dependency.
- **References:**
  - Local repository: 16 refs, namely 6 local branches (`main`, `chore/prepare-v0.1.0` and 4 `feat/*`) and 10 remote-tracking branches. There were no tags and no stash. Six detached worktrees left by earlier sessions point to commits that are already reachable.
  - Server: a fresh `git clone --mirror` in a scratch directory holds 22 refs, namely 10 branches, 11 `refs/pull/*/head` and 1 `refs/pull/*/merge`.
  - Nothing was merged, pruned or rewritten.
- **Commands** (`umask 077`, reports in a private `mktemp -d` outside the repository):
  - `gitleaks git --log-opts="--all" --redact=100 --report-format json …` on the mirror: 117 commits reachable, 116 scanned, 7.37 MB, about 1 s.
  - `gitleaks git --log-opts="--all --reflog" --redact=100 …` on the local repository: 119 commits (98 reachable from refs, plus 21 only in local reflogs), 7.47 MB, about 1 s.
  - Exit status 1 (findings present) in both scans.
- **Findings:** 67 in each scan, at the same locations. All are synthetic or false positives, and **0 are unresolved**. No allowlist or exclusion was added.
  - 54 `jwt`: synthetic JWS test vectors in `packages/protocol/fixtures/v1/**` and `apps/engine/tests/contract/test_p0_contracts.py`. All 26 distinct tokens have issuer `https://*.example.invalid`, kid `synthetic-2026-11-a`, `unknown-kid` or none, and were produced by `scripts/generate-crypto-fixtures.mjs` with ephemeral keys that are never written. No private JWK member is present.
  - 13 `generic-api-key`, all false positives: synthetic idempotency keys in Engine tests (`test_e10_isolation.py`, `test_http_review.py`), a synthetic policy identifier (`test_e7b2_rollback_publication.py`), a library name in a SPEC table and argument names in `tools/engine-research/interop/external_signer.py`.
- **Content of this change:** `gitleaks dir --redact=100` on the final working tree, before the commit. It found the same false-positive locations plus one more: `generic-api-key` on the pinned SHA-256 of the public Node.js signing-key file in `tools/ci/install-node.sh`, which is a public digest and not a secret. 0 unresolved.
- **Limitations:**
  - Objects that are unreachable and outside the reflog, server-side objects not advertised as refs, deleted forks and GitHub caches were not examined.
  - Matched values were redacted in the reports and were never published. The reports were kept outside the repository and were not committed or uploaded.

### Build-tool provenance matrix (audit 09/12/2026; Node.js re-verified and enforced in CI on 09/12/2026)

| Tool | Version | Source | Mechanism | Command | Result | Limitations |
|---|---|---|---|---|---|---|
| uv (CI) | 0.13.10, `x86_64-unknown-linux-gnu` | https://github.com/astral-sh/uv/releases/download/0.13.10/ | SHA-256 pin in CI (`astral-sh/setup-uv` `checksum`) + GitHub artifact attestation | `shasum -a 256`; `gh attestation verify uv-x86_64-unknown-linux-gnu.tar.gz --repo astral-sh/uv` | SHA-256 `bf65ac1a0af10f92c522d91ac096c7c0a39657647b155577e7836c2cbbb4526c` = published `.sha256` = CI pin; SLSA provenance v1 verified, signer `astral-sh/uv/.github/workflows/release.yml@refs/heads/main`, source digest `e3e7c1ea…` | Built from a branch ref, not a tag ref |
| Python (CI) | CPython 3.13.18 (python-build-standalone 20261124, `x86_64-unknown-linux-gnu`, install_only_stripped) | `releases.astral.sh` mirror used by uv; GitHub release `astral-sh/python-build-standalone` | Release `SHA256SUMS` + GitHub artifact attestation + mirror comparison | `gh attestation verify … --repo astral-sh/python-build-standalone`; `cmp` mirror vs GitHub asset | SHA-256 `b56ceb4f…6692` matches `SHA256SUMS`; SLSA provenance v1 verified (`release.yml@refs/heads/main`); mirror byte-identical | uv's embedded checksum was not inspected independently |
| **Node.js (CI)** | 22.19.0, `linux-x64` | Official https://nodejs.org/dist/v22.19.0/node-v22.19.0-linux-x64.tar.gz | `tools/ci/install-node.sh` (D-R08), see "Node.js CI verification" below | `bash tools/ci/install-node.sh "$RUNNER_TEMP/node-v22.19.0"` | Archive SHA-256 `d36e56998220085782c0ca965f9d51b7726335aed2f5fc7321c6c0ad233aa96d` (pinned; equal to the signed manifest entry). The manifest signature is good, by primary key `5BE8A3F6C8A5C01D106C0AD820B1A390B168D356`. This matches the earlier retrospective evidence (`d36e5699…a96d`, same key) | The trust basis is the releaser listing in the nodejs/node README together with the nodejs/release-keys repository, both on GitHub. Key rotation requires a reviewed update of the pins |
| pnpm (CI) | 12.4.2 (`pnpm`, `@pnpm/exe.linux-x64`) | npm registry, via `pnpm/action-setup` | Registry signatures + npm provenance attestations | `npm audit signatures` on a scratch install | Registry signatures verified; attestations verified (SLSA provenance v1). CI now also fails unless `pnpm --version` is `12.4.2` and package scripts resolve the verified `node` | — |
| GitHub Actions | `actions/checkout` v7.0.1, `pnpm/action-setup` v6.1.1, `astral-sh/setup-uv` v10.4.0 | GitHub repositories | Full-SHA pins + tag resolution + commit signature | `gh api repos/<repo>/git/ref/tags/<tag>`; `gh api repos/<repo>/git/commits/<sha>` | Each pinned SHA is the commit of its commented tag; each commit has a valid GitHub signature. `actions/setup-node` (v7.1.0) was removed by D-R08 | Actions have no artifact attestations; a valid signature proves the commit came through GitHub, not a review of the action code |
| Python dependencies | `uv.lock` | PyPI | Lockfile hashes (`uv sync --locked`) | — | Integrity verified on every install | **[R] D-R13:** PyPI attestations (PEP 740) not verified |
| npm dependencies (Protocol, dev only) | `pnpm-lock.yaml` | npm registry | Lockfile integrity (`--frozen-lockfile`) | — | Integrity verified on every install | **[R] D-R13:** publisher provenance not verified for every transitive package |
| Composer (Hub CI) | 2.11.4 `composer.phar` | https://getcomposer.org/download/2.11.4/composer.phar | SHA-256 pin + GitHub release attestation (`composer/composer`, `release.yml`, `refs/tags/2.11.4`, commit `d55fa03e…`) | `tools/ci/verify-composer.sh` | Verified before first execution; fails closed | PGP signature is supplementary only (verified in A0-S; no independent trust anchor), not a CI gate |
| GitHub CLI (Hub CI verifier) | 2.106.1 `linux_amd64` | GitHub release archive | Pinned archive and binary SHA-256; the binary is byte-identical to the one authenticated through GitHub's signed APT repository (key `7F38BBB59D064DBCB3D84D725612B36462313325`) | `tools/ci/verify-composer.sh` | Wrong-commit negative control must fail | Development and pre-alpha CI only; publisher and verifier share GitHub; trust root fetched by `gh` over TUF |
| Hub base images | PHP 8.4.29, PostgreSQL 18.7 (`linux/amd64`) | Docker Official Images | Approved platform-manifest digests (plan §29.7; the PHP one replaced for the security release of 17/12/2026 and accepted by the maintainer on 29/12/2026: [record](architecture/notes/hub-php-8.4.29.md)) | `docker build`, `docker run` by digest | Digest-pinned | **[R] M-A06:** no publisher signature; development and pre-alpha CI only |
| Hub Debian packages | `libpq5` 17.12-0+deb13u1, `libicu76` 76.1-4, `unzip` 6.0-29+deb13u1 (build: `libpq-dev`, `libicu-dev`) | snapshot.debian.org `20261220T000000Z` | HTTPS, apt signature verification, exact top-level versions and a checked full inventory (`apps/hub/tools/dpkg-inventory.txt`); `Check-Valid-Until` disabled for the historical snapshot only | `apps/hub/docker/Dockerfile` | Inventory must equal the reviewed list | Compiled extensions are not bit-for-bit reproducible |
| Hub PHP dependencies | `apps/hub/composer.lock` (126 packages) | Packagist, GitHub zipballs | Staged install + committed vendor manifests; the reviewed tree was compared with `git archive` of every locked commit | `apps/hub/tools/install-dependencies.sh` | Matched | **[R] pending D-A15:** transitive publisher provenance; not covered by D-R13 |
| Hub web dependencies (MVP-1) | `apps/hub/pnpm-lock.yaml` (262 packages) | npm registry | Lockfile integrity (`--frozen-lockfile`), `deps:check`, recorded hashes (`apps/hub/web-graph-approval.json`) | `pnpm run deps:check` | Consistent; **approved by the maintainer for development only** on 19/12/2026 (MD-04) | **[R]** not covered by D-R13: signatures and attestations listed, not verified; no third-party notices in the built bundle (required before distribution). See `apps/hub/DEPENDENCIES.md` |
| PostgreSQL (macOS development only) | zonky embedded binaries 18.7.0 | Maven Central | SHA-256 pin in `tools/dev/pg18.sh` | `tools/dev/pg18.sh setup` | Matches the published checksum | Third-party build; checksum from the same origin, no signature verified; never used in CI or distribution |
| uv (local gate, this audit) | 0.13.10, `x86_64-unknown-linux-gnu` | same release | Binary comparison with the CI-pinned archive | `sha256sum` of the downloaded archive; `cmp` of the extracted binary with the local binary | Archive `bf65ac1a…4526c` = CI pin; local binary byte-identical | Earlier local gates used `aarch64-apple-darwin` (attestation verified then) |
| Node.js (local gate, this audit) | 22.19.0 linux-x64 | Official archive installed by `tools/ci/install-node.sh` into a scratch directory | Same as CI | as CI | Protocol checks ran with the verified runtime first on `PATH` (`process.execPath` checked). The local nvm `node` 22.19.0 binary is byte-identical to it | Earlier local gates used nvm Node 22.20.0, not verified |
| pnpm, Python (local gate) | pnpm 12.4.2 (user install); uv-managed CPython 3.13.18 | — | — | — | — | **Not independently verified** on the development host; local gates are not equivalent to the verified CI toolchain |

**Node.js CI verification (D-R08).** `tools/ci/install-node.sh` runs in the `protocol` job before any Node code. It fails closed at the first failed check, and nothing is extracted or executed before every check below has passed:

1. It fetches the release-signing public key from `https://raw.githubusercontent.com/nodejs/release-keys/481637f813e912c4aa3622d7964ab426c97b8e8d/keys/5BE8A3F6C8A5C01D106C0AD820B1A390B168D356.asc`, a pinned commit of the official nodejs/release-keys repository (MIT; not stored in this repository). The key file's SHA-256 must equal `5115095e2f8010c75da052ecb1cfb3af630e084f0f8daa93a863557b01b0f90a`.
2. In an empty, isolated GnuPG home, the keyring must hold exactly the primary key `5BE8A3F6C8A5C01D106C0AD820B1A390B168D356`. The nodejs/node README at commit `1beb398481a6ce4f0faa5bda1682cc23e1194d06` lists this key as a releaser key (Antoine du Hamel), and it is the key named in the signature's issuer fingerprint.
3. `SHASUMS256.txt.sig` must be a good signature over `SHASUMS256.txt` (manifest SHA-256 `de2602986573174f8815e5c66a157950132166113edddd9124c30784303ede31`), and `VALIDSIG` must name that primary key.
4. The signed manifest must contain exactly one entry for the archive, equal to the pin.
5. The archive's SHA-256 must equal the pin.
6. Only then is the archive extracted, and `node --version` must be `v22.19.0`.

The bin directory is prepended through `GITHUB_PATH`. The next step fails unless `command -v node` and `process.execPath` resolve to the verified binary, `node --version` is `v22.19.0` and `pnpm --version` is `12.4.2`. After `pnpm install --frozen-lockfile`, it also fails unless `pnpm exec node` resolves to the verified binary. No cache is used, and the checkout keeps `persist-credentials: false`.

Regression evidence (local, 09/12/2026, temporary inputs only):

- **P1:** download over the network: verified, and `v22.19.0` installed.
- **P2:** pre-downloaded files: verified.
- **N1:** deliberately wrong pinned checksum, in a temporary copy of the script: `signed manifest SHA-256 differs from the pin`, exit 1, destination not created.
- **N2:** modified manifest entry: `manifest signature verification failed`, exit 1, destination not created.
- **N3:** extra line appended to the manifest: signature failure, exit 1.
- **N4:** archive with one byte appended: `archive SHA-256 mismatch`, exit 1, before extraction.
- **N5:** manifest re-signed with an ephemeral synthetic key: signature failure, exit 1.
- **N6:** substituted key file: `signing key SHA-256 mismatch`, exit 1.
- **N7:** destination not empty: refused.
- **Protocol checks with the verified runtime:** OpenAPI lint valid, 281 tests passed.

**Provenance summary.**

- **Verified toolchain:** uv, managed Python, Node.js (enforced in CI), pnpm and the pinned Actions.
- **Dependency integrity:** verified by the lockfiles on every install.
- **Independently verified publisher provenance for dependencies:** none claimed.
- **Accepted residual risk [R] D-R13:** dependency publisher provenance, for the source-only v0.1.0 pre-release only.
- **Not verified:** local pnpm and the local managed Python on the development host.

## B. Future artifact distribution (when artifacts are actually distributed)

Not applicable to v0.1.0: no package, container image, installer or extension is distributed, and none of these items is declared complete.

- [ ] Per-artifact SBOM and license map (L04, SPEC §20).
- [ ] Corresponding source per GPL/AGPL artifact, including build and install scripts and a runtime source link where applicable (L11, SPEC §22.1).
- [ ] Build provenance and artifact attestations for SignPort's own artifacts; checksums and signed releases.
- [ ] Signed binaries and installer signing; terms of the WiX Toolset version used for the MSI installer (Inno Setup contingency only) (L07).
- [ ] Distribution registries and store policies: PyPI, npm, Packagist, GHCR, Chrome Web Store and Edge Add-ons (L14).
- [ ] Package and container publication; reproducible builds where required.
- [ ] Professional legal review (L12) before the first artifact or commercial distribution; the D-R10 deferral covers only the source-only v0.1.0 pre-release.
- [ ] Dependency publisher provenance (PyPI attestations, npm provenance) reassessed for each distributed artifact; the D-R13 acceptance does not extend here.
- [ ] Brand decision (L09) settled before publication in registries or stores under the SignPort name.

## C. Production deployment

- [ ] Linux concurrency and aggregate-memory staging measurements (only development-host P95 exists; `docs/architecture/notes/P1-E10-security-hardening.md` §10).
- [ ] Deployment resource limits (cgroups/`MemoryMax`, `KillMode=control-group`) and external supervision escalating to SIGKILL.
- [ ] TLS and reverse-proxy configuration with header and body timeouts; separate Engine and Hub users; `flock` on shared storage.
- [ ] Clean installation, upgrade, backup and restore validation.
- [ ] P1.5: durable recovery of the `consume_outcome_unknown` audit (plan P1.5 §32.2). Today the record is best effort by the consume execution; the deviation from §12.2/§15.4 is accepted for development and explicitly authorized pre-alpha only (maintainer, 12/12/2026).
- [ ] P1.5 → **P5, mandatory before production:** operator-maintained issuer allow-list for certificate labels (plan §18.2.1); until then every label reads `unlisted CA`. Deferred at the PR #55 acceptance; assigned at the A9 acceptance (13/12/2026); owner: maintainer.
- [ ] P1.5: PostgreSQL server logging configured so that statements, parameters and error details do not reach logs with personal data or session identifiers (the Hub sanitizes only its own output).
- [ ] P1.5: scheduled deletion of consent manifests (terminal + 30 days) and of non-witness Engine observations (30 days) (plan §18.2.1, §32.4).
- [ ] Operational security review, threat model, privacy (LGPD) and cryptographic policy review (L15).
- [ ] Professional legal review (L12) completed before production use.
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
