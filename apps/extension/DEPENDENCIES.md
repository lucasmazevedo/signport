# Extension dependency, licence and provenance assessment (P3-D1)

Assessed on 14/12/2026 against `pnpm-lock.yaml` and `dependencies.json`. Not a legal review and not an acceptance: unresolved items go to the maintainer (P3-Q10, P3-Q11).

## Coverage

The pnpm 12 lockfile has two YAML documents and both are read by a strict reader (`scripts/lockfile.mjs`): pnpm itself (15 packages) and the project (183 packages), 198 rows. It accepts only the subset of YAML pnpm writes for lockfileVersion 9.0 and consumes every line: comments, unknown sections or fields, duplicate keys, a package without a snapshot, a snapshot or dependency without a package, an importer entry that resolves to nothing, a different document boundary or trailing content stop the run. (The previous reader let a column-zero comment open an ignored section, which hid an injected package from the gate.) Platform packages not installed on the machine are included. No Git or tarball source, override, patch or `bundledDependencies` appears in the lockfile or in the recorded inventory; every resolution has a sha512 integrity.

## What the offline check proves, and what it does not

`pnpm run deps:check` (`scripts/dependencies.mjs check`) prints: *Recorded evidence checked for consistency; publisher signatures and attestations were not cryptographically reverified during this run.* It is a consistency check. Distinguish:

| Statement | Established by | Fresh in this run |
|---|---|---|
| Lockfile structure, sources, integrity values, platform fields, direct dependencies, importers | the lockfile itself | yes |
| Every lockfile package has an inventory row and no row is extra; integrity and platform fields equal | lockfile against `dependencies.json` | yes |
| `package.json`: exact versions, no runtime dependencies, no overrides or pnpm settings, `packageManager` equals the pnpm document | manifest against lockfile | yes |
| `pnpm-workspace.yaml`: only `allowBuilds` with `fsevents: false`; nothing may build | workspace policy file | yes |
| Licence, lifecycle scripts, `bundledDependencies`, registry signature state | **recorded** from the registry by `write` (network), not re-read | no |
| Registry signatures: 198 of 198 | recorded by `write` against the registry keys fetched from the same registry; key expiry not evaluated | no |
| Provenance attestations: 94 of 198 | verified once, locally, with `sigstore` 3.1.0 (certificate chain, SCT, transparency log, subject sha512 equal to the integrity). The signer identity (repository, workflow) was **not** compared with anything. Not repeated by any script or CI | no |
| Package integrity | enforced by `pnpm install --frozen-lockfile` | at install |
| The graph is the approved one | `graph-approval.json` | yes |

Absent metadata does not prove absence: "no `bundledDependencies`" means none was recorded, and package contents were not scanned. No online verification mode exists; adding one needs a network dependency decision.

## Approved graph (P3-Q11, scoped, development only)

`graph-approval.json` **records** the maintainer's decision for this exact dependency graph; it neither authenticates nor binds the maintainer's identity, and it is **mandatory**: a missing, unreadable, `null`, `false`, `0`, empty or malformed approval makes `deps:check` fail. Fields: 198 packages (documents 15 + 183), lockfile SHA-256 `b6cb81bd6cb4a8d9b431baf270dea69f0063037780d407354ae71419d54fd12f`, inventory **file** SHA-256 (`inventoryFileSha256`, the raw bytes of `dependencies.json`) `639189aca3a9249161ed9b27677591469451b596d7363278bfd558ad7ac6b483`, inventory **normalized** SHA-256 (`inventoryNormalizedSha256`) `6ef3d008100f3cea092acab521a36a579f5849c1945a37d60cb9d862aa9bf6b5`. The normalized digest is the SHA-256 of the UTF-8 of `JSON.stringify(JSON.parse(file))` (compact, keys in file order, no trailing newline); it is **not** RFC 8785 canonicalization. Any change to the lockfile or the inventory makes `deps:check` fail until a new decision is recorded.

**Authorization boundary (D4).** Four things stay distinct: *technical graph consistency* (what `deps:check` does, offline), *package integrity during installation* (the frozen lockfile and its sha512 values), *recorded provenance evidence* (saved evidence, not reverified here) and *human maintainer authorization* (a review no file can prove). `deps:check` is a technical consistency gate, not an authorization. In CI its exit status and its positive completion line are both required (`tools/ci/require-completion.sh`), which guards only against a gate that exits 0 without running; it authenticates nothing. A candidate change can modify the lockfile, the inventory and `graph-approval.json` together and make the gate pass. What prevents that is the human decision: the maintainer must review every change to `pnpm-lock.yaml`, `dependencies.json`, `graph-approval.json`, `pnpm-workspace.yaml`, `package.json`, `DEPENDENCIES.md`, `THIRD_PARTY_NOTICES.md` and `tools/ci/` as one decision. No CODEOWNERS file, branch protection or ruleset is introduced here; `graph-approval.json` stays in the extension directory.

**Status of P3-Q11:** SCOPED DEVELOPMENT RISK ACCEPTANCE EFFECTIVE (one independent source review of `c6cd8f8..93d55bd`, 15/12/2026, confirmed the CI and dependency gates for this exact, unchanged graph). It means only that the maintainer's conditional acceptance became effective: no provenance is restored, no source-to-artifact correspondence is established, no registry signature or attestation was freshly verified, and it does not cover distribution, store publication, operational use, production, new dependencies, a changed graph, new lifecycle scripts or browser binaries outside P3-Q10. Terminology: *registry-listed attestations* (94, as the registry reports), *recorded author verification* (the saved evidence, not tracked in this repository), *fresh verification* (none was performed), *signer identity* (not verified).

The maintainer conditionally accepts the residual missing or incomplete provenance of this graph **solely** for (A) local synthetic development and (B) ephemeral isolated CI, on: the strict reader, the policy checks and accurate wording above; a frozen lockfile and verified integrity; no new lifecycle execution; a complete inventory and the actual bundled notices; reassessment on any material graph change. It acknowledges that 104 packages have no attestation; that recorded registry signatures do not show source-to-artifact correspondence; that attestation presence does not show the expected signer; that some unattested code runs during build and test (on the developer's machine in case A); and that some unattested code is embedded in the extension. It is **not** accepted for distribution, store publication, operational deployment or production, for any other dependency, for new lifecycle scripts or for unverified browser binaries (separate policy below). The v0.1.0 source-only decision is not its basis. Missing provenance is not restored by this record.

Before any distribution: stronger attestation identity verification (expected repository and workflow), a source review of the bundled `ajv` and `fast-deep-equal`, complete notices, an SBOM, the browser evidence of this stage, and a separate maintainer decision.

Unattested packages that matter most: `ajv` 8.20.0 and `fast-deep-equal` 3.1.3 (code in the shipped bundle); `json-schema-traverse` and `require-from-string` (validator generation, shape the generated code); `jiti` 2.7.0 (loads `wxt.config.ts`, so it can influence the manifest); `typescript` 6.0.3 and `ajv-formats` 3.0.1 (build and tests, not bundled: no product validator uses a format); `lightningcss` and its platform binaries and `fsevents` 2.3.3 (native code at build time; `fsevents` build denied). Compensating controls: exact lock, integrity, recorded registry signature, no lifecycle script, artifact allow-list and static checks, notices.

## Licences (declared by the registry)

MIT 146, BSD-2-Clause 13, MPL-2.0 12, MIT OR Apache-2.0 9, ISC 9, Apache-2.0 5, BSD-3-Clause 4. The MPL-2.0 rows are `lightningcss` and its platform binaries, a build tool that is not bundled.

## Classification

| Class | Content |
|---|---|
| Bundled into the artifacts | `wxt` 0.21.5, `@wxt-dev/browser` 0.3.10, `ajv` 8.20.0 (runtime helpers), `fast-deep-equal` 3.1.3; all MIT. Read from build output; `pnpm run evidence` fails on any other |
| Toolchain | pnpm 12.4.2 and its platform executables; Node.js 22.19.0 (official distribution, not in the lockfile) |
| Build and test only | everything else, including `vite`, `rolldown`, `typescript`, `vitest`, `@biomejs/biome`, `playwright-core`, `lightningcss`, `ajv-formats` |

`ajv-formats` was expected in the bundle by the plan; no schema compiled into the D1 worker needs it.

The bundled code is MIT: a distributed artifact must carry those copyright notices. D1 distributes nothing and the artifacts hold no notice file; packaging must add it. The bundler also injects its own runtime helpers into every output (Rolldown 1.3.4, MIT, esbuild-derived); they are in `THIRD_PARTY_NOTICES.md`, found by the evidence build and not part of the source-map package scan. The `wxt` package ships no LICENSE file; MIT is its declared licence only.

## Scripts and native binaries

Two packages declare lifecycle scripts and neither ran: the pnpm self-management entry (the pinned pnpm already runs) and `fsevents` 2.3.3 (denied in `pnpm-workspace.yaml`; it ships a prebuilt binary that is loaded on macOS). Prebuilt native binaries used on macOS arm64: `fsevents`, `lightningcss`, `@biomejs/cli`, `@rolldown/binding`.

## Limits of this assessment (C-06, C-07)

- **Peer dependencies**: 11 packages declare peers; the lockfile resolves them (`autoInstallPeers`). Not evaluated further.
- **Engines**: 118 packages declare `engines.node`; none has a simple `>=` bound above 22.19.0. Complex ranges were not evaluated.
- **Duplicate resolved versions** (8 names): `confbox`, `dom-serializer`, `domelementtype`, `domhandler`, `domutils`, `entities`, `picomatch`, `pkg-types`.
- **Platform packages in the graph**: 51 (23 Linux, 9 macOS, 9 Windows, the rest Android, FreeBSD and others) across `@pnpm/exe`, `@biomejs/cli`, `@rolldown/binding`, `fsevents`, `lightningcss` and `napi-windows-process-start-time`. They are **resolved** in the graph; only the ones matching a machine are installed there. Linux native binaries were not executed or verified on this macOS machine. Prebuilt native code runs at build and test time. `lightningcss-linux-x64-gnu` has no attestation.
- **WASM**: `@rolldown/binding-wasm32-wasi` 1.3.4 is in the graph; not installed or executed here.
- **Attestation identities**: the 94 attestation identities were not pinned to expected source repositories or publisher workflows. Registry signatures were not re-derived by the reviewers; the saved evidence was used.
- **Bundled code actually in the output**: `wxt`, `@wxt-dev/browser`, `ajv` helpers, `fast-deep-equal` and the bundler runtime helpers. **Executable exposure**: the service worker and popup script only.

A stronger source-to-artifact provenance assessment is a future obligation. It has not been performed.

## Browser binary (P3-Q10) — macOS archive downloaded and rejected, never executed

| Item | Value |
|---|---|
| Expected by `playwright-core` 1.64.1 | Playwright internal browser revision 1248; Chromium source revision 1706539; Chrome for Testing 156.0.8078.4 (three different identifiers) |
| macOS arm64 source | URL taken from Google's `156.0.8078.4.json` version metadata |
| Archive | 194831853 bytes; MD5 and CRC32C equal to the storage object metadata; SHA-256 `987d2f8499c87d21676f78178550cfcbfb1bb53786821e2cff46c5a7e99b58be` (computed here, not published by Google) |
| Application signature | **failed**: main executable ad hoc and linker-signed, no TeamIdentifier, no sealed resources; `codesign --verify --deep --strict` rejects the bundle; no stapled notarization ticket |
| Nested code | 17 Mach-O files: 16 ad hoc, only `libwidevinecdm.dylib` signed by Google LLC (`EQHXZ8M8AV`) |
| Gatekeeper | assessments were already disabled on the workstation, so `spctl` gives no evidence |
| Linux x64 (CI) | not downloaded; 200345244 bytes; a Linux binary has no code signature |

The approval to use this archive depended on signature and identity verification, so it was not executed. Google publishes no signed checksum or attestation for it; MD5 and CRC32C only detect transfer errors. Licence: the archive points to the Google Chrome terms (`chrome://terms`); no licence specific to Chrome for Testing was found; its stated purpose is browser automation and testing; it is not redistributed. The bundled Widevine module carries its own restrictive notice and no test uses it.

The mandatory browser evidence of D1 does not exist, on macOS or on Linux.

## Linux browser policy (P3-Q10) — decided direction, nothing acquired

The maintainer approved the direction and a narrowly scoped residual-risk policy for **Chrome for Testing 156.0.8078.4 (Playwright internal revision 1248, Chromium source revision 1706539), linux64, driver `playwright-core` 1.64.1, on an ephemeral GitHub-hosted `ubuntu-24.04` runner**, solely for the isolated synthetic development test. The absence of a publisher-signed Linux binary is conditionally accepted for that use. HTTPS authenticates the endpoint; MD5 and CRC32C only detect transfer errors; a SHA-256 taken from a first acquisition is identity pinning, and repeated matching downloads corroborate it without being publisher authentication. No publisher signature or build attestation is established. Observed at the authorized acquisition (16/12/2026 UTC, from this workstation; **proposed, not approved**: `tests/browser/approved-browser.json` stays empty until the maintainer approves a concrete identity):

| Item | Observation |
|---|---|
| Version metadata | raw `https://googlechromelabs.github.io/chrome-for-testing/156.0.8078.4.json`: version 156.0.8078.4, Chromium source revision 1706539, `linux64` `chrome` URL `https://storage.googleapis.com/chrome-for-testing-public/156.0.8078.4/linux64/chrome-linux64.zip` |
| Playwright driver | `playwright-core` 1.64.1 `browsers.json`: `chromium`, internal revision 1248, `browserVersion` 156.0.8078.4; its `ubuntu24.04-x64` definition is `builds/cft/<version>/linux64/chrome-linux64.zip` on `cdn.playwright.dev` |
| Object (GCS JSON API and response headers) | bucket `chrome-for-testing-public`, generation 1790731355934588, metageneration 1, size **200345244** bytes (matches the earlier report), MD5 `D6KeKI8XxyrsWr0noqMHcQ==`, CRC32C `pwhCQg==`, ETag `CPye75KSlZcDEAE=` (JSON API) / `0fa29e288f17c72aec5abd27a2a30771` (HTTP), created 2026-09-30T01:22:36Z |
| Download | HTTPS, certificate verified, no redirect; size, MD5 and CRC32C equal to the object metadata (transfer integrity only); SHA-256 `43fd31766c7533a02dda2ded5ad50c2f861cd5400be7509c0abad71129f79d79` (computed here, not published by Google) |
| Second acquisition | `https://cdn.playwright.dev/builds/cft/156.0.8078.4/linux64/chrome-linux64.zip` answers 307 to the **same** Google object (same generation); bytes identical (SHA-256 equal). The ESRP mirror path (`/dbazure/download/playwright/builds/cft/...`) answers 400 for this file. It is a repeat download of one object from one workstation and network, **not** independent corroboration and not publisher authentication |
| Archive | 309 entries (301 regular files, 8 directories), one top-level directory `chrome-linux64/`, no absolute or parent paths, no duplicates, no symbolic links or special files, no setuid, setgid or sticky mode, nothing encrypted; uncompressed 420921737 bytes; executable modes on 9 files (`chrome`, `chrome-wrapper`, `chrome_crashpad_handler`, `chrome_sandbox`, four `.so` files and `libwidevinecdm.so`); no licence file inside |
| Extracted tree (`tests/browser/identity.mjs` `hashTree`) | 301 files, digest `802495a348194f4f20253153737c702171749ebbd94f01b1b5e7f858fc44bafb`; extraction by a script that wrote regular files only, mode `archive & 0755`; nothing was executed. The executable bits come from the archive metadata and must be re-confirmed after the extraction used on the Linux runner |

Licence: the metadata repository `GoogleChromeLabs/chrome-for-testing` is Apache-2.0, which says nothing about the browser binary. The binary is under the Google Chrome terms; it contains Chromium open-source components and third-party code (including a Widevine module with its own notice, unused by the tests). No redistribution is authorized and the distribution obligations above remain open.

Required before any execution, none yet done: (1) exact-version official metadata verified; (2) an explicitly authorized first acquisition, outside the executing job; (3) size and transfer-integrity checks; (4) SHA-256; (5) corroboration by a second authorized acquisition or equivalent independent evidence; (6) review of the procedure; (7) the exact digest committed in `tests/browser/approved-browser.json` by the maintainer, never a placeholder; (8) archive verified against it **before extraction**; (9) safe extraction; (10) digest of the extracted tree verified before execution (`tests/browser/identity.mjs`: every file, regular files only); (11) sandbox on; (12) the discovery isolation experiment of `run.mjs` passing; (13) no production credentials; (14) network restricted during execution, **demonstrated** and not only documented; (15) honest evidence. The runner implements 8, 10, 11, 12 and 15 and fails closed without the approved entry. The rejected macOS archive must not be executed.

### Acquisition and installation policy (not executed)

Only after a separate authorization: extract safely (no absolute paths, `..`, links or special files), no setuid or setgid bits, read-only tree afterwards, no `playwright install --with-deps`, and consider `--ignore-scripts` for any installer. The browser is never installed with system privileges.

### Ubuntu sandbox (unverified)

Ubuntu 23.10+ can restrict unprivileged user namespaces through AppArmor, which can prevent the Chromium sandbox from starting on `ubuntu-24.04`. Not verified for the hosted runner. Do not use `--no-sandbox`, do not disable the sandbox, AppArmor or kernel protections. If needed, propose a narrow AppArmor profile for the exact extracted executable path, reviewed and separately authorized before use. If the sandbox and the isolation cannot coexist, stop the browser experiment and use another approved route (a different VM or runner).

### actionlint v1.7.12 (acquired and run once, 16/12/2026; not installed globally)

Official release `github.com/rhysd/actionlint/releases/tag/v1.7.12` (published 2026-03-30, not marked immutable), asset `actionlint_1.7.12_darwin_arm64.tar.gz`, 2164202 bytes, SHA-256 `aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f`, equal to the release `checksums.txt` entry and to the digest the GitHub API reports for the asset (a checksum from the same release is a transfer check, not publisher authentication). `gh attestation verify ... -R rhysd/actionlint --signer-workflow rhysd/actionlint/.github/workflows/release.yaml --source-ref refs/tags/v1.7.12 --source-digest 914e7df21a07ef503a81201c76d2b11c789d3fca --deny-self-hosted-runners` succeeded (Sigstore public good, Rekor entry, GitHub-hosted runner; the commit equals the tag target). That shows the archive was built by that workflow at that commit; it does not review the source. Licence MIT (in the archive). The extracted executable (Mach-O arm64, SHA-256 `8db11704dc296f096216db4db65d86cd7f0ebfdf4c38453a1da276b137b88388`, `-version` 1.7.12) lives in a private cache outside the repository and is invoked by explicit path.

Run: `actionlint -shellcheck= -pyflakes= -no-color` over the four tracked workflows (`milestone-ci.yml`, `quick-ci.yml`, `scaffold.yml`, `targeted-ci.yml`): exit 0, no findings. ShellCheck and Pyflakes were disabled (not installed), so shell bodies were not linted by them. actionlint checks syntax, expressions and schema; it does not show that a CI gate is complete, that a shell step fails closed, or that a remote run succeeds, and no remote CI has run.

### Isolated execution job (proposal, not enabled)

A separate job, never in the static job: `permissions: contents: read` or less; no repository or environment secrets; `actions/checkout` with `persist-credentials: false` and no token reaching the step that starts the browser (the token is not trusted merely because no secret is referenced: the step environment must be shown to hold none); no `pull_request_target`; no Docker socket, no home mounts, no operational host registration; the browser pinned as above; no cache, artifact or image-layer copy of the browser; synthetic fixtures only; evidence uploaded without any browser file. Whether the hosted runner alone gives the required isolation, and how the network is restricted during execution, is **not established** and must be shown (for example by a failing outbound probe from inside the job) before the job counts. Sequence: static Quick CI on the PR (done on every change, always green means static checks only) → the maintainer commits the approved identity → a separately authorized run of the isolated job; a `workflow_dispatch` scope must already exist on `main`, so the first evidence run, if wanted earlier, would use the PR workflow with an explicit trigger that the next authorization must specify.

### Acquisition authorization is separate from runtime authorization (decided 16/12/2026)

| Record | Role | Read by |
|---|---|---|
| `tests/browser/acquisition-identity.json` | Exact **conditionally approved** identity (version, Google object generation, archive size and SHA-256, tree inventory and digest). Marked `"authorization": "acquisition-only"`. | only `tools/ci/browser_acquire.py` |
| `tests/browser/approved-browser.json` | Runtime execution approval. **Empty**; the runner refuses to start without a complete entry. | the runner (`identity.mjs`) |

A successful acquisition changes neither file and promotes nothing. Moving the identity into `approved-browser.json` is a separate maintainer act after the Linux corroboration is accepted. The tool has no environment override, never updates the expected identity, never falls back to another version or mirror, and imports no process-launching facility; tests assert that the runner does not read the acquisition record and that the acquisition tool does not name the runtime record.

`tools/ci/browser_acquire.py` (standard library only): reads the Chrome for Testing metadata and checks version, Chromium revision and the exact URL; reads the Google object metadata (bucket, object, **generation**, metageneration, size, MD5, CRC32C); downloads the exact generation over HTTPS with certificate validation, no redirects and bounded time into a temporary file; refuses any difference in size, MD5 or SHA-256 **before** opening the archive; inspects every entry before extracting (no absolute, parent, backslash or drive paths, no duplicate normalized path, one expected root, no links or special files, no setuid, setgid or sticky bits, only modes 0644, 0755 and, as the official archive has for `deb.deps` and `rpm.deps`, 0600, nothing encrypted, expected entry inventory); extracts regular files only into a private new directory (a failed extraction removes it); recomputes the tree digest with the `identity.mjs` algorithm and checks files, bytes, digest and that the named executable is executable; writes an evidence record stating `browserExecuted: false` and `runtimeAuthorization: "none"`; any error or mismatch exits non-zero with evidence. It never runs `chrome --version` or any extracted file. Evidence records the stages (`version-metadata`, `object-metadata`, `archive-download`, `archive-verification`, `archive-inspection`, `extraction`, `tree-verification`, `evidence-validation`), the failed stage and a failure kind (`identity` for a difference from the approved identity; `http`, `tls`, `network`, `download`, `metadata`, `internal` for operational errors), always with `browserExecuted: false` and `runtimeAuthorization: "none"`; response headers are read in full (repeated `x-goog-hash` lines, comma-separated lists and case differences), conflicting or missing MD5/CRC32C or generation values fail closed, and only an allow-list of response headers is recorded. A previous evidence file is deleted before a run. The CI step prints the result to the job log and the step summary, and the step fails if the tool, the evidence write or the summary write fails. First remote run (49688270524, candidate `7d00824`): the acquisition step failed about 1.4 s after starting and the cause was **not recoverable** (only `exit code 1` reached the log); this change makes the next failure diagnosable and does not assert a cause.

CI Phase A (`browser-acquisition` job in `scaffold.yml`, `ubuntu-24.04`, `contents: read`, no checkout credentials, no secrets, no cache, no install, no upload): a clean GitHub-hosted runner downloads the archive itself (nothing from the development workstation) and writes the sanitized result to the job summary. Corroboration value: a different machine, network and day; the **same Google object**, so it is neither an independent publisher signature nor source-to-build provenance. Phase B (runtime) does not exist in the workflow files and a test fails if one references the preflight, the AppArmor proposal, namespaces or the runtime record. The first evidence run uses the existing `pull_request` path (no new `workflow_dispatch` and no `pull_request_target`).

Behavioural controls (`tools/ci/test_browser_acquire.py`, synthetic archives, no network, no browser): wrong SHA-256, size, MD5, tree digest, tree inventory, entry inventory, executable bit state, executable name, generation, metageneration, CRC32C and redirect; missing or placeholder identity fields; non-HTTPS; record not marked acquisition-only; unexpected version in the metadata; traversal, absolute, backslash and drive paths; duplicate normalized path; symbolic link; special file; setuid, setgid and sticky; unexpected permissions; unexpected root; encrypted entry; failed extraction leaving no tree; dirty work directory; incomplete evidence; the runtime record staying empty. Mutating the SHA-256, tree-digest, setuid, symbolic-link, generation, redirect, size, MD5, encryption, duplicate and root checks makes the suite fail; the redundant check of the MD5 transfer header (the computed MD5 is compared afterwards) is the only survivor found. This is a local sanity check of the new tool, not a mutation campaign.

### Linux runtime isolation proposal (Phase B, not enabled, not run, not loaded)

Files for the future focused review (all new, none wired): `tests/browser/linux/preflight.sh` (fail-closed isolation preflight), `tests/browser/linux/signport-cft.apparmor.in` (AppArmor proposal) and this section. Design:

- **User and filesystem**: a dedicated unprivileged user created by the trusted setup step, with no sudo, no privileged groups (`sudo`, `adm`, `docker`, `lxd`), a fresh private home, a minimal explicit environment (`env -i` plus a short list) and no inherited file descriptors; `env -i` alone is not isolation, so the preflight checks credentials, groups, the Docker socket, the runner home, token-bearing files, Git credential helpers and descriptors. The extracted tree is owned by another user and read-only for it. `chrome_sandbox` is neither changed nor used as a setuid helper; evidence is written by the trusted step, outside the browser's write authority.
- **Network**: browser and synthetic native host start inside one fresh network namespace with only loopback (`unshare --net` as the trusted step, then drop to the dedicated user inside it; the host is a child of the browser so it inherits it). The preflight shows that `lo` is the only interface, no route exists, connection attempts to literal addresses (no DNS) fail, and the namespace differs from init's; the namespace cannot be left because the user has no `CAP_SYS_ADMIN` in the parent. Downloads and `pnpm install --frozen-lockfile --ignore-scripts` complete before entering it. Conflict fallback: if the sandbox cannot coexist with the namespace, stop and report; do not weaken either.
- **AppArmor** (Ubuntu 24.04 may set `kernel.apparmor_restrict_unprivileged_userns=1`): profile `signport-cft` for the exact executable path with `flags=(unconfined)` and only `userns,`. It grants one permission (create user namespaces) to one binary, because Chromium's sandbox needs it; it is **not** confinement. Load with `apparmor_parser -r` after substituting the absolute path; verify with `aa-status` and by the sandbox starting without `--no-sandbox`; clean up with `apparmor_parser -R`; the ephemeral VM is discarded. Failure to load or start means stop. Not loaded in this task.
- **Credentials**: `contents: read`, checkout without persisted credentials, no secrets; the preflight does not print values and refuses if `GITHUB_TOKEN`, Actions runtime variables or an SSH agent are visible. Whether the hosted runner gives the boundary is **not established**.
- **Install**: `pnpm install --frozen-lockfile --ignore-scripts` is consistent with the policy (`allowBuilds` lists only `fsevents: false`); not run on Linux yet. A package that needs a script and does not provision is a failure, not a reason to relax the policy.
- **Activation condition**: a new, separately approved job that needs the maintainer's explicit move of the identity into `approved-browser.json`; nothing in Phase A can trigger it.

Empirical obligations remaining: sandbox starts under the profile, preflight passes on a real runner, the 146 scenarios (Chrome 4+1+68, Edge 4+1+68), Linux build evidence, no host-registration side effect.

## Mutation accounting (consolidated, historical)

The original campaign applied 99 mutants (94 killed, 5 survived); the later targeted campaign applied 22 (21 killed, 1 survived). The CR mutant is the same mutant in both (a survivor in the first, killed on re-execution), so the distinct union is **120 applicable, 115 killed, 5 surviving**: `quotePath`, empty-path rejection, base-reference validation, head-reference validation and pre-validation inside evidence publication (redundant). This is accounting, not a new campaign.

## Out of scope, recorded

The P2 registry lists `NATIVE_DISCONNECTED` inconsistently between the Desktop and the registry surfaces. It is a P2 matter and was not changed here.
