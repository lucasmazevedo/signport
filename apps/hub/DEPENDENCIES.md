<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 Lucas Azevedo -->

# Hub dependencies added by MVP-1 and MVP-2

Assessed on 19/12/2026. Not a legal review. `web-graph-approval.json` records the hashes of the graph and the maintainer's approval (MD-04), and is the only place where approval is recorded.

## Approval (MD-04)

The approval below covers the MVP-1 graph (262 packages). The MVP-2 graph (275 packages, `pdfjs-dist`) was approved separately: see the section "Added by MVP-2".

The maintainer approved this exact graph for **development** on 19/12/2026 (Prompt 40.3):

- 262 npm packages, 24 direct; `pnpm-lock.yaml` `b1b427e417197737459858ce211e4160345c385a8e605d3b7d727c4f97bfcc68`; `web-dependencies.json` `d9b2f423544f5d13ca4e6970374ec1e3df6770b0b3600cef95e403145c44b789`.
- Composer: `inertiajs/inertia-laravel` 2.0.28; `composer.lock` `a447037df0a38bccacbba2e377b156f1d4c829fe6d0fb327e00b677cd1863e60`.

Limits. The approval:

- covers only these identities; a later update needs its own approval (the check fails when the lockfile or the inventory changes);
- does not establish the authenticity of the publishers;
- does not treat the listed signatures or attestations as verified;
- does not authorise distribution, production or publication;
- leaves the Extension's own approvals and the integrity and audit controls as they are.

Licence decisions: `MIT-0` is accepted in the frontend policy for two test-only packages, `@csstools/color-helpers` 6.1.3 and `@csstools/css-syntax-patches-for-csstree` 1.1.17. `tools/web-lockfile.mjs` stays AGPL-3.0-or-later: it derives from `apps/extension/scripts/lockfile.mjs`, whose four commits all have one author and no third-party code, and the copyright holder relicenses the derived copy; the original keeps GPL-3.0-or-later. A sign-off alone was not taken as proof of ownership; the history and the absence of outside contributions were.

## Added by MVP-2: `pdfjs-dist` (approved for development, 19/12/2026)

Assessed on 19/12/2026. The maintainer approved this exact graph for **development** the same day (Prompt 41.1), after the hashes were recomputed: 275 npm packages, 25 direct (`pdfjs-dist` 6.5.438 is the new one); `pnpm-lock.yaml` `8bbbea2b67544418cc19a2c905337b23d517ba683eee3a1004dc68345a716311`; `web-dependencies.json` `94ced8426667702bd49e2c49a323fcf56d91fae8a2ab59786316e92b356d068d`. The 262 earlier packages are unchanged in version and integrity (the lockfile diff against `main` only adds lines). The approval covers only these identities. It does not approve later updates, installation scripts, new dependencies, distribution of binaries, publication of images or production, does not establish publisher authenticity and does not treat signatures or attestations as verified.

Still required before any distribution: verification of the available attestations; licence review of the Liberation fonts; review of the other third-party resources; third-party notices in the bundle and in images; assessment of the optional native binaries (not excluded: the lockfile reader is not changed in this round).

- One new direct dependency, exact: `pdfjs-dist` 6.5.438 (Apache-2.0), for the document viewer (canvas rendering). `engines`: Node `>=22.13.0 || >=24`.
- Thirteen new packages in total: `pdfjs-dist`, its optional dependency `@napi-rs/canvas` 1.2.1 and the eleven platform packages `@napi-rs/canvas-<platform>` 1.2.1 (all MIT, no lifecycle script, no `bundledDependencies`). `@napi-rs/canvas` is a Node.js binding that pdf.js uses only outside the browser; the browser build never loads it. The eleven native binaries are nonetheless installed by the package manager for the current platform only (pnpm filters by `os`/`cpu`) and recorded in the lockfile for every platform.
- Integrity matched the registry for 13 of 13; a signature and an attestation are listed for 13 of 13. **Listed is not verified.**
- `pnpm audit` on 19/12/2026: no known vulnerabilities.
- No lifecycle script in any of the 13 (`allowBuilds` stays all false).
- Not used from the package: the QuickJS scripting sandbox (`pdf.sandbox*`, `quickjs-eval.wasm`), the WebAssembly decoders (`jbig2`, `openjpeg`, `qcms`), the legacy build, the web viewer and the image decoders. WebAssembly would need `'wasm-unsafe-eval'` in the CSP, which stays unchanged.
- Bundle: a lazy chunk of 444 kB (134 kB gzip) loaded only on the document page; `app` chunk unchanged in kind. Self-hosted files under `public/build/pdfjs/6.5.438/` (copied by `tools/vite-pdfjs-assets.mjs`; checked by `tools/check-web-artifacts.mjs`, which refuses any other file there): worker (1.27 MB, served as `.js`), standard fonts and ICC profile, character maps, and the two no-WebAssembly fallbacks for JBIG2 and JPEG 2000.
- Licences of the self-hosted data: the Foxit fonts, the Liberation fonts (GPL-2.0 with the font exception: served as data files, not linked; the inference that this is aggregation is not a legal review), the Adobe character maps and the ICC profile ship with their notices (`LICENSE_FOXIT`, `LICENSE_LIBERATION`, `cmaps/LICENSE`, `iccs/LICENSE`); the OpenJPEG and JBIG2 notices are copied next to the fallbacks. A distribution review is still open and is part of "Before any distribution".
- Provenance: the registry lists a trusted-publisher (GitHub Actions) SLSA attestation for `pdfjs-dist`; the attestation subject, the builder and the mapping of its `gitHead` to a pdf.js tag were not verified.
- Browser bundle checked on 19/12/2026: no `.node` file or native binary under `public/build`; the lazy `pdf` chunk holds one string reference to `@napi-rs/canvas` inside a Node-only code path (`process.getBuiltinModule`), which a browser never reaches.
- Open: `pnpm-workspace.yaml` policy allows only `allowBuilds`, so the native platform packages cannot be excluded with `ignoredOptionalDependencies` without a change to `tools/web-lockfile.mjs`. Not done.

## Web graph (`pnpm-lock.yaml`)

- 262 packages (pnpm itself and the project). Direct: 10 runtime and 14 development, all at exact versions (`package.json`).
- Licences as declared in the npm registry: MIT 220, MPL-2.0 12 (all `lightningcss`, build time only), MIT OR Apache-2.0 9, Apache-2.0 7, BSD 5, ISC 3, BlueOak 2, MIT-0 2 (`@csstools`, test only, through `jsdom`), CC0-1.0 1, 0BSD 1.
- Lifecycle scripts: `fsevents@2.3.3` (denied by `pnpm-workspace.yaml`) and `pnpm@12.4.2` (the package manager itself).
- `bundledDependencies`: `@tailwindcss/oxide-wasm32-wasi@4.3.5` only.
- Registry: integrity matched for 262 of 262 and a signature listed for 262; an attestation listed for 136. **Listed is not verified**: no signature or attestation was checked.
- `pnpm audit` on 19/12/2026: no known vulnerabilities.
- `jsdom` is 29.1.1 because 30.x and 31.x do not support the verified CI runtime, Node.js 22.19.0.

`pnpm run deps:check` is an offline consistency check of the manifest, lockfile, workspace policy, inventory and record. It reports the recorded approval status, and fails when the record no longer matches the lockfile or the inventory.

## Composer

One addition: `inertiajs/inertia-laravel` v2.0.28 (MIT), commit `ca0d670779dc61437026e9ec7fd3b50c99625ac2`. On 19/12/2026 the installed tree was identical to `git archive` of that commit. Publisher authenticity is not established (D-A15 pending). The package registers a service provider and an autoloaded helper file that run with the application.

The vendor manifests are generated from a copy of `apps/hub` outside any Git repository: inside one, Composer writes the checkout's branch and commit into `vendor/composer/installed.php`.

## Security update: `league/commonmark` 2.10.11 to 2.11.1 (approval pending)

Assessed on 23/12/2026. `composer audit --locked` reports GHSA-3jp3-hwvj-8g9p (PKSA-pfdn-kcbw-n4m7, moderate, memory and output size without limits for table cells and table-of-contents entries; affected `>=2.6.0,<2.11.1`, fixed in 2.11.1, published 22/12/2026). 2.11.1 is the lowest fixed version; no 2.10.x release carries the fix.

- One package changes: `league/commonmark` 2.10.11 (`6b3e51fc89ef73ae5f0178ebe4e426492c230c07`) to 2.11.1 (`8e4f42619bc20a38add5d6b901420d5fea19b98d`). `composer.json`, the `content-hash`, every `require` and the other 125 packages are unchanged. Licence BSD-3-Clause. No plugin, no script.
- `composer.lock` SHA-256 `a447037df0a38bccacbba2e377b156f1d4c829fe6d0fb327e00b677cd1863e60` becomes `1c1fbad6a2aa7c18f6594d4e5cea92282fac683cf505e00d3114de9cfacd117d`; `vendor-manifest.sources.txt` `b4f7f95a9194b18123a8f2dd00765db49be991eb432a2d5915fd2c8486c15c22` becomes `1d015d6ce42a72dc96d628ec8a4914f4444b70d1aa113187008f9e6cd735fd93`; `vendor-manifest.generated.txt` is unchanged (`59fa880638cb59008297030cda6f71764132368b5016b5118dac18bacfa5a166`). Both manifests were generated by `tools/install-dependencies.sh` from a copy outside Git, with the pinned Composer 2.11.4.
- The Hub does not call Markdown (no `Str::markdown`, no Markdown mail; mail is plain text). The package is reached only through the framework, so the advisory is not reachable from Hub code today.
- Publisher authenticity is not established (D-A15 pending): the 2.11.1 tag and commit carry a signature that GitHub reports as valid, the release was published on the day it was adopted by a single maintainer, and no attestation was verified.
- **The MD-04 approval above names the previous `composer.lock` hash and does not cover this one.** This update needs its own maintainer approval before merge; nothing here records it.

## Security update: `nesbot/carbon` 3.15.2 to 3.17.0

Assessed on 26/12/2026. `composer audit --locked` reports two advisories on 3.15.2, both affecting `<3.17.0` and reported that day: PKSA-b3p7-s4gx-q5h5 (GHSA-5cvh-686p-h46c, medium, quadratic CPU time in `Carbon::translateTimeString()`) and PKSA-nd2j-dhbc-377c (GHSA-3hfg-7jjg-93f8, low, the same in `CarbonInterval::createFromFormat()`). 3.17.0 is the lowest fixed version.

- One package changes: `nesbot/carbon` 3.15.2 (`43b160763c066ffa86450b215fde6253e5c866b1`) to 3.17.0 (`05dde16e4a413e72ac500454b4890fb5e4c27057`), updated with `composer update nesbot/carbon --with nesbot/carbon:3.17.0`. `composer.json`, the `content-hash`, its `require` and the other 125 packages are unchanged; the package's funding list loses one link. Licence MIT. No plugin, no script.
- `composer.lock` SHA-256 `1c1fbad6a2aa7c18f6594d4e5cea92282fac683cf505e00d3114de9cfacd117d` becomes `888655d3e407fc724df655a5475091b10407408a7350b6f8aa4073cb2ada7bc3`; `vendor-manifest.sources.txt` `1d015d6ce42a72dc96d628ec8a4914f4444b70d1aa113187008f9e6cd735fd93` becomes `267b47267562f300455f696cb844c81dd772bdfe3bb6f48903885fcd1fc571aa`, changing only under `nesbot/carbon` and in Composer's `installed.json` and `installed.php`; `vendor-manifest.generated.txt` is unchanged (`59fa880638cb59008297030cda6f71764132368b5016b5118dac18bacfa5a166`).
- Both manifests were generated from a copy outside Git with Composer 2.11.4 (pinned SHA-256; release attestation verified in both identity forms, wrong commit rejected). **Not the reviewed image:** macOS, PHP 8.4.26, GitHub CLI 2.92.0. The same environment first reproduced both previous manifests. The CI job in the derived image is the check that counts.
- The installed `vendor/nesbot/carbon` is identical to `git archive` of the locked commit, which the 3.17.0 tag names.
- Hub code calls neither method. The package is used by the framework.
- Publisher authenticity is not established (D-A15 pending): GitHub reports the commit signature as valid, the version was adopted on the day it was published, and no attestation was verified.
- The MD-04 approval above does not cover this `composer.lock`. The maintainer approved the new lock (SHA-256 above) on 26/12/2026, before the commit; it was merged in #127, and the CI jobs in the derived image passed on the pull request and on main `ac86b6b3`.

## Security update: three packages, 28/12/2026 (approval pending)

Assessed on 28/12/2026. `composer audit --locked` reports four advisories, and every CI job that installs the Hub stops at them:

| Package | From | To | Advisories |
|---|---|---|---|
| `egulias/email-validator` | 4.0.5 (`9bef884e12278a7b89b64adbfb9379c021d3c102`) | 4.0.7 (`e5e9c9f956ab8539002cc7c5569f119cd7b599b5`) | GHSA-gqww-hx7q-rvq (high, SMTP command injection through a CRLF in a quoted local part), GHSA-8fc8-4g95-gg3 (high, quadratic CPU time on long Unicode labels) |
| `league/commonmark` | 2.11.1 (`8e4f42619bc20a38add5d6b901420d5fea19b98d`) | 2.12.0 (`10aa7e58cf977bd51c3207d9b2535681b1d3d0c6`) | GHSA-5gh6-chcf-gv (medium, unlimited fetching in the Embed extension) |
| `nette/utils` | 4.1.6 (`6bf24518accf32cf845bca305e0b92078700fd01`) | 4.1.7 (`08d394957db169a7295fcd455f63af200721610d`) | GHSA-hccp-p4jh-xqp3 (low, quadratic CPU time in `Strings::toAscii()` and `webalize()`) |

- `email-validator` goes to 4.0.7 and not to 4.0.6: the advisories list versions up to 4.0.5, but the comparison of the tags shows both fixes only in 4.0.7. The other two are the lowest fixed versions.
- **Use in the Hub.** `email-validator` is reached: Symfony Mailer checks with it the address a person registered or invited. `Credentials::email()` runs before, refuses control characters, anything `FILTER_VALIDATE_EMAIL` refuses and more than 254 bytes, so neither input of the advisories is known to pass. That is a reading of the code, not a test of the advisories, and the update is needed anyway. The Hub sends plain text mail and configures neither the Embed extension nor Markdown input; no call to the two `nette/utils` methods was found outside the package.
- Three packages change, by `composer update` with exact versions. `composer.json`, the `content-hash`, the `require` of the three and the other 123 packages are unchanged. Licences unchanged (MIT, BSD-3-Clause, and BSD-3-Clause chosen among those of `nette/utils`). No plugin, no script.
- `composer.lock` SHA-256 `888655d3e407fc724df655a5475091b10407408a7350b6f8aa4073cb2ada7bc3` becomes `88bc54c208fe6db0649370b21265353337c58cd89e4430790dbab627a6c0b085`; `vendor-manifest.sources.txt` `267b47267562f300455f696cb844c81dd772bdfe3bb6f48903885fcd1fc571aa` becomes `2ef956929f040d37573b831cbb66301d9f7deeb375b8f046ef39d3ad57c44050`, changing only under the three packages and in Composer's `installed.json` and `installed.php`; `vendor-manifest.generated.txt` is unchanged (`59fa880638cb59008297030cda6f71764132368b5016b5118dac18bacfa5a166`).
- Both manifests were generated from a copy outside Git with Composer 2.11.4 (pinned SHA-256; release attestation verified). **Not the reviewed image:** macOS, PHP 8.4.26. The same environment first reproduced both previous manifests. The CI job in the derived image is the check that counts.
- The three installed trees are identical to `git archive` of the locked commits.
- Publisher authenticity is not established (D-A15 pending): GitHub reports the commit signatures of `email-validator` and `commonmark` as valid and the commit of `nette/utils` as unsigned; two of the versions were adopted on the day they were published, and no attestation was verified.
- **The MD-04 approval above does not cover this `composer.lock`, and the maintainer's approval of the new lock is PENDING.** It is needed before merge.

## Before any distribution

The built bundle carries no third-party notices. Add them, review the MPL-2.0 build tooling and verify attestation identities before distributing a build or an image.

## Hardening still open (not resolved)

Accepted for development only, to be closed before production:

- A third party can lock sign-in for an address through the attempt limit.
- A third party can delay the confirmation of a pending registration.
- Review cookies and sessions before persistent workers (the surface selector rewrites the session cookie name per request).
- Third-party notices in the bundle, before any distribution.
- Licence review of the build tools (MPL-2.0 `lightningcss`).
- Identity and provenance verification where available (signatures, attestations).
- Commercial requirements review before Cloud activation.
