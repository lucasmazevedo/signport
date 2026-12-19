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
