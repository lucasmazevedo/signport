<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 Lucas Azevedo -->

# Hub dependencies added by MVP-1

Assessed on 19/12/2026. Not a legal review and not an approval: the exact web graph awaits the maintainer (MD-04). `web-graph-approval.json` records its hashes and is the only place where approval is recorded.

## Web graph (`pnpm-lock.yaml`)

- 262 packages (pnpm itself and the project). Direct: 10 runtime and 14 development, all at exact versions (`package.json`).
- Licences as declared in the npm registry: MIT 220, MPL-2.0 12 (all `lightningcss`, build time only), MIT OR Apache-2.0 9, Apache-2.0 7, BSD 5, ISC 3, BlueOak 2, MIT-0 2 (`@csstools`, test only, through `jsdom`), CC0-1.0 1, 0BSD 1.
- Lifecycle scripts: `fsevents@2.3.3` (denied by `pnpm-workspace.yaml`) and `pnpm@12.4.2` (the package manager itself).
- `bundledDependencies`: `@tailwindcss/oxide-wasm32-wasi@4.3.5` only.
- Registry: integrity matched for 262 of 262 and a signature listed for 262; an attestation listed for 136. **Listed is not verified**: no signature or attestation was checked.
- `pnpm audit` on 19/12/2026: no known vulnerabilities.
- `jsdom` is 29.1.1 because 30.x and 31.x do not support the verified CI runtime, Node.js 22.19.0.

`pnpm run deps:check` is an offline consistency check of the manifest, lockfile, workspace policy, inventory and record. It passes while approval is pending, and says so; it does not block a merge by itself.

## Composer

One addition: `inertiajs/inertia-laravel` v2.0.28 (MIT), commit `ca0d670779dc61437026e9ec7fd3b50c99625ac2`. On 19/12/2026 the installed tree was identical to `git archive` of that commit. Publisher authenticity is not established (D-A15 pending). The package registers a service provider and an autoloaded helper file that run with the application.

The vendor manifests are generated from a copy of `apps/hub` outside any Git repository: inside one, Composer writes the checkout's branch and commit into `vendor/composer/installed.php`.

## Before any distribution

The built bundle carries no third-party notices. Add them, review the MPL-2.0 build tooling and verify attestation identities before distributing a build or an image.
