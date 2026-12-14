# Extension dependency, licence and provenance assessment (P3-D1)

Assessed on 14/12/2026 against `pnpm-lock.yaml` and `dependencies.json`. Not a legal review and not an acceptance: unresolved items go to the maintainer (P3-Q10, P3-Q11).

## Coverage

The pnpm 12 lockfile has two YAML documents and both are read: pnpm itself (15 packages) and the project (183 packages), 198 rows. Platform packages not installed on the machine are included. `tests/unit/dependencies.test.mjs` shows that reading either document alone fails the check. No Git or tarball source, override, patch or `bundledDependencies`; every resolution has a sha512 integrity.

## Licences (declared by the registry)

MIT 146, BSD-2-Clause 13, MPL-2.0 12, MIT OR Apache-2.0 9, ISC 9, Apache-2.0 5, BSD-3-Clause 4. The MPL-2.0 rows are `lightningcss` and its platform binaries, a build tool that is not bundled.

## Classification

| Class | Content |
|---|---|
| Bundled into the artifacts | `wxt` 0.21.5, `@wxt-dev/browser` 0.3.10, `ajv` 8.20.0 (runtime helpers), `fast-deep-equal` 3.1.3; all MIT. Read from build output; `pnpm run evidence` fails on any other |
| Toolchain | pnpm 12.4.2 and its platform executables; Node.js 22.19.0 (official distribution, not in the lockfile) |
| Build and test only | everything else, including `vite`, `rolldown`, `typescript`, `vitest`, `@biomejs/biome`, `playwright-core`, `lightningcss`, `ajv-formats` |

`ajv-formats` was expected in the bundle by the plan; no schema compiled into the D1 worker needs it.

The bundled code is MIT: a distributed artifact must carry those copyright notices. D1 distributes nothing and the artifacts hold no notice file; packaging must add it.

## Scripts and native binaries

Two packages declare lifecycle scripts and neither ran: the pnpm self-management entry (the pinned pnpm already runs) and `fsevents` 2.3.3 (denied in `pnpm-workspace.yaml`; it ships a prebuilt binary that is loaded on macOS). Prebuilt native binaries used on macOS arm64: `fsevents`, `lightningcss`, `@biomejs/cli`, `@rolldown/binding`.

## What was verified

- Registry signatures: 198 of 198 (`node scripts/dependencies.mjs write`).
- Provenance attestations: 94 of 198 packages have one; all 94 were verified once, locally, with `sigstore` 3.1.0 from the npm 10.9.3 of the verified Node.js (GitHub Actions issuer; subject sha512 equal to the lockfile integrity). This verification is not repeated by CI or by any script in the repository.
- Integrity: enforced on each `pnpm install --frozen-lockfile`.

## What is missing (P3-Q11)

104 packages have no npm provenance attestation. Those that matter most:

| Package | Why it matters | Compensating controls |
|---|---|---|
| `ajv` 8.20.0, `fast-deep-equal` 3.1.3 | code in the shipped bundle | exact lock, integrity, registry signature; bundled set pinned by the evidence build; artifact syntax checks |
| `typescript` 6.0.3 | build toolchain | exact lock, integrity, registry signature |
| `ajv-formats` 3.0.1 | validator generation | same |
| `fsevents` 2.3.3, `lightningcss` 1.33.0 and platform binaries | native code executed at build time | same; no lifecycle script |

A registry signature shows that the registry served what it recorded, not who built it or from which source. Residual risk is **not accepted** here; D-R13 covers only the v0.1.0 source pre-release.

## Browser binary (P3-Q10) — not downloaded, not executed

| Item | Value |
|---|---|
| Expected by `playwright-core` 1.64.1 | Chromium revision 1248, Chrome for Testing 156.0.8078.4 |
| macOS arm64 | `https://storage.googleapis.com/chrome-for-testing-public/156.0.8078.4/mac-arm64/chrome-mac-arm64.zip`, 194831853 bytes, `x-goog-hash` md5 `2AJBFPhM3650HtI0+m23rQ==`, crc32c `EoX+tA==` |
| Linux x64 (CI) | same path with `linux64`, 200345244 bytes, md5 `D6KeKI8XxyrsWr0noqMHcQ==`, crc32c `pwhCQg==` |
| Version listed by Google | yes, in the Chrome for Testing `known-good-versions` JSON |

Observed with HTTP HEAD requests only. Limits: Google publishes no signed checksum or attestation for these archives; the MD5 and CRC32C come from the same server that serves the file and only detect transfer errors; a Linux binary has no code signature to check. On macOS the code signature and notarization can be checked only after download. Licence: Chromium open source (BSD-style) plus bundled components; Chrome for Testing terms were not reviewed. The binary would be used only for tests and never redistributed.

Without approval of this download, the mandatory browser evidence of D1 does not exist, on macOS or on Linux.
