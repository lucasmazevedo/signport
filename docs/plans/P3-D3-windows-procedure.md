<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# P3-D3: short Windows 11 procedure (Chrome and Microsoft Edge)

Independent of the A1/A3 campaign. Synthetic data only. **Needs no** personal certificate, PFX, A3 token, PIN, real signature or change of `OperationalSigning`. Do not run it from the repository's CI.

## Preconditions
- Windows 11 machine of the maintainer, a **disposable browser profile** per browser (new `--user-data-dir`), no real host registered for it.
- The synthetic artifact and the synthetic host from the candidate commit (`pnpm run build:synthetic`, `tests/host/host.mjs`), registered only for the disposable profile. Hosts used: `a.example.invalid` style names resolved by a **local hosts-file entry or a local test server of the maintainer's choosing**; never a third-party domain, never a certificate trusted in the system store (use the browser's per-profile exceptions only if the maintainer decides so, and record it).

## Steps (each browser, in order; screenshot after each)
1. Load the extension unpacked in the disposable profile (temporary installation). Record browser version and extension id.
2. Open the options page. Screenshot: host state.
3. Verify an address, then click "Permitir acesso" with the **real mouse**. Screenshot the native prompt and the result.
4. Ports: connect the default port; open the same host on :8443, a subdomain and another host; note whether the extension can act there (use the options page list and the scenarios' probe page).
5. In `chrome://extensions` / `edge://extensions` remove the site access; reopen the options page; confirm the site is not shown as connected. Grant it again from the browser UI; confirm the earlier connection did not come back.
6. Disconnect and remove a site; screenshot the native confirmation window of the Desktop (synthetic registry only).
7. Restart the browser; confirm the connection state is as expected. Update the extension (load a new build over it) and repeat the check.
8. Cleanup: remove the extension, delete the disposable profile, remove the host registration and any hosts-file entry; list the registry key and the profile folder to prove they are gone.

## Evidence to bring back
Versions, extension id, screenshots, for steps 3 to 7 the value of `permissions.getAll()` and of the registered scripts (service worker console), and the result per port and subdomain.

## Prompt for the Claude Code of the Windows machine
"Follow `docs/plans/P3-D3-windows-procedure.md` on this machine, once for Chrome and once for Microsoft Edge, with disposable profiles only. Use only synthetic data. Do not touch certificates, tokens, PINs or the real SignPort Desktop registration, and do not change `OperationalSigning`. Do not modify the repository. Report each step's observation with screenshots, then perform and verify the cleanup. Stop and ask if any step would need a real credential or a system-wide change."
