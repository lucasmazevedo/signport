<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# P3-D3: short Windows 11 procedure (Chrome and Microsoft Edge)

Independent of the A1/A3 campaign. Synthetic data only. **Needs no** personal certificate, PFX, A3 token, PIN, real signature or change of `OperationalSigning`. Not for the repository's CI.

## What this procedure can and cannot show
It shows the **browser's** behavior: the native permission prompt with a real mouse, the granularity of the grant per port and subdomain, removal and re-grant in the browser's own settings, restart and update. It does **not** show the Desktop's native confirmation window: the synthetic host confirms a removal silently. That window needs the real Desktop and is a separate, separately authorized procedure. Nothing here is Desktop evidence.

## Preconditions and a warning
- A disposable browser profile per browser (new `--user-data-dir`).
- **Native messaging registration on Windows is per user (HKCU), not per profile**, and Edge also reads the Chrome and Chromium keys: the registration of the synthetic host is visible to every profile and both browsers of that user while it exists. Use a dedicated test host name (`org.signport.extensiontest`), register it only for the duration of the test, and remove it in step 9. Do not register it if the real SignPort Desktop host is installed under the same user without reading its key first.
- Synthetic host wrapper `run-host.cmd` (outside the repository): `@"C:\path\to\node.exe" "C:\path\to\repo\apps\extension\tests\host\host.mjs" --serve "C:\work\scenario.json" "C:\work\state\trace"`. Create `C:\work\state` first. `scenario.json`: `{"dual": true, "trust": {"https://a.example.invalid": "01936f3c-0000-7000-8000-0000000000aa"}, "processes": []}`. Without `dual: true` the options page reports an old Desktop.
- Pages for the origins (`https://a.example.invalid`, the same host on `:8443`, `https://sub.a.example.invalid`, `https://b.example.invalid`) must be served over HTTPS by something the maintainer controls, with names pointing at the local machine through a hosts-file entry. The certificate trust needed for that is a **recorded deviation**: use a browser-profile-only exception if the maintainer decides it is acceptable, never a certificate in the system store, never a third-party domain.

## Steps (each browser; screenshot after each)
1. Load the artifact unpacked in the disposable profile. Record browser version and extension id.
2. Options page: screenshot of the Desktop state. Register the host (HKCU key with `path` = the wrapper and `allowed_origins` = the extension origin) and refresh.
3. Verify an address, click "Permitir acesso" with the **real mouse**. Screenshot the native prompt and the result.
4. Granularity: with the default port granted, open the same host on `:8443`, the subdomain and the other host. In the extension's service worker console run `chrome.permissions.getAll()`, `chrome.permissions.contains({origins:[...]})` for each pattern, `chrome.scripting.getRegisteredContentScripts()`, and (with the DevTools of each page) note whether the extension's isolated world exists. Repeat granting `:8443` first. Note every browser-side normalization.
5. In `chrome://extensions` / `edge://extensions` remove the site access; reopen the options page; confirm the site is not shown as connected. Grant it again from the browser UI; confirm the earlier connection did not come back.
6. Disconnect and remove a site (synthetic host); screenshot the result text. **No Desktop window is expected.**
7. Restart the browser; confirm the state. Load a newer build over the extension (update) and repeat the check.
8. Record everything to bring back (below).
9. Cleanup: remove the extension, delete the profile, **delete the HKCU host registration**, the wrapper, `C:\work`, and any hosts-file entry or certificate exception; list the key, the profile folder and the hosts file to prove it.

## Evidence to bring back
Versions, extension id, screenshots, and for steps 3 to 7 the values read in step 4 per port and subdomain. If any origin other than the exact one is effectively reachable, stop and report.

## Prompt for the Claude Code of the Windows machine
"Follow `docs/plans/P3-D3-windows-procedure.md` on this machine, once for Chrome and once for Microsoft Edge, with disposable profiles only. Use only synthetic data. Do not touch certificates, tokens, PINs or the real SignPort Desktop registration, and do not change `OperationalSigning`. Do not modify the repository. Report each step's observation with screenshots, then perform and verify the cleanup, including the HKCU registration. Stop and ask if any step would need a real credential or a system-wide change."
