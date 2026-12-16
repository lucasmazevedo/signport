# P3-D1 — synthetic development validation record

**P3-D1 — SYNTHETIC DEVELOPMENT VALIDATION ACCEPTED (16/12/2026).** Scope: the synthetic development campaign of the extension foundation (PR #78, branch `feat/p3-d1-extension-foundation`). The levels are distinct:

| Level | State |
|---|---|
| Development validation (this record) | accepted, synthetic campaign only |
| Development integration | pending the maintainer's decision on PR #78 (draft; no merge in the accepting task) |
| Formal P3 acceptance | **not done**; blocked until P2 is accepted (ADR-0018) |
| Operational acceptance | not done |
| Production authorization | not given; production is prohibited |

## Evidence (scoped)

- Candidate `b100b99768b90a845d5297f274bb32b920e473a3`, tree `3eaa1b763e0db24c84cb9aa95ec8f0807172eda3`, approved main `57b2836c77a26d3d3499c72c258aab4913f193c9`.
- Browser-free isolation campaign: 7/7 (run 49713317463). Quick CI: 10/10 (49720963873 on the candidate).
- Chromium, real hosted runner: smoke 3/3 and **146 of 146 scenarios** (0 failed, 0 skipped, 0 blocked) in runs 49720209115 and 49720963876 (job 153164150177); cleanup ok.
- Accepted browser identity (the only entry in `apps/extension/tests/browser/approved-browser.json`): Chrome for Testing 156.0.8078.4 linux64, Playwright 1.64.1 revision 1248, archive SHA-256 `43fd31766c7533a02dda2ded5ad50c2f861cd5400be7509c0abad71129f79d79` (200345244 bytes), tree digest `802495a348194f4f20253153737c702171749ebbd94f01b1b5e7f858fc44bafb` (301 files). Identity pinning, not publisher authentication.
- B-14 sandbox: observed by the root supervisor from `/proc` at two discrete points, not continuously; renderers `Seccomp: 2`, zero effective capabilities, own user and PID namespaces; no `--no-sandbox` or equivalent; zero bounding set compatible with the user-namespace sandbox. The `signport-cft` AppArmor profile is a user-namespace exception, not confinement.
- Native Messaging: registered profile positive and unregistered profile `HOST_MISSING`, only with the synthetic host `org.signport.extensiontest`.
- Trusted versus untrusted: verdicts are the supervisor's; the launcher claim and the harness result are untrusted claims that can only fail a phase.
- Edge-targeted artifacts ran in Chrome for Testing: Microsoft Edge was not exercised.

## Protected execution

The Browser campaign workflow has an automatic `browser-preparation` job (prepare-only) and a `chromium-runtime` job bound to the GitHub environment `browser-runtime`: required reviewer is the maintainer, administrators cannot bypass, no wait timer, no secrets, no variables, no branch policy (`pull_request` runs use the merge ref). Self-review is allowed while there is one maintainer. An environment reference is not an independent guarantee: a candidate workflow can remove it, so the diff of the workflow is read before any approval, and only the maintainer approves a waiting job.

## Scoped limitations (non-blocking, not production risk acceptances)

Harness AppArmor label recorded and not required; no `/proc` cross-check against the target PID namespace; discrete observation points; residual visibility of `/usr /etc /var /sys /dev` and the root-owned staging; no publisher-signed browser authentication; Microsoft Edge runtime not exercised; network and GPU processes not seccomp-sandboxed (Chromium design).

## Gates preserved

P2 5/10 formally accepted and 8/10 integrated; Windows 11 and physical A3 deferred; P2 D1 focus obligations pending; `OperationalSigning` false; operational PKCS#11 allow-list empty; Protocol 1 unchanged; P3-Q11 effective for the exact 198-package graph; P3-Q10 limited to the identity above; no P3-D2 or P3-D2b; no M2 rerun, no M3; no merge, release, deployment, distribution or store publication.
