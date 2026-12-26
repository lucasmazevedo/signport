<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# P3-D3: real-browser validation of the onboarding (record, 19/12/2026)

Status: **implemented and verified in Node; not yet executed in a browser.** The protected `browser-runtime` job is waiting for the maintainer. Nothing here is formal P3 acceptance, operational signing, D4, D5, a release or a store submission.

## 1. Why the D1 campaign is not D3 evidence

The 146 D1 scenarios open `popup.html` and speak protocol 1. They do not touch the options page, protocol 2, permissions or registrations. They stay as the **D1 regression** and are counted apart. The D3 scenarios are a separate, identifiable set (`apps/extension/tests/browser/d3-scenarios.mjs`) with their own suites in the evidence: `d3-permissions`, `d3-onboarding`, `d3-revocation`, `d3-reconciliation`.

## 2. What was added (harness only, no product code)

- Synthetic host, protocol 2 (`tests/host/host.mjs`): `getVersion` (dual or protocol 1 only), `getCapabilities`, `getTrustStatus`, `removeTrust` over a synthetic per-scenario registry; steps for confirmed, declined and concurrently changed removal, `INTERNAL_ERROR`, `INSTANCE_UNTRUSTED`, wrong request id, malformed answer, silence, exit and a host without the trust actions. Compared with the Desktop golden answers. Certificates and signing are refused, never answered. It creates no trust and touches no store, key or hardware.
- Real options page driven by DevTools-dispatched input events (a real gesture for `permissions.request`, not a physical click); synthetic HTTPS pages answered **inside the browser by request interception** (nothing leaves the machine, no certificate or TLS setting is touched, no browser flag is added). The privileged boundary (namespaces, uid, NoNewPrivs, capabilities, AppArmor, sandbox, B-14, cleanup) is unchanged.
- Accounting: the supervisor (`tools/ci/browser_campaign.py`, `check_d3`) expects the exact plan and re-counts the scenario list **the harness reported** per target, suite and tier against fixed numbers (a consistency check of a claim; the supervisor itself observes only the sandbox, tree digests, containment and registrations), and requires the properties that need a person to be listed as not executed.

## 3. Three tiers, never confused

| Tier | Meaning | Count per target |
|---|---|---|
| auto | needs no browser grant; always runs | 26 |
| granted | needs the browser to grant an optional host permission; runs only if the access request was **observed** to be granted | 13 |
| human | needs a person in a branded browser; listed, never executed here | 7 (once) |

The granted tier exists because the permission prompt of a stock browser is a native dialog. The probe scenario clicks "Permitir acesso" with a real input event and records what the browser did. If the browser did not grant, the 13 scenarios are listed as **unavailable**, are not counted as passed, and the supervisor reports `campaign incomplete`: it never approves a campaign whose revocation and reconciliation evidence was not produced. Automating a grant is not evidence that the native prompt works.

## 4. Per-origin permission experiments (plan P3 §4)

Official documentation (developer.chrome.com, match patterns and `permissions`, read 19/12/2026): the port is optional and "treated as a wildcard with the same behavior as `:*`"; "Match patterns match all ports unless an explicit port is specified"; `permissions.request` must run inside a user gesture; `optional_host_permissions` may hold `https://*/*`. The pages **do not** say what an explicit `:443` means, nor what `permissions.contains` returns for a narrower or broader pattern. Those are exactly what the experiment measures; none is assumed.

The extension asks for `https://host:PORT/*` with the port always explicit (443 for the default). The granted scenarios record, for the default port, `:443`, another port, a subdomain and another host: `permissions.contains` for the exact pattern and for the port-less, `:443`, `:*` and subdomain-wildcard variants; `permissions.getAll()` as normalized by the browser; the registered script patterns; **which frames the extension can really script** (`scripting.executeScript` over all frames, a measure of the effective grant); and **where the inert script was injected** (isolated worlds seen over the DevTools protocol). They also cover same-origin and cross-origin subframes, navigation, a redirect, a service worker restart, a browser restart, a permission removed outside the manager and a re-grant. The nine properties (declared, requested, granted, `contains`, `getAll`, registered pattern, injection, worker approval, host authorization) are recorded separately.

**Stop condition kept.** Each granularity scenario asserts that only the exact origin is effective. A broader effective grant fails the scenario and the campaign; nothing is relaxed. If that happens the deliverable is the evidence, the impact, the behavior per browser, the minimal alternatives (for example refusing explicit-port approvals, or approving per page load) and a recommendation for the maintainer.

Not claimed: Microsoft Edge (only the Edge-targeted artifact in Chrome for Testing), or any property of the real Desktop host.

## 5. What this campaign cannot show

Native prompt, real gesture and dialog; `chrome://extensions` and `edge://extensions` site-access toggles; Edge; extension update; the Desktop's own confirmation window on Windows 11; assistive technology; the real host. Procedure for the maintainer's machine: `P3-D3-windows-procedure.md`.

## 6. Certificate disclosure for D4 (product decision, 19/12/2026)

Minimal disclosure, by explicit user action: basic diagnostic only to authorized origins; no silent or background enumeration; the certificate list only on an explicit action; the holder name only when needed and authorized; CPF/CNPJ masked in the interface; DER only in the flows that need it; never a private key, PIN or password; no silent signing; the integrated application never reads the local inventory directly. It applies to Cloud and self-hosted.

Impact, objectively: it is **compatible with the approved direction** of plan §5 (off by default, per origin, minimal metadata) and **stricter** than the current host. It **does require**: (a) an ADR for the D4 disclosure and selection policy, which plan §5 already requires before D4; (b) a contract change, because protocol 1 `listCertificates` returns fingerprint, serial and issuer unmasked and `readCertificate` returns DER for any fingerprint without origin scope; the new fields and the masking belong to the protocol 2 schema, protocol 1 stays frozen; (c) a consent decision: "list on explicit action" needs an interaction owned by the extension or the Desktop at every listing, which is a new consent surface. No existing contract is weakened and nothing is implemented now.

## 7. Independent review of the harness (19/12/2026)

Verdict ACCEPT WITH CHANGES, no change to the privileged boundary (the supervisor changed only in how it judges the harness claim). All findings were fixed: an unanchored text pattern made one scenario unable to pass (R01); the harness itself now reports FAILED, not PASSED, for an incomplete campaign (R02); the re-grant scenario now fails when no re-grant happened (R03); the scripted tab is the one new tab, with the refusal reason checked (R04); the supervisor re-counts per target, suite and tier and ties the declared grant to the probe's observation (R05); the Windows procedure was corrected (R06); negative checks fail on a timeout (R07); a failed approval is no longer reported as a browser refusal (R08); a scenario past its deadline restarts the browser before the next one (R09); the time budget is checked before a profile is opened (R10); wording on "outside the manager" and on Edge (R11). `permissions removed outside the manager` means `chrome.permissions.remove` called from the extension's own page, not the browser's settings UI; that case is in the human tier.

## 8. Protected runs, in order (historical record, never reinterpreted)
- **Run 50510542189** (candidate `6ace530`): FAILED in the smoke phase. The "incomplete campaign" check compared the 3 smoke scenarios with the full plan (a defect of the harness, fixed in `183e0a0`). No D3 scenario ran. The full phase did not start.
- **Run 50533879330** (candidate `183e0a0`): smoke PASSED; full FAILED (196 passed, 2 failed, 0 blocked). D1 146/146. D3 automatic 50 of 52. The two failures are the probe (Chrome and Edge artifacts): `browser.permissions.request` called from a real click never resolved in headless Chrome for Testing (no prompt UI), the page stayed busy with no text. The 26 grant-dependent scenarios did not run and were listed unavailable. This run stays FAILED.

## 9. Two validation levels (maintainer decision, Prompt 38.4, option 3)
**Level A, automated Linux (Chrome for Testing, headless).** Runs everything that needs no browser grant: 146 D1 plus 25 D3 scenarios per artifact (50). **Level B, assisted Windows 11 (Google Chrome and Microsoft Edge, physical machine).** Covers the 14 scenarios per artifact (28) that need the native prompt, plus the 7 human properties.

The mode is part of the plan, fixed **before** the campaign and held by the supervisor: `D3_MODE = "limited"` in `tools/ci/browser_campaign.py` and `GRANT_MODE` in `d3-deferred.mjs`, tied by a test. In the limited mode the probe is **not attempted** (it would hang for 20 s) and is listed with the granted tier as `HUMAN_REQUIRED` by the plan. No timeout, exception or missing result becomes `HUMAN_REQUIRED`: an attempted scenario that does not pass is FAILED, and the supervisor re-counts the executed scenarios per target, suite and tier against fixed numbers, requires exactly the 14 deferred entries per target (unique, `HUMAN_REQUIRED`, not executed, none also recorded, each with reason, missing precondition, Windows procedure, evidence and criterion), and fails the phase on any other mode. The supervisor computes its own report (`d3`): `linuxAutomation`, `isolationControls`, `grantDependentScenarios`, `humanEvidencePending`, `readiness`, where `readiness` is `PENDING_HUMAN` at best and never an acceptance.

Verified matrix (from the catalog, not assumed): 146 D1 + 50 D3 executed (per artifact: onboarding 21, permissions 4) = 196 required passes; deferred 28 (per artifact: onboarding 1, permissions 3, revocation 6, reconciliation 4); 7 human properties. The 26 grant-dependent scenarios and the 2 probes are all kept, with their ids; none is dropped. Nothing of them is automated without a grant: a mock would not prove the browser's behavior, so none was added.

The Windows campaign (`apps/extension/tests/browser/windows/`, procedure `P3-D3-windows-procedure.md`) maps 26 rows to these ids. It needs no server, hosts-file entry, certificate or browser flag: the synthetic origins are answered inside the browser. It has not been run on Windows and is unverified there.

## 10. Mac and Windows on one network (diagnosis 19/12/2026, read only)
The Mac has `en0` 192.168.3.102; Valet's nginx listens on **127.0.0.1** only (80, 443), so Valet is not reachable from the network today; the macOS application firewall is disabled. Other listeners on all interfaces (not mine, not changed): Redis `*:6379`, two web servers on `*:8000` and `*:8080`; with the firewall off they are reachable from the LAN. Valet sites include `signport.test` (MVP-1), `signport-mvp2.test` and `signport-mvp3.test` (other sessions: not touched).

Strategies for HTTPS between the machines, by adequacy: **(A)** existing trusted HTTPS, restricted: not available, the Windows machine does not trust the Valet CA and trusting it is an administrative change plus a CA whose private key must never leave the Mac; **(B)** an isolated reverse proxy for exclusive hosts: possible, needs a listener on the LAN address and a certificate the Windows side trusts; **(C)** an SSH tunnel with services bound to loopback: protects transport but does not replace TLS validation of the origin; **(D)** a real development domain with DNS-01 certificates: the cleanest, needs the maintainer's decision. **None is needed for D3**, because the property under test is the browser's own origin and permission matching, which does not depend on a network; the Mac serves nothing to the D3 campaign and nothing on the Mac was changed. A Mac-side server stays an option only if a later campaign needs real TLS and DNS; it would be a separate decision.

## 11. D4: concrete impacts of the certificate-disclosure policy (decision record, nothing changed)
- **Protocol 2 (new, protocol 1 stays frozen):** `listCertificates` and `readCertificate` move to protocol 2 with the origin bound into the request. The list returns, per certificate, only a fingerprint (the selection handle), the validity dates, and a masked document number (CPF/CNPJ masked in the contract itself, not only in the UI); serial and issuer are not returned unless an authorized flow needs them; the holder name only when the origin is authorized for it. `readCertificate` returns DER only for a fingerprint obtained from a listing of the same origin and session, and only in the flows that need it. New error codes for consent denied and for an unlisted fingerprint. No private key, PIN or password in any message, ever.
- **Bridge contract (page to extension):** the page must not receive the inventory. The bridge needs a *selection request* whose answer is the one certificate the user picked in a UI owned by the extension or the Desktop, not a list; this is a new message type with a schema and limits, to be added to the P3 bridge contract by a deliberate change.
- **Consent:** "a new listing needs explicit consent" is a new consent surface at every listing in the initial phase: decide whether the extension prompt or the Desktop's native window owns it (the Desktop is the safer owner; the cost is one more native window per listing).
- **ADR:** one ADR for the D4 disclosure and selection policy (plan §5 already requires it before D4). It must not weaken the approved contracts: it only narrows what protocol 1 does today.
- **Not changed now:** no contract, no ADR file, no code. D4 and D5 are not started.
