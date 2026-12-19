# P3-D3 — onboarding, diagnostic and revocation of sites: implementation record

**Status: IMPLEMENTED on branch `feat/p3-d3-extension-onboarding` (draft PR), validated at Node level on synthetic doubles. NOT validated in a real browser, NOT merged, NOT formally accepted.** Controlling documents: [plan P3](P3-browser-extension.md) §4, §5, §6 and §7 D3; ADR-0018; [ADR-0019](../architecture/ADR-0019-p3-d2b-release-gate-and-trust-store-format-2.md); [ADR-0020](../architecture/ADR-0020-accelerated-mvp-delivery.md); [P3-D2](P3-D2-contracts-host-trust.md); [P3-D2b](P3-D2b-implementation.md). Base: `main` `114e432`.

Preserved: `OperationalSigning` false; PKCS#11 list empty; protocols 1 and 2, the schemas and the error registry unchanged; Desktop, Protocol, Hub and Engine untouched; no D4 or D5 capability (no page bridge, no certificate, no signing); no new dependency (the approved graph of P3-Q11 is unchanged).

## 1. Scope delivered (`apps/extension` only)

| Piece | Where |
|---|---|
| Options page in Portuguese: host state, exact origin entry, check, access request on its own click, connected sites, inline confirmation of a removal | `src/entrypoints/options/` |
| Origin rules and P3-Q13 | `src/lib/origin.ts` |
| Approvals in `storage.local`, validated entry by entry | `src/lib/approvals.ts` |
| Approve, revoke (plan order), reconcile, check, list; per-origin exclusion; native concurrency bound | `src/lib/manager.ts` |
| Inert content script, registered per approved origin, main frame only | `src/entrypoints/inert.ts`, `src/lib/registrations.ts` |
| Trust actions of protocol 2 on a port negotiated per operation | `src/lib/transport.ts`, `src/lib/protocol.ts` |
| Messages accepted only from the options page | `src/lib/internal.ts` (`managementOperation`) |
| Texts and states for a person | `src/lib/options-view.ts` |
| Manifest `storage`, `scripting`, `optional_host_permissions`, `options_ui`; artifact checks and 18 new negative controls | `wxt.config.ts`, `scripts/check-artifacts.mjs` |
| Mutation tool | `scripts/mutate.mjs` |

## 2. Decisions recorded

- **P3-Q13** (maintainer, Prompt 38.2 of 19/12/2026): a distributed build accepts DNS names only; `localhost` only in a development run of the tool; no build accepts an IP address or another loopback name. No built artifact accepts `localhost`, the synthetic one included: it differs from the candidate in the host name only, which the build evidence requires, so what is tested is what is distributed. The artifact check enforces it on both. `app.signport.test` or any other domain is not treated as a production domain; no domain exception exists in the distribution behaviour.
- **Which origin is passed as issuer** (open question of P3-D2): the origin that the person entered and that passed the rules, equal to the issuer (plan P3 §6.1). The extension never picks it.
- **Order of the two clicks.** The host check comes first, in its own click, and the browser permission is requested in a second click, so that the request is made inside a user gesture and never for an origin that the host does not know.
- **The instance id never reaches the page of options.** The worker keeps it in storage for reconciliation and asks the host to remove the instance **the host reports**, never one that storage names.
- **Untrusted or changed installation.** If the host no longer trusts an origin, or trusts another installation there, the approval is deleted (an unreachable host deletes nothing).
- **Revocation order** (plan P3 §6): stop new requests (delete the approval) → close pending ports (no-op until D4) → unregister the script and remove the permission → ask the host (its own native window confirms). Whatever the host answers, the extension side stays revoked, and the answer says whether the native record remains.
- The popup (diagnostics of D1) is unchanged and stays on protocol 1.
- Removal wording follows G1 of ADR-0019: it applies to the next operations and does not undo signatures already produced or delivered.

## 3. Validation

Node level, with fakes for storage, permissions, scripting and the host, and with the exact bytes of the host's golden file for the trust actions:

- Extension tests **843 passed, 3 skipped** (22 files); typecheck and lint clean; `deps:check` unchanged.
- **Mutation campaign (`pnpm run mutate`): 72/72 killed** (run in CI by the new non-Quick step of the extension job), 1 examined and equivalent and recorded in the tool (the removal asks the host for the instance that storage names, which cannot matter because the approval is deleted first). Targets: origin equality including the port, loopback and address refusals, stored-entry validation, the permission and trust an approval needs, rollback of a failed registration, the order of a revocation, what a revocation says when the host fails, reconciliation, the sender rule and the negotiation of the trust actions.
- Artifact checks: 4 artifacts, **101/101 negative controls rejected** (81 before; 20 new: options page, inert script, `localhost` policy of both artifacts, optional host permission, file allow-list).
- Defects found by the tests while writing them and fixed: a trailing-dot host was accepted as an origin; an approval removal also unregistered the script before pending ports were closed; reconciliation compared only ids and not the pattern, file, frame and world of a registration.

**Not done, and not claimed:**

- **Browser experiments of plan P3 §4 (Chrome and Edge)**: default port, explicit `:443`, other HTTPS ports (grant and injection separately), subdomains, cross-origin frames, navigation, redirects, permission removal and re-grant, browser restart, worker restart, extension update, dynamic registration and exact `sender.origin`. They need a real browser; the protected `browser-runtime` job was not approved by the author of this change. **If a grant turns out wider than the port that is requested, the stage stops and reports** (plan P3 §4: a host-wide grant with narrower enforcement in the worker is an alternative design that is not approved).
- Real Windows 11 evidence of the native removal window; real Chrome and Edge execution of the options page.
- The extension unit tests do not exercise the DOM of the options page (no DOM library is in the approved graph); its logic is in `options-view.ts` and `manager.ts`, and the page is a thin shell.
- The synthetic native host for browser scenarios (`tests/host/host.mjs`) was not extended to protocol 2.

## 3b. Independent security review (one, focused, read-only)

Verdict **accept with changes**; no blocker. Sound: origin entry equals `url.origin` exactly, the sender rule, approval/permission/trust coupling, revocation order, the transport, privacy. Findings and disposition:

| ID | Finding | Disposition |
|---|---|---|
| M1 | a `removeTrust` refusal `INSTANCE_UNTRUSTED` (record changed during the window) was shown as "already absent" with the success tone | fixed: reported as `changed` (warning, "may still recognise the site, verify"); `absent` only for a status `trusted:false`; test and mutant |
| L1 | local revocation trusted the boolean of `permissions.remove` | fixed: the permission is asked again; otherwise `partial`; test with a browser that says removed and keeps it |
| L2 | the origin parser accepted names (underscore, leading hyphen, label over 63) that the canonical `HttpsOrigin` profile refuses | fixed: the profile pattern is applied; new problem `invalid-host`; tests and mutant |
| L3 | the inertness and `localhost` artifact checks were a literal denylist | fixed: wider denylist (global object, frames, import, eval, Proxy, Reflect, ...) and the flag is read as any value, which must be `!1` or `false`; 2 new controls |
| N1 | a failed registration removed the scripts of every site | fixed: only that origin's script, every one only if even that fails; test and mutant |
| N2 | a success text claimed that pages can talk to SignPort (D4) | fixed |
| N3 | the options page kept acting on an origin verified before the text was edited | fixed: editing clears the verification and hides the actions |
| N4 | registration comparison ignored run time and persistence | fixed, with a test and a mutant |

Not established by the review or by anything else here: how Chrome and Edge report the explicit `:443` pattern in `permissions.contains`, `permissions.remove` and `getRegisteredContentScripts` (if they normalise it, reconciliation would remake the registration each time: churn, not a hole). It belongs to the browser experiments.

## 4. User flows available

1. **See whether the Desktop is ready** (installed, available, version, whether it can manage sites), with an action for each failure.
2. **Connect a site:** type the address → *Verificar* → if the Desktop recognises it, *Permitir acesso* (the browser asks) → the site is connected only after the worker confirms.
3. **List and disconnect:** each site shows *Conectado* or *Acesso suspenso*; *Desconectar e remover…* explains the guarantee and then the Desktop opens its own window for the confirmation; the result says exactly what happened on each side.
4. **A site the Desktop does not know:** the page says that the person who administers SignPort must release it on this computer; nothing in the browser can do it.

## 5. Obligations and readiness for D4

- Experiments and real-browser validation above; the protected job is waiting for the maintainer.
- Policy of certificate disclosure (decision before D4), page bridge, request limits and `sender.origin` enforcement for page messages are D4. The worker already accepts nothing from a content script.
- D5 stays blocked by the threat-model decision of ADR-0019 and the §6.1 host check.

## Browser validation (19/12/2026)

The D3 scenarios for a real browser, the protocol 2 synthetic host, the tiers (auto, granted, human), the permission experiments, the certificate disclosure decision for D4 and the Windows procedure are recorded in `P3-D3-browser-validation.md` and `P3-D3-windows-procedure.md`. They have **not been executed in a browser**: the protected `browser-runtime` job awaits the maintainer.
