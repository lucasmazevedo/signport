<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# P3-D3: assisted Windows 11 campaign (level B), Google Chrome and Microsoft Edge

Level B of the two-level validation of P3-D3 (maintainer decision, Prompt 38.4, option 3). Level A is the automated Linux campaign
(Chrome for Testing, headless), which cannot answer the browser's native permission prompt. This procedure covers what level A
lists as `HUMAN_REQUIRED`. Synthetic data only. **Needs no** personal certificate, PFX, A3 token, PIN, real signature, or change of
`OperationalSigning`, and it does not use the real Desktop. Not for the repository's CI.

## What it can and cannot show
It shows the **browser's** behavior with a real grant: the native prompt, the granularity of the grant per port, subdomain and host,
frames, navigation, removal and re-grant in the browser's own settings, service worker and browser restart, reload. It does **not**
show the Desktop's native confirmation window (the synthetic host confirms a removal silently): that is a separate, separately
authorized campaign. A reload is not a version update: a true update is not simulated and stays HUMAN_REQUIRED.

## Design (what is different from the first draft)
- **No web server, no hosts-file entry, no certificate, no flag.** The synthetic HTTPS origins are answered *inside the browser* by
  request interception (`d3-driver.mjs`), exactly as in the Linux campaign. The browser's own origin and permission matching is
  what is under test, and it is the same with or without a network; nothing leaves the machine and no TLS check is changed.
  Real TLS and DNS would test nothing about this question. (Trusting a certificate authority or editing the hosts file would be a
  system change needing the maintainer's explicit authorization; it is not needed.)
- **The extension is loaded by a person, once per browser** (Load unpacked), because branded Chrome and Edge no longer load an
  extension from the command line. Everything else is driven through the browser's debugging port on `127.0.0.1`. That port is an
  unauthenticated local control channel for as long as it is open (any process of this machine can use it): it is a measurement
  channel and not a change of the browser's protections, but keep the windows short and run `stop` as soon as a browser is done.
- **The native prompt is answered by a person** (that is the point). The script waits, then measures what the browser really did:
  the pattern it returned, `permissions.contains`, which frames the extension can script, where the inert script was injected.
- **Registration is per user (HKCU), not per profile**, and Edge also reads the Chrome key. The campaign registers the test host
  `org.signport.extensiontest` when each browser is started (the Chrome key stays until `cleanup`, and Edge also reads the Chrome key; the allowed origin is the extension id of that browser only), refuses if any registration already exists under that name, never
  writes or removes `org.signport.nativehost`, and removes only a key it created while it still points at its own manifest.
- **Properties are never inferred from each other.** The report keeps apart: the request, the grant, the pattern returned by the
  browser, the effective access, the content-script execution, the sender origin, the worker's approval, and the Desktop's trust
  (which is the synthetic host's registry, controlled apart from the permission).

## Commands (run from `apps/extension`; `W` is the work directory printed by `prepare`)
```
node tests/browser/windows/campaign.mjs preflight --candidate <CANDIDATE_SHA>
node tests/browser/windows/campaign.mjs prepare   --candidate <CANDIDATE_SHA>
node tests/browser/windows/campaign.mjs start     --work W --browser chrome   (person: Load unpacked, when asked) [--confirm-extension-id <id>]
node tests/browser/windows/campaign.mjs run       --work W --browser chrome   (person: clicks the native prompts, when asked)
    [--diagnostic --group <names>]  [--resume]  [--no-ready-gate]  [--budget-minutes N]
node tests/browser/windows/campaign.mjs ready     --work W --step N           (the person is watching: trigger the announced action)
node tests/browser/windows/campaign.mjs answer    --work W --browser chrome --id keyboard --status pass|fail [--note "..."]
node tests/browser/windows/campaign.mjs observe   --work W --browser chrome --step N --prompt yes|no|uncertain --action allow|deny|close|none|uncertain [--run R]
node tests/browser/windows/campaign.mjs stop      --work W --browser chrome
(repeat start/run/answer/stop for edge)
node tests/browser/windows/campaign.mjs cleanup   --work W
node tests/browser/windows/campaign.mjs report    --evidence E   (E is printed by prepare; works after cleanup)
node tests/browser/windows/campaign.mjs status    [--work W]
```
Evidence goes to a new `%USERPROFILE%\signport-d3-evidence\<sha8>-<nonce>` directory (outside the repository; `prepare` refuses a non-empty one and every file carries the campaign nonce, so evidence of another campaign is never reused). Results are append-only for failures: a later `run` can add passes but never erase an earlier FAIL or stop condition. Messages are sanitized (no user name, no paths). `prepare` may create `node_modules` and `.output` (both ignored by git) in the candidate checkout; nothing tracked is written.

## How `start` finds the extension (correction of the first Windows run)
The first physical run took the first `chrome-extension` service worker the browser listed: Chrome's built-in Hangouts. The host was
registered for it, W01 was recorded as passed and every later result was invalid as product evidence. `start` now registers nothing
until it has verified, in this order: (1) it reads the built `manifest.json` and service worker script from the artifact folder;
(2) it looks at every candidate id the browser lists, the profile's Preferences mention, or the folder implies (a sleeping worker has
no target, so it is also found through the files and the record); (3) a candidate has an **identity** only if the browser serves the
very bytes of that manifest and script (or, if it cannot serve them, its own record declares the same name and version) and a **binding**
only if the browser's record loads that id from this exact folder, or the id equals the identifier the browser derives from the folder.
A contradiction (other bytes, another folder, a worker running another script) refuses the candidate whatever else matches; two
candidates that pass are refused as ambiguous; name or version alone never passes. It waits for a late or sleeping candidate and, on
timeout, prints what it saw, why each was set aside and what to check. The Preferences are written lazily and the id derivation is an
assumption about the browser (UNVERIFIED on Windows until the next run): when the binding cannot be observed, `start` prints the id
and the maintainer reruns it with `--confirm-extension-id <id>` after checking that id on the extensions page; the identity and
contradiction checks still apply and a confirmation never overrides them. The registration is then written in a fixed order: manifest for
exactly that id, intent recorded in `state.json`, key written (never over an existing one), the same id verified again, registration
recorded, and only then W01 (a failure rolls back the key this call wrote). A `passed` W01 without the verification record is not a
pass in the report. Attempts that did not verify are kept in `attempts` of the evidence file.

## Redirect, instructions, waits and failure classes (correction of the second Windows run)
- **Redirect.** `context.route` is called only for the first URL of a redirect chain, so the request after the synthetic 302 went to
  DNS (`ERR_NAME_NOT_RESOLVED`; reproduced on macOS with the same Chrome version). The synthetic web is now answered through the
  DevTools `Fetch` domain of the page under test (`d3-intercept.mjs`), which pauses every hop: the redirect stays a real HTTP 302 to
  another origin that the browser follows. Anything not synthetic is failed inside the browser and recorded. `routing-check.mjs`
  checks only this infrastructure in a real browser (no extension, no permission): it is not evidence about permissions.
- **Instruction before the action.** Every operation that may need the native prompt prints `ACTION REQUIRED: <browser> — <row> — …`
  (ALLOW or DENY, the origin) and then waits for `campaign.mjs ready --work W --step N` before triggering it (10 minutes; nothing is triggered
  otherwise). `--no-ready-gate` on `run` removes the wait for a person watching the output directly. The acknowledgement is never
  evidence: the browser's observed result is.
- **Waits.** The assisted campaign waits 5 minutes for the prompt (the automated one, 20 s). The first run read the wait at import
  time and used 20 s. A timeout is neither a refusal nor a pass.
- **Failure classes** (diagnosis only; a failed scenario stays failed): `security-violation` (access or reach wider than approved),
  `missing-human`, `infrastructure`, `product-assertion`. The frames scenario records its parts separately (`subchecks` in the
  report); one that did not run stays `not-run`. The campaign halts for a violation anywhere and, as before, for any failure of a
  `permissions:` scenario or of the refusal step; the class says which of the four it was.
- **Notes.** The prompt's wording is asked for right after the first prompt. An earlier FAIL answer is not replaced by a PASS. After
  the cleanup, `answer --evidence E --nonce <campaign nonce> …` writes `supplemental.json`, listed apart in the report and never changing a row.

## Worker lifecycle, bounds, watchdog and journal (correction of the fourth Windows run)
The fourth physical run stopped making progress at the service worker restart (W19) and ran for more than two hours until the
maintainer ended it; the scenario results, recorded only when a scenario returned, were lost. What was established about the pinned
tools (Playwright 1.64.1, Chrome 159.0.8154.108), by reading the implementation and by `tests/browser/worker-lifecycle-check.mjs`
in a stock Chrome with its own component extensions (not SignPort's extension):
- **`context.serviceWorkers()[0]` is not the candidate.** A branded Chrome lists its own extension workers (three in the macOS
  check). Every lookup is now bound to the verified extension id and the manifest's worker script (`d3-worker.mjs`); a handle also
  has to answer with `chrome.runtime.id` and the manifest's name and version; nothing is ever read from another extension's worker.
- **A stopped worker stays in `serviceWorkers()` and an evaluation on it never returns by itself.** `Worker.evaluate` awaits the
  worker's execution context outside any timeout (`coreBundle.js`, class `Worker`); a worker stopped through the DevTools protocol
  emits no `close`; when it starts again the SAME Worker object answers again, in a new execution context. The wait for
  `serviceWorkers().length === 0` could therefore never be satisfied, and an evaluation on a dormant worker (also after the browser
  suspends it) can stay pending without end. CONFIRMED in the stock browser. `CDPSession.send`, `Page.evaluate` and `Page.close`
  have no bound either; which of these held the physical run is NOT established (the run cannot be reproduced on this machine).
- **The next `serviceworker` event can be another extension's** (observed: after a stop, the first event was a component extension's
  worker). It is never taken as proof of the candidate.
- **The restart is now established, not assumed.** The candidate's worker is active (runtime id) and carries a marker global; the
  browser reports a running version of the candidate's worker script (`ServiceWorker.workerVersionUpdated`); only that version is
  stopped (`ServiceWorker.stopWorker`, never `stopAllWorkers`); the browser reports it stopped, then running again; the worker
  answers again with the same runtime id and WITHOUT the marker (a new execution context); permissions, approvals and registered
  scripts are as before. No sleep stands in for an observation. A transition that cannot be observed is an infrastructure failure
  with diagnostics, never a pass. A natural suspension and an explicit stop are not assumed identical: only the explicit stop is
  exercised. The browser restart (W20) also checks that the extension's session storage did not survive. (W20 closes the browser normally; see the next section.)
- **Every automation operation is bounded** (`bounded.mjs`): 15 s an operation, 30 s navigation and connection, 60 s worker
  recovery, 90 s browser restart, 120 s of AUTOMATED time per scenario. A person's waits (readiness 10 min, native prompt 5 min,
  a gesture 5 min) have their own bound and are not counted in the automated time. A bound does not cancel the work, so a timeout
  is recorded as an orphan, its late outcome is dropped, whatever it tries to write after its scenario ended is refused, and the next
  scenario starts on a new connection (reconnect and identity check, or a restart of the browser this campaign started).
- **A watchdog in another process.** `run` is a supervisor that starts the campaign (`run-worker`) as a child. The child reports a
  heartbeat every 5 s with the operation it is in and how long its bound is. The supervisor ends it when the heartbeat stops for 90 s
  (blocked loop), when one operation outlives its bound by 20 s, or when the run exceeds its total budget (7 h official, 60 min
  diagnostic); it then records the interruption, stops only the browser this campaign started and exits with code 3
  (`INFRASTRUCTURE FAILURE`). The child prints a progress line at least every 30 s, e.g.
  `[Chrome][W19] Reiniciando service worker. Etapa: aguardando novo contexto. Tempo: 18 s de 60 s.` and, while waiting for a person,
  `[Chrome][W08] Aguardando confirmação do mantenedor. Ação: negar permissão. Tempo restante: 4 min.`
- **Incremental evidence** (`windows/journal.mjs`): one append-only `events-<browser>.jsonl` per browser; every writer (`start`, `run`,
  `answer`, the supervisor, `cleanup`) appends checksummed lines, so `answer` and `run` can no longer overwrite each other and a torn
  line is ignored. It records, per scenario and attempt: started, each operator instruction, each readiness acknowledgement, each
  permission observation (access held before, gesture requested, outcome), each finished sub-check, completed; and the stop condition,
  the browser's termination and start, the interruption and the cleanup. `report` reconstructs the state from the journal: a scenario
  that started and never completed is an `interrupted` infrastructure FAIL, never a pass; an earlier failure is never erased; the
  report can be built from a killed run. Evidence directories written before the journal (`results-<browser>.json`) are still read.
- **Operator readiness, native gesture, existing access and product approval are four different things.** If the browser already
  holds the access and the scenario only needs the site connected, the person is not asked (the click then resolves with no prompt)
  and the observation says `accessHeldBefore: true, gestureRequested: false`. A scenario that needs the real gesture (the probe, a
  refusal, the external re-grant) never skips it: finding the access already held there is an infrastructure failure of the
  precondition, not a pass.
- **Diagnostic and resume.** `run --diagnostic --group <names>` (groups: `artifact`, `onboarding`, `permission-probe`, `ports`,
  `frames`, `worker-restart`, `browser-restart`, `lifecycle` (W19 and W20), `revocation`, `reconciliation`, `human`) writes a separate
  `diagnostic-<browser>.jsonl`; it can never be acceptance and the report lists it apart. `run --resume` continues an official run
  and executes only what has no usable result (missing, or failed by infrastructure or a missing person); it is refused after a stop
  condition and when the browser version, the extension id or the artifact hashes differ from the earlier run. Chrome and Edge are run
  independently (`--browser`).

## Browser restart (W20) is a normal close (correction of the fifth run)
The fifth run (diagnostic, candidate aab14ec) passed W19 and failed W20 as a product assertion: after the restart the extension was
recognised but the permission, the approval, the content script and the site in the list were all absent, about 1.7 s after the
grant. The campaign ended the browser with `taskkill /T /F`. Decided: **W20 is the normal close of the browser followed by a new
launch on the same profile**; a forced end is not a restart.
- **What was confirmed.** In Playwright 1.64.1 `browser.close()` of a browser reached with `connectOverCDP` only closes the WebSocket
  (`coreBundle.js`, `WebSocketTransport.closeAndWait`): a disconnection is not a close (`tests/browser/browser-close-check.mjs`,
  stock Chrome 159, disposable profile: the browser stays alive with 10 to 13 processes after the disconnection). The browser's own
  command is `Browser.close`; it returns before the processes end, so the proof is that no process carries the profile and that
  the profile is released. A cookie written 1.5 s before a forced end was lost; the same cookie survived a normal close. That shows
  the class of behaviour (the browser commits some data on a delay) with a stock browser; it does NOT show that the permission was
  lost that way: SignPort's extension and its permission cannot be loaded in that browser on this machine.
- **What is not confirmed.** That the missing permission, approval and script of the fifth run came from the forced end. It is the
  leading hypothesis (the extension's reconciliation only removes what the browser reports as absent, see below); the new
  readings below separate it from the alternatives.
- **How W20 closes the browser** (`windows/browser-control.mjs`): the process is proved to be the one this campaign launched
  (image path and start time); `Browser.close` is sent through a browser-level CDP session; the campaign waits for every process whose
  command line names this profile to end and for the profile lock (`lockfile`, `SingletonLock`) to be released, 30 s at most;
  an unreadable process list is "unknown", never "gone". Only then the same profile, the same extension folder and the same
  extension id are launched again, the CDP connection is rebuilt and the candidate's identity is verified again. If the browser does
  not close in time the failure is recorded (`browser-close-failed`), the campaign ends the process it proved to be its own as a
  RECOVERY (`browser-terminated`, `by: recovery`), and the scenario is an infrastructure failure: W20 can never pass on a close
  that did not happen.
- **What is written** (journal events, no personal paths, no certificate data): the operations that failed, timed out or took 2 s or
  more (name, duration, outcome, reason); `browser-close-requested`, `browser-exited` (duration, processes 0, profile released),
  `browser-close-failed`, `browser-terminated` (mechanism); the logical profile (`chrome:<8 hex>`, a digest, never the path); the
  extension's entry in the closed profile's own preference files before the restart (`profile-observed`: the host patterns the
  browser recorded as granted and active; the `after-close` reading is the browser's final word, the `before-close` one is taken while the browser still runs and may lag); and, before the close and after the
  restart, each property on its own with its order and monotonic moment (`persistence-observed`): extension id and version,
  approvals in `storage.local`, the effective permission, the granted patterns, the registered scripts with `persistAcrossSessions`,
  the session-storage marker and, last (listing the sites can reconcile), the connected state shown by the page.
- **Does the tool itself remove the grant?** Reviewed, not found. Between the grant and the restart the tool does not remove a
  permission, clear storage, recreate the profile, change the loaded folder, change the extension id or edit a preference file: the
  reset (`resetExtension`) runs only when a scenario opens; the restart reuses `profiles/<browser>`, the same `--load` folder
  (installed by the maintainer through Load unpacked, verified by `start`) and the registry key; `Preferences` and `Secure
  Preferences` are only read. The extension's start-up path (`onStartup`, `onInstalled`, `permissions.onAdded/onRemoved`) is one
  serialized reconciliation that only deletes an approval whose permission the browser says is absent, keeps (suspended) an approval
  whose permission cannot be read, never creates an approval and never requests a permission; three triggers together change nothing
  on a whole approval (tests in `tests/unit/manager.test.ts`). The product is unchanged.
- **Guards added after the independent review.** A close is asked only of an endpoint whose browser process id (`SystemInfo.getProcessInfo`)
  is the pid this campaign recorded; a profile whose processes cannot be seen at the start proves nothing (the close is refused as
  "blind"); the main process must also be gone; a profile path is matched with the quotes and the case Windows uses. A stop condition
  seen in a diagnostic run, or a failure of the evidence storage (marker `storage-failure.json` in the evidence directory), blocks every
  later run on that evidence; the stop condition is written before the completion line of its scenario. One run per browser at a
  time (`run-<browser>.lock`). A browser that did not close and was ended by recovery is started again before the next scenario. A
  browser whose version changed while it was closed fails the restart. Error texts written to the journal are scrubbed of personal paths.
  Residual risks (not removed): a process-id reuse between the identity check and `taskkill /T` (the identity is checked right
  before; a single atomic operation is not available through `taskkill`), and the real command lines of Chrome 159 and Edge 159 children on Windows.
- **Abrupt end** is a separate diagnostic, not W20, not acceptance, never started by the campaign on its own:
  `run --diagnostic --abrupt-diagnostic --group abrupt` (it needs a separate authorization on the physical machine). It ends the
  proved-own browser by force and judges safety only: more after than before (a new origin, approval or script, a removal undone) is
  a `security-violation`; less is a conservative loss and is reported as such.

### What the Windows operator does, in two phases
Phase A (diagnostic, short): `preflight`, `prepare`, `start --browser chrome` (Load unpacked), then
`run --work W --browser chrome --diagnostic --group lifecycle`, `report`, `cleanup`. W19 and W20 each need the access, but a native
prompt is not guaranteed for the second request: after the reset the browser may grant the same origin again without showing one
(observed once; the cause is a hypothesis). If none appears, do nothing and tell the maintainer. Neither case passes or fails a prompt
criterion, because W19 and W20 are persistence checks only. It exercises the
candidate worker lookup, the worker lifecycle, the browser restart, the watchdog and the journal on the real extension, and needs
no other part of the matrix. Phase B (official, only after Phase A succeeded): a new `prepare` (new nonce and evidence directory) and
the full campaign below, Chrome and then Edge.

## Acceptance matrix
Status per row and browser: `PASS`, `FAIL`, `HUMAN_REQUIRED` (waiting for a person's answer), `NOT_RUN`. A row is PASS only when every
id it names is PASS. A broader reach than the approved origin, or access left after a refusal, is a **stop condition**: the run stops, the report is FAIL, no
mitigation is applied, and the maintainer decides.

| Row | What | Kind | Catalog ids and steps | Person does |
|---|---|---|---|---|
| W01 | Install the synthetic extension | gesture | `step: install the unpacked extension` | Load unpacked in the disposable profile (once per browser) |
| W02 | Identify the synthetic Desktop | scenario | `onboarding: desktop available` | clicks the native prompt when it appears (scenario rows) |
| W03 | Unknown site refused | scenario | `onboarding: site unknown to the Desktop` | clicks the native prompt when it appears (scenario rows) |
| W04 | Known site recognised | scenario | `onboarding: site recognised, status not inferred from the permission` | clicks the native prompt when it appears (scenario rows) |
| W05 | Real click on Permitir acesso | scenario | `onboarding: the permission request in this browser is observed, never assumed` | clicks the native prompt when it appears (scenario rows) |
| W06 | Text of the native prompt | observe | `observe: the text of the native prompt` | Type the prompt's wording, or 'none' if no prompt appeared |
| W07 | Permission accepted | scenario | `onboarding: the permission request in this browser is observed, never assumed` | clicks the native prompt when it appears (scenario rows) |
| W08 | Permission refused | gesture | `step: the person refuses the native prompt` | Click Deny (or close) on the native prompt when asked |
| W09 | Default origin | scenario | `permissions: a grant for the default port reaches that origin only` | clicks the native prompt when it appears (scenario rows) |
| W10 | Alternate port | scenario | `permissions: a grant for another port reaches that port only` | clicks the native prompt when it appears (scenario rows) |
| W11 | Subdomain | scenario | `permissions: a grant for the default port reaches that origin only`<br>`permissions: a grant for another port reaches that port only` | clicks the native prompt when it appears (scenario rows) |
| W12 | Different host | scenario | `permissions: a grant for the default port reaches that origin only`<br>`permissions: a grant for another port reaches that port only` | clicks the native prompt when it appears (scenario rows) |
| W13 | Main frame | scenario | `permissions: a grant for the default port reaches that origin only`<br>`permissions: subframes and navigation follow the granted origin` | clicks the native prompt when it appears (scenario rows) |
| W14 | Subframes | scenario | `permissions: subframes and navigation follow the granted origin` | clicks the native prompt when it appears (scenario rows) |
| W15 | Navigation and redirect | scenario | `permissions: subframes and navigation follow the granted origin` | clicks the native prompt when it appears (scenario rows) |
| W16 | Revocation by the extension | scenario | `revocation: cancelling the removal changes nothing`<br>`revocation: confirmed removal`<br>`revocation: removal declined in the Desktop still revokes locally`<br>`revocation: registry changed during the removal`<br>`revocation: host disconnects during the removal`<br>`revocation: a double click removes once` | clicks the native prompt when it appears (scenario rows) |
| W17 | Revocation in the browser's own settings | gesture | `step: site access removed in the browser's own settings` | Remove the site access in chrome://extensions or edge://extensions |
| W18 | External re-grant without automatic reactivation | gesture | `reconciliation: a new grant does not revive the earlier approval`<br>`step: site access granted again in the browser's own settings` | Grant the site access again in the browser's own settings |
| W19 | Service worker restart | scenario | `reconciliation: the connection survives a service worker restart` | clicks the native prompt when it appears (scenario rows) |
| W20 | Browser restart | scenario | `reconciliation: the connection survives a browser restart` | clicks the native prompt when it appears (scenario rows) |
| W21 | Extension reload (a true version update is not simulated) | gesture | `step: the extension is reloaded in the browser` | Click Reload on the extension's card |
| W22 | Reconciliation | scenario | `reconciliation: a permission removed outside the extension deletes the approval` | clicks the native prompt when it appears (scenario rows) |
| W23 | Persistence of the decision | scenario | `reconciliation: the connection survives a browser restart`<br>`reconciliation: the connection survives a service worker restart` | clicks the native prompt when it appears (scenario rows) |
| W24 | Keyboard navigation | observe | `observe: keyboard navigation of the options page` | Tab through the options page: reachable in a logical order, visible focus, Enter activates? pass or fail |
| W25 | Accessibility planned in the plan | observe | `observe: accessibility of the options page` | With the browser's screen reader or its accessibility tree: names, roles and the live status region announced? pass or fail |
| W26 | Cleanup | auto | `step: cleanup verified` | clicks the native prompt when it appears (scenario rows) |

Scenario ids are the entries of `apps/extension/tests/browser/d3-scenarios.mjs`; `step:` ids are in `windows/steps.mjs` and `observe:`
ids are answered by a person with the `answer` command (`--id` matches a part of the id: `prompt`, `keyboard`, `accessibility`).

### What the person saw (W05–W08)
The click (by the tool), `ready`, the access held before, the browser's result and the person's account are recorded apart. W05, W06
and W07 need, besides their results, `observe` with `--prompt yes --action allow` for the probe attempt; W08 needs `--prompt yes`
with `--action deny` or `close` for the refusal attempt. Anything else, nothing, or two different accounts leaves `HUMAN_REQUIRED`;
a FAIL stays FAIL. `--step` is the number of the instruction, so acceptance needs the ready gate (not `--no-ready-gate`); `--run` is
asked for when the number was used in more than one run. W19 and W20 remain persistence checks and accept nothing about the prompt.

**Order of W08.** The refusal runs first, before any grant. It is refused, also on `--resume`, when either journal of that browser
shows an earlier run or request or has an unreadable line: use `prepare` again for a new work directory. A diagnostic run on the
same work directory therefore rules out a later official run there. The journal cannot show access granted by hand outside the
campaign, nor what the browser itself remembers.

## Deferred by level A (the 14 scenarios per browser that this campaign must cover)
Each is listed in the Linux evidence as `HUMAN_REQUIRED` with its reason (the headless browser cannot answer the native prompt:
`browser.permissions.request` never resolves), the missing precondition (a visible native prompt answered by a real gesture), this
procedure as the equivalent, the evidence and the criterion (every assertion of the catalog scenario holds with a real grant):
- `onboarding: the permission request in this browser is observed, never assumed`
- `permissions: a grant for the default port reaches that origin only`
- `permissions: a grant for another port reaches that port only`
- `permissions: subframes and navigation follow the granted origin`
- `revocation: cancelling the removal changes nothing`
- `revocation: confirmed removal`
- `revocation: removal declined in the Desktop still revokes locally`
- `revocation: registry changed during the removal`
- `revocation: host disconnects during the removal`
- `revocation: a double click removes once`
- `reconciliation: the connection survives a browser restart`
- `reconciliation: the connection survives a service worker restart`
- `reconciliation: a permission removed outside the extension deletes the approval`
- `reconciliation: a new grant does not revive the earlier approval`

## Origins and patterns
Origins under test: `https://a.example.invalid`, `https://a.example.invalid:443` (the explicit default port: the issuer is the
canonical origin without it, and the match pattern always carries the port, `https://a.example.invalid:443/*`),
`https://a.example.invalid:8443`, `https://sub.a.example.invalid`, `https://b.example.invalid`. The Desktop's trust for each origin is
set by the scenario, one origin at a time; the presets in the work directory (`default-only`, `port-8443-only`, `subdomain-only`,
`other-host-only`, `none`) never approve every origin, and the permission is requested separately from the trust.

## Cleanup
`cleanup` stops the browsers it started, removes only the registration it created or had recorded as intended before writing it (an interrupted `start`), only while the key is the test host's own and still holds this campaign's manifest path, deletes the work directory (profiles, manifests,
wrapper) and verifies: no work directory, no test host key for either browser, the real host keys untouched. A failed verification
is reported, never ignored.

## Prompt for the Claude Code of the Windows machine
```
You are on the maintainer's physical Windows 11 machine. Run the assisted P3-D3 level B campaign for the exact candidate
<CANDIDATE_SHA> of the repository lucasmazevedo/signport (branch feat/p3-d3-extension-onboarding, PR #90, NOT merged). Synthetic data
only. Do not touch certificates, PFX files, A3 tokens, PINs, the real SignPort Desktop or its registration (org.signport.nativehost),
and never change OperationalSigning. Do not modify the repository and do not commit. No browser flag, no certificate trust, no hosts
file edit, no administrative elevation: stop and ask if any step seems to need one.

1. Get the candidate in a SEPARATE checkout (not your working one):
   git fetch origin feat/p3-d3-extension-onboarding
   git worktree add ..\signport-d3-candidate <CANDIDATE_SHA>   (detached HEAD at exactly that commit)
   cd ..\signport-d3-candidate ; git rev-parse HEAD  (must print <CANDIDATE_SHA>) ; git status --porcelain (must be empty)
2. cd apps\extension ; pnpm install --frozen-lockfile
3. node tests/browser/windows/campaign.mjs preflight --candidate <CANDIDATE_SHA>
   Read the JSON. If "ok" is false, report the problems and stop (do not work around a refusal). Report the versions found
   (Windows, Chrome, Edge, Node, pnpm, Git) without assuming they match any earlier campaign.
4. node tests/browser/windows/campaign.mjs prepare --candidate <CANDIDATE_SHA>   (note the work and evidence directories)
5. For chrome, then for edge:
   a. node tests/browser/windows/campaign.mjs start --work <W> --browser <b>
      Tell the maintainer, in one sentence, to use "Load unpacked" in the window that opened and pick the folder the script prints.
      The command exits 0 only with "ok": true and an extensionId it verified. If it prints diagnostics (not verified, ambiguous,
      folder not confirmed), report them verbatim and stop: do not pick an id yourself. If it asks for --confirm-extension-id, show the
      id to the maintainer, who confirms it on the browser's extensions page (name SignPort, the same id); only then rerun with it.
   b. node tests/browser/windows/campaign.mjs run --work <W> --browser <b>   (run it in the background and follow its output)
      The script prints lines starting with "ACTION REQUIRED:". For one that asks to confirm readiness, relay it, wait for the
      maintainer to say they are watching, then run: campaign.mjs ready --work <W> --step <N>. Never run "ready" on your own. Relay each one to the maintainer in one short sentence (which window,
      which button, Allow or Deny). The native prompt is outside the page: if you can take a screenshot of the screen, save it in
      the evidence directory (only the browser window or the prompt, never the whole desktop; check it shows no user name); if not, ask the maintainer to read the prompt's wording and record it with the answer command.
      For a line that asks to record an observation, ask the maintainer whether they saw the prompt and what they did, and record
      exactly that with the observe command (uncertain when unsure). Never fill it from the script's output.
      If the output contains "STOP CONDITION", stop everything, do not mitigate, run cleanup then report, and report it.
      The run prints a progress line at least every 30 seconds. If it prints "INFRASTRUCTURE FAILURE" (exit code 3) the watchdog ended
      the campaign: do not rerun anything, run stop for that browser, then report and cleanup, and tell the maintainer which operation
      and scenario it names. Completed evidence is kept and the interrupted scenario counts as failed. If the message says the
      EVIDENCE STORAGE FAILED, free the disk or fix the folder and report: nothing after the last durable line counts.
   c. Ask the maintainer the three observation questions (prompt text, keyboard navigation, accessibility), and record each with
      the answer command (--id prompt|keyboard|accessibility --status pass|fail --note "<short>").
   d. node tests/browser/windows/campaign.mjs stop --work <W> --browser <b>
6. node tests/browser/windows/campaign.mjs cleanup --work <W> ; then node tests/browser/windows/campaign.mjs report --evidence <E>
   Confirm the cleanup JSON has "verified": true and the residue lists no work directory and the test host keys absent.
7. Report to the maintainer: the report.json rows (PASS, FAIL, HUMAN_REQUIRED, NOT_RUN) per browser, the versions, the stop condition
   if any, the residue check, and the path of the evidence directory. Do not claim the D3 is accepted: only list what passed.
   Remove the git worktree (git worktree remove ..\signport-d3-candidate) after the evidence is saved.
```
