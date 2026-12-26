// SPDX-License-Identifier: GPL-3.0-or-later
// The two validation levels of P3-D3 (decision of the maintainer, Prompt 38.4, option 3):
//
//   LEVEL A  automated Linux campaign, Chrome for Testing, headless: every scenario that needs no browser grant;
//   LEVEL B  assisted Windows 11 campaign, Google Chrome and Microsoft Edge: the scenarios that need the browser's native
//            permission prompt (the probe and the whole granted tier).
//
// Level A runs in the mode "limited". The mode is part of the plan, fixed before the campaign starts: it is a constant of this
// file AND of the supervisor (tools/ci/browser_campaign.py D3_MODE), and the harness must report the mode it ran in. A scenario
// of level B is never attempted in the limited mode (the headless browser has no prompt to answer: the request never resolves),
// so no timeout, exception or missing result can turn into "needs a person": a scenario that IS attempted and does not pass is
// FAILED, and a scenario that is not attempted is listed here with its reason, by design and in advance.
export const GRANT_MODE = "limited";
export const STATUS_HUMAN = "HUMAN_REQUIRED";

const REASON =
  "the browser's native permission prompt cannot be answered in headless Chrome for Testing: browser.permissions.request never resolves";
const MISSING =
  "a visible native permission prompt answered by a real gesture (headful Google Chrome or Microsoft Edge)";

/** Which suite of the Windows matrix (docs/plans/P3-D3-windows-procedure.md) covers a scenario of level B. */
const EVIDENCE = Object.freeze({
  onboarding: "the probe's observation of what the browser did with the request, and the page text",
  permissions:
    "permissions.contains per pattern, the scriptable hosts and the hosts where the bridge script was injected",
  revocation: "the approvals, the registered scripts, the granted patterns and the trace of the host after the removal",
  reconciliation:
    "the approvals, the registered scripts and the granted patterns after the restart or the external change",
});

/** What the Windows campaign must show for a scenario to be approved: the same assertions as its Linux catalog entry. */
const criterion = (scenario) =>
  `every assertion of the catalog scenario "${scenario.id}" holds with a real grant, and the page shows no false success`;

/** The level B scenarios of the limited mode: the probes of the auto tier and every scenario of the granted tier. */
export function deferredScenarios(auto, granted) {
  return [...auto.filter((scenario) => scenario.probe), ...granted];
}

/** The scenarios the limited mode actually executes. */
export function executedScenarios(auto) {
  return auto.filter((scenario) => !scenario.probe);
}

/** One deferred scenario, as listed in the evidence. The status is fixed by the plan, never by an outcome. */
export function deferredEntry(target, scenario) {
  return {
    id: `${target}: ${scenario.id}`,
    suite: scenario.suite,
    tier: scenario.tier,
    target,
    status: STATUS_HUMAN,
    reason: REASON,
    missing: MISSING,
    windows: `docs/plans/P3-D3-windows-procedure.md, row for "${scenario.id}"`,
    evidence: EVIDENCE[scenario.suite],
    criterion: criterion(scenario),
    situation: "not executed",
  };
}
