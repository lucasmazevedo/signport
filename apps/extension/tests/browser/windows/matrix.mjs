// SPDX-License-Identifier: GPL-3.0-or-later
// The acceptance matrix of level B of P3-D3 (assisted Windows 11 campaign, Google Chrome and Microsoft Edge).
// Every row maps to catalog scenario ids (the same assertions as the automated campaign, run against a real grant) and/or to a
// gesture or observation that only a person can give. A row is PASS only when everything it names is PASS.
//   kind "scenario"  every id in `ids` ran in the real browser (the person clicks the native prompt)
//   kind "gesture"   the person does something in the browser's own UI; the script waits and MEASURES the result
//   kind "observe"   a person reports what they saw; until then the row is HUMAN_REQUIRED
//   kind "auto"      measured without a gesture
export const ID = Object.freeze({
  available: "onboarding: desktop available",
  unknown: "onboarding: site unknown to the Desktop",
  recognised: "onboarding: site recognised, status not inferred from the permission",
  probe: "onboarding: the permission request in this browser is observed, never assumed",
  defaultPort: "permissions: a grant for the default port reaches that origin only",
  otherPort: "permissions: a grant for another port reaches that port only",
  frames: "permissions: subframes and navigation follow the granted origin",
  cancel: "revocation: cancelling the removal changes nothing",
  confirmed: "revocation: confirmed removal",
  declined: "revocation: removal declined in the Desktop still revokes locally",
  changed: "revocation: registry changed during the removal",
  disconnect: "revocation: host disconnects during the removal",
  doubleClick: "revocation: a double click removes once",
  browserRestart: "reconciliation: the connection survives a browser restart",
  workerRestart: "reconciliation: the connection survives a service worker restart",
  outside: "reconciliation: a permission removed outside the extension deletes the approval",
  regrant: "reconciliation: a new grant does not revive the earlier approval",
});

export const STEP = Object.freeze({
  install: "step: install the unpacked extension",
  probeGranted: "step: the browser granted the probe request",
  refusal: "step: the person refuses the native prompt",
  settingsRevoke: "step: site access removed in the browser's own settings",
  settingsRegrant: "step: site access granted again in the browser's own settings",
  reload: "step: the extension is reloaded in the browser",
});

export const OBSERVE = Object.freeze({
  promptText: "observe: the text of the native prompt",
  keyboard: "observe: keyboard navigation of the options page",
  accessibility: "observe: accessibility of the options page",
});

const row = (n, title, kind, ids, extra = {}) => ({
  row: `W${String(n).padStart(2, "0")}`,
  title,
  kind,
  ids,
  ...extra,
});

// A row about the native prompt also needs what a person saw: the browser's result never stands for it.
const allowed = { scenario: ID.probe, actions: ["allow"] };
const refused = { scenario: STEP.refusal, actions: ["deny", "close"] };

export const MATRIX = Object.freeze([
  row(1, "Install the synthetic extension", "gesture", [STEP.install], {
    gesture: "Load unpacked in the disposable profile (once per browser)",
  }),
  row(2, "Identify the synthetic Desktop", "scenario", [ID.available]),
  row(3, "Unknown site refused", "scenario", [ID.unknown]),
  row(4, "Known site recognised", "scenario", [ID.recognised]),
  row(5, "Real click on Permitir acesso", "scenario", [ID.probe], { human: allowed }),
  row(6, "Text of the native prompt", "observe", [OBSERVE.promptText], {
    ask: "Type the prompt's wording, or 'none' if no prompt appeared",
    human: allowed,
  }),
  row(7, "Permission accepted", "scenario", [ID.probe, STEP.probeGranted], { human: allowed }),
  row(8, "Permission refused", "gesture", [STEP.refusal], {
    gesture: "Click Deny (or close) on the native prompt when asked",
    human: refused,
  }),
  row(9, "Default origin", "scenario", [ID.defaultPort]),
  row(10, "Alternate port", "scenario", [ID.otherPort]),
  row(11, "Subdomain", "scenario", [ID.defaultPort, ID.otherPort]),
  row(12, "Different host", "scenario", [ID.defaultPort, ID.otherPort]),
  row(13, "Main frame", "scenario", [ID.defaultPort, ID.frames]),
  row(14, "Subframes", "scenario", [ID.frames]),
  row(15, "Navigation and redirect", "scenario", [ID.frames]),
  row(16, "Revocation by the extension", "scenario", [
    ID.cancel,
    ID.confirmed,
    ID.declined,
    ID.changed,
    ID.disconnect,
    ID.doubleClick,
  ]),
  row(17, "Revocation in the browser's own settings", "gesture", [STEP.settingsRevoke], {
    gesture: "Remove the site access in chrome://extensions or edge://extensions",
  }),
  row(18, "External re-grant without automatic reactivation", "gesture", [ID.regrant, STEP.settingsRegrant], {
    gesture: "Grant the site access again in the browser's own settings",
  }),
  row(19, "Service worker restart", "scenario", [ID.workerRestart]),
  row(20, "Browser restart", "scenario", [ID.browserRestart]),
  row(21, "Extension reload (a true version update is not simulated)", "gesture", [STEP.reload], {
    gesture: "Click Reload on the extension's card",
  }),
  row(22, "Reconciliation", "scenario", [ID.outside]),
  row(23, "Persistence of the decision", "scenario", [ID.browserRestart, ID.workerRestart]),
  row(24, "Keyboard navigation", "observe", [OBSERVE.keyboard], {
    ask: "Tab through the options page: reachable in a logical order, visible focus, Enter activates? pass or fail",
  }),
  row(25, "Accessibility planned in the plan", "observe", [OBSERVE.accessibility], {
    ask: "With the browser's screen reader or its accessibility tree: names, roles and the live status region announced? pass or fail",
  }),
  row(26, "Cleanup", "auto", ["step: cleanup verified"]),
]);

/** The ids the matrix expects from the catalog, so that a catalog change cannot leave a row pointing at nothing. */
export const CATALOG_IDS = Object.freeze([...new Set(Object.values(ID))]);
export const STEP_IDS = Object.freeze([...Object.values(STEP), ...Object.values(OBSERVE), "step: cleanup verified"]);
