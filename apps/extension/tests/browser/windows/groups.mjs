// SPDX-License-Identifier: GPL-3.0-or-later
// Which scenarios a run executes. The official run executes everything; a diagnostic run executes the groups it names and
// never counts as acceptance. A resume of an official run executes only what has no usable result, and only when the evidence
// identity proves it is the same campaign. Test only.
import { ABRUPT_SCENARIOS } from "../d3-abrupt.mjs";
import { ID, STEP } from "./matrix.mjs";

export const GROUPS = Object.freeze({
  onboarding: [ID.available, ID.unknown, ID.recognised],
  "permission-probe": [ID.probe],
  ports: [ID.defaultPort, ID.otherPort],
  frames: [ID.frames],
  "worker-restart": [ID.workerRestart],
  "browser-restart": [ID.browserRestart],
  revocation: [ID.cancel, ID.confirmed, ID.declined, ID.changed, ID.disconnect, ID.doubleClick],
  reconciliation: [
    ID.outside,
    ID.regrant,
    ID.workerRestart,
    ID.browserRestart,
    STEP.settingsRevoke,
    STEP.settingsRegrant,
    STEP.reload,
  ],
  human: [STEP.refusal, STEP.settingsRevoke, STEP.settingsRegrant, STEP.reload],
  // No scenario: the candidate's identity, its artifact and its worker are verified, nothing else.
  artifact: [],
  // The two restarts the physical incident was about, together: two grants, no other prerequisite.
  lifecycle: [ID.workerRestart, ID.browserRestart],
  // Never part of any other group, and only ever run with --abrupt-diagnostic (a forced end of the browser, on purpose).
  abrupt: ABRUPT_SCENARIOS.map((scenario) => scenario.id),
});

/** The scenarios of the catalog that the named groups select (a scenario in two groups is selected once). */
export function selectCatalog(names, catalog) {
  for (const name of names)
    if (!(name in GROUPS)) throw new Error(`unknown group ${name}; known: ${Object.keys(GROUPS).join(", ")}`);
  const wanted = new Set(names.flatMap((name) => GROUPS[name]));
  const keep = (list) => list.filter((scenario) => wanted.has(scenario.id));
  return { auto: keep(catalog.auto), granted: keep(catalog.granted) };
}

const ASKED = new Set(["run-started", "scenario-started", "operator-instruction", "permission-observation", "grant"]);

/**
 * Whether the refusal of the native prompt may run on this profile. It takes the raw journals of both modes: any earlier run or
 * request, of any campaign identity, or a line that cannot be read, leaves the history of the profile uncertain.
 */
export function refusalPrecondition(official, diagnostic) {
  for (const { events, rejected } of [official, diagnostic])
    if (rejected > 0 || events.some((event) => ASKED.has(event.kind)))
      return {
        ok: false,
        reason:
          "the refusal step needs a profile never asked for access: this one has an earlier run or an unreadable evidence line; use prepare for a new work directory",
      };
  return { ok: true };
}

const REDO = new Set(["infrastructure", "missing-human"]);

/**
 * What a resume of an official run may execute. Refused when the campaign stopped on a violation, when a scenario's failure is
 * about the product (it is never run again to look for a pass), or when the identity of what was executed before (browser
 * version, extension, artifact) is not the identity of what would be executed now.
 */
export function resumePlan({ data, ids, identity }) {
  if (data.stopCondition)
    return { ok: false, reason: "the campaign stopped on a security condition: it is not resumed" };
  const last = data.runs.at(-1);
  if (last) {
    for (const key of ["version", "extensionId"])
      if (last[key] !== identity[key])
        return { ok: false, reason: `${key} differs from the earlier run: resuming would mix evidence` };
    if (JSON.stringify(last.artifacts ?? null) !== JSON.stringify(identity.artifacts ?? null))
      return { ok: false, reason: "the artifact differs from the earlier run: resuming would mix evidence" };
  }
  const todo = [];
  for (const id of ids) {
    const result = data.results[id];
    // A product failure recorded in any earlier attempt is never looked at again for a pass.
    if ((data.history?.[id] ?? []).some((entry) => entry.failures !== undefined && !REDO.has(entry.classification)))
      continue;
    if (!result) todo.push(id);
    else if (result.status === "failed" && REDO.has(result.classification)) todo.push(id);
  }
  return { ok: true, todo };
}

/**
 * Whether an OFFICIAL run may start on the evidence of a browser. None after a stop condition seen in ANY mode (a security stop,
 * official or diagnostic, is not undone by running again), none after a failure of the evidence storage; a second one on the same evidence only as an explicit resume, and a resume has its own plan (resumePlan).
 */
export function officialRunDecision(data, { resume, diagnostic = null, storageFailed = false }) {
  if (storageFailed)
    return {
      ok: false,
      reason:
        "the evidence storage failed in an earlier run of this campaign: a result may be missing, so it is not run again",
    };
  if (data.stopCondition || diagnostic?.stopCondition)
    return { ok: false, reason: "the campaign stopped on a security condition: no further official run" };
  if (data.runs.length > 0 && !resume)
    return {
      ok: false,
      reason: "this browser already has an official run in the evidence: use --resume to continue it",
    };
  return { ok: true };
}
