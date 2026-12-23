// SPDX-License-Identifier: GPL-3.0-or-later
// Pure helpers of the assisted Windows campaign (level B of P3-D3): everything that decides something is here, so it is tested
// on any machine; the parts that touch Windows (registry, processes, the browser) live in campaign.mjs and call these.
import { INSTANCE, OTHER, SITE, SITE_PORT, SUBDOMAIN } from "../d3-scenarios.mjs";
import { MATRIX, STEP } from "./matrix.mjs";

export const HOST_NAME = "org.signport.extensiontest";
/** The real Desktop's host: read for the record, never written, never removed. */
export const REAL_HOST_NAME = "org.signport.nativehost";
export const STATUS = Object.freeze({
  PASS: "PASS",
  FAIL: "FAIL",
  HUMAN_REQUIRED: "HUMAN_REQUIRED",
  NOT_RUN: "NOT_RUN",
});

/** HKCU, per user: the registration is visible to every profile of that browser, which is why it is made only for the test. */
export const REGISTRY = Object.freeze({
  chrome: `HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts\\${HOST_NAME}`,
  edge: `HKCU\\Software\\Microsoft\\Edge\\NativeMessagingHosts\\${HOST_NAME}`,
});
export const REAL_REGISTRY = Object.freeze({
  chrome: `HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts\\${REAL_HOST_NAME}`,
  edge: `HKCU\\Software\\Microsoft\\Edge\\NativeMessagingHosts\\${REAL_HOST_NAME}`,
});

/**
 * Whether the registration may be created. `existing` is what was found under the key (null = absent). Anything found is a
 * conflict: it is refused, never replaced, and the campaign recreates nothing it did not create.
 */
export function registrationPlan(browser, existing) {
  const key = REGISTRY[browser];
  if (key === undefined) return { ok: false, key: null, reason: `unknown browser ${browser}` };
  if (existing !== null && existing !== undefined)
    return {
      ok: false,
      key,
      reason: "a registration of the test host already exists under this user: refusing to replace it",
    };
  return { ok: true, key, reason: "absent: it will be created for this test and removed by the cleanup" };
}

/**
 * What the cleanup may remove: only a key this campaign recorded (as created, or as intended before the write, which covers an
 * interruption between the write and its persistence), only under the test host's own key, and only while it still holds this
 * campaign's own manifest path. The real Desktop host's key is never removable.
 */
export function removalPlan(recorded, current) {
  if (!recorded?.created && !recorded?.pending)
    return { remove: false, reason: "this campaign did not create the registration" };
  if (!Object.values(REGISTRY).includes(recorded.key))
    return { remove: false, reason: "the recorded key is not the test host's key: not touched" };
  if (current === null || current === undefined) return { remove: false, reason: "already absent" };
  if (current !== recorded.manifest)
    return { remove: false, reason: "the registration no longer points at this campaign's manifest: not touched" };
  return {
    remove: true,
    reason: recorded.created
      ? "created by this campaign and unchanged"
      : "intended by this campaign (interrupted write) and unchanged",
  };
}

export function nativeManifest({ extensionId, wrapper }) {
  // Exactly one origin, and only a well-formed id: an empty, wildcard or list value never reaches a registration.
  if (!/^[a-p]{32}$/.test(String(extensionId)))
    throw new Error("the extension id is not a verified browser identifier");
  return {
    name: HOST_NAME,
    description: "SignPort extension test host (synthetic data only)",
    path: wrapper,
    type: "stdio",
    allowed_origins: [`chrome-extension://${extensionId}/`],
  };
}

/** `@echo off` first: anything the wrapper prints would corrupt the native messaging stream. */
export function wrapperText({ node, hostScript, scenario, trace }) {
  return `@echo off\r\n"${node}" "${hostScript}" --serve "${scenario}" "${trace}"\r\n`;
}

const trust = (...origins) => ({
  dual: true,
  trust: Object.fromEntries(origins.map((origin) => [origin, INSTANCE])),
  processes: [],
});
/** Presets for manual use; the campaign itself rewrites the registry for every scenario. No preset approves everything by default. */
export const PRESETS = Object.freeze({
  "default-only": trust(SITE),
  "port-8443-only": trust(SITE_PORT),
  "subdomain-only": trust(SUBDOMAIN),
  "other-host-only": trust(OTHER),
  none: trust(),
});

export const BROWSERS = Object.freeze(["chrome", "edge"]);

/** Keeps a message short and free of local names. */
export function sanitize(text, { home = "", user = "", work = "" } = {}) {
  let out = String(text ?? "");
  for (const [needle, token] of [
    [work, "<work>"],
    [home, "<home>"],
    [user, "<user>"],
  ]) {
    if (needle) out = out.split(needle).join(token);
  }
  return out.slice(0, 300);
}

/**
 * W01 (the installation) counts only with the record the discovery wrote after verifying the extension: a "passed" result without
 * it (evidence of the first draft of the tool, or an incomplete run) is not a pass.
 */
export function installVerified(data) {
  const record = data?.install;
  return record?.verified === true && typeof record.extensionId === "string" && record.extensionId === data.extensionId;
}

const humanSeen = (row, confirmed) => {
  if (!row.human) return true;
  const seen = confirmed[row.human.scenario];
  return seen?.prompt === "yes" && row.human.actions.includes(seen.action);
};

/**
 * The status of one matrix row for one browser. `results` maps an id to { status: "passed" | "failed" | "unavailable", failures },
 * `answers` maps an id to { status: "PASS" | "FAIL", note }. A row is PASS only if every id it names is PASS: a missing id is
 * NOT_RUN (or HUMAN_REQUIRED when it is waiting for a person), never PASS, and one FAIL fails the row.
 */
export function rowStatus(row, results = {}, answers = {}, confirmed = {}) {
  const parts = row.ids.map((id) => {
    const answer = answers[id];
    if (answer) return answer.status === "PASS" ? STATUS.PASS : STATUS.FAIL;
    const result = results[id];
    if (result?.status === "passed") return STATUS.PASS;
    if (result?.status === "failed") return STATUS.FAIL;
    return row.kind === "observe" ? STATUS.HUMAN_REQUIRED : STATUS.NOT_RUN;
  });
  if (parts.includes(STATUS.FAIL)) return STATUS.FAIL;
  if (parts.every((part) => part === STATUS.PASS))
    return humanSeen(row, confirmed) ? STATUS.PASS : STATUS.HUMAN_REQUIRED;
  return parts.includes(STATUS.NOT_RUN) ? STATUS.NOT_RUN : STATUS.HUMAN_REQUIRED;
}

/** FAIL beats NOT_RUN beats HUMAN_REQUIRED beats PASS. Used for the overall verdict, never to raise one. */
export function worst(statuses) {
  for (const status of [STATUS.FAIL, STATUS.NOT_RUN, STATUS.HUMAN_REQUIRED])
    if (statuses.includes(status)) return status;
  return STATUS.PASS;
}

const withoutInstall = (results = {}) =>
  Object.fromEntries(Object.entries(results).filter(([id]) => id !== STEP.install));

/** The report of the campaign for both browsers. It never says "accepted": that is a verdict for people. */
export function buildReport({ candidate, browsers, matrix = MATRIX }) {
  const out = { candidate, browsers: {}, stopCondition: null, overall: STATUS.PASS };
  const all = [];
  for (const name of BROWSERS) {
    const data = browsers[name];
    const results = data && !installVerified(data) ? withoutInstall(data.results) : data?.results;
    const classesOf = (ids) => [...new Set(ids.map((id) => results?.[id]?.classification).filter(Boolean))];
    const rows = matrix.map((row) => ({
      row: row.row,
      title: row.title,
      kind: row.kind,
      status: data ? rowStatus(row, results, data.answers, data.confirmed) : STATUS.NOT_RUN,
      ...(classesOf(row.ids).length > 0 ? { classes: classesOf(row.ids) } : {}),
    }));
    all.push(...rows.map((item) => item.status));
    out.browsers[name] = {
      version: data?.version ?? null,
      extensionId: data?.extensionId ?? null,
      rows,
      human: data?.confirmed ?? {},
      subchecks: Object.fromEntries(
        Object.entries(results ?? {})
          .filter(([, value]) => value.subchecks)
          .map(([id, value]) => [id, value.subchecks]),
      ),
      stopCondition: data?.stopCondition ?? null,
    };
    if (data?.stopCondition && !out.stopCondition) out.stopCondition = { browser: name, ...data.stopCondition };
  }
  out.overall = out.stopCondition ? STATUS.FAIL : worst(all);
  return out;
}

/**
 * Evidence is append-only for a failure: a later run can add passes, never erase an earlier FAIL or stop condition, and a file
 * of another campaign (a different nonce) is not evidence at all.
 */
export function acceptEvidence(data, nonce) {
  return data && typeof data === "object" && data.nonce === nonce ? data : null;
}

export function mergeRun(previous, current) {
  const results = { ...current.results };
  for (const [id, earlier] of Object.entries(previous?.results ?? {})) {
    if (earlier.status === "failed") results[id] = earlier;
    else if (results[id] === undefined) results[id] = earlier;
  }
  return {
    ...current,
    results,
    answers: { ...(previous?.answers ?? {}), ...(current.answers ?? {}) },
    stopCondition: previous?.stopCondition ?? current.stopCondition ?? null,
  };
}

/** A process is ours only if its image and its start time are the ones recorded when it was launched (a pid alone can be reused). */
export function ownsProcess(recorded, current) {
  if (!recorded || !current) return false;
  return (
    String(recorded.path).toLowerCase() === String(current.path).toLowerCase() &&
    String(recorded.started) === String(current.started)
  );
}

/** After the reset between two scenarios the extension must hold nothing: no grant, no approval, no script. */
export function cleanSlate(held) {
  const problems = [];
  if ((held?.origins ?? ["?"]).length > 0) problems.push("a granted pattern remains");
  if ((held?.approvals ?? ["?"]).length > 0) problems.push("an approval remains");
  if ((held?.scripts ?? ["?"]).length > 0) problems.push("a registered script remains");
  return problems;
}

/** Waits for a process that was told to end: termination is asynchronous, so one look right after the kill proves nothing. */
export function waitGone(isAlive, { timeoutMs = 15_000, pollMs = 500, sleep, now }) {
  // Elapsed time, not the sum of the sleeps: each look at the process list takes time of its own.
  const began = now?.() ?? 0;
  let waited = 0;
  while (isAlive()) {
    if (waited >= timeoutMs) return false;
    sleep(pollMs);
    waited = now ? now() - began : waited + pollMs;
  }
  return true;
}

/** Whether a failed scenario halts the campaign: an observed violation anywhere, or any failure about reach or a refusal. */
export function stopsCampaign(id, classification, refusalStep) {
  return classification === "security-violation" || id.startsWith("permissions:") || id === refusalStep;
}

/** A person's answer never replaces an earlier FAIL of the same question. */
export function mayAnswer(earlier, verdict) {
  return !(earlier?.status === "FAIL" && verdict === "PASS");
}
