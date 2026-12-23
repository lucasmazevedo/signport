// SPDX-License-Identifier: GPL-3.0-or-later
// The durable, incremental evidence of the assisted campaign. Test only.
//
// One append-only journal per browser (events-<browser>.jsonl) and, apart, one for diagnostic runs. Every writer (start, run,
// answer, the supervisor, cleanup) APPENDS one line; nobody rewrites the file, so a checkpoint written by `run` can never
// overwrite an observation written by `answer`, and an interruption leaves every completed line intact. A line is
// "<12 hex of sha256> <json>": a torn or garbled line fails its checksum and is ignored, never trusted. The state of a
// browser is RECONSTRUCTED from the lines (reduceJournal), deterministically, so the report can be built even when the run
// process was killed.
//
// Rules the reducer enforces:
//   - a line of another campaign (nonce) or another candidate is not evidence;
//   - a scenario that started and never completed is "interrupted": a failed, infrastructure-class result, never a pass;
//   - a recorded failure is never erased: a later attempt can pass only over an infrastructure or missing-human failure (an
//     earlier product assertion or security violation stays), and the earlier failure stays listed in `history`;
//   - a person's PASS never replaces their earlier FAIL for the same question;
//   - what a person saw of a native prompt counts only for the attempt that gave the result; it is never derived from it;
//   - lines of a diagnostic run never count as results of the campaign.
import { createHash } from "node:crypto";
import { closeSync, existsSync, fstatSync, fsyncSync, openSync, readFileSync, readSync, writeSync } from "node:fs";
import { mayAnswer } from "./lib.mjs";
import { STEP } from "./matrix.mjs";

export const JOURNAL_VERSION = 1;
export const journalFile = (evidence, browser, mode = "official") =>
  `${evidence}/${mode === "diagnostic" ? "diagnostic" : "events"}-${browser}.jsonl`;

const checksum = (text) => createHash("sha256").update(text).digest("hex").slice(0, 12);
/** One journal line. */
export const lineOf = (event) => {
  const body = JSON.stringify(event);
  return `${checksum(body)} ${body}\n`;
};

/** The lines that pass their checksum, in order, and how many did not. */
export function parseJournal(text) {
  const events = [];
  let rejected = 0;
  for (const line of String(text).split("\n")) {
    if (line === "") continue;
    const at = line.indexOf(" ");
    const body = at > 0 ? line.slice(at + 1) : "";
    if (at !== 12 || checksum(body) !== line.slice(0, 12)) {
      rejected += 1;
      continue;
    }
    try {
      const event = JSON.parse(body);
      if (event && typeof event === "object" && typeof event.kind === "string") events.push(event);
      else rejected += 1;
    } catch {
      rejected += 1;
    }
  }
  return { events, rejected };
}

/** Whether the file ends in the middle of a line (an earlier writer was interrupted). */
function endsMidLine(file) {
  if (!existsSync(file)) return false;
  const fd = openSync(file, "r");
  try {
    const { size } = fstatSync(fd);
    if (size === 0) return false;
    const last = Buffer.alloc(1);
    readSync(fd, last, 0, 1, size - 1);
    return last[0] !== 0x0a;
  } finally {
    closeSync(fd);
  }
}

/** Appends one event. A torn tail is closed first, so the new line can never merge into the garbled one. */
export function appendEvent(file, event, io = { openSync, writeSync, fsyncSync, closeSync }) {
  const bytes = Buffer.from((endsMidLine(file) ? "\n" : "") + lineOf(event));
  const fd = io.openSync(file, "a");
  try {
    // A partial write (a full disk) is a failure, not a line: the caller sees it, and the next append closes the torn tail.
    const written = io.writeSync(fd, bytes);
    if (written !== bytes.length)
      throw Object.assign(new Error("partial write of the journal line"), { code: "EPARTIAL" });
    io.fsyncSync(fd); // durable before the campaign relies on it
  } finally {
    io.closeSync(fd);
  }
}

/** The state of one browser's journal of a mode, as the run decisions read it: the mode picks the file AND the lines. */
export const reduceFile = (file, { nonce, candidate, mode = "official" }) =>
  reduceJournal(readJournal(file).events, { nonce, candidate, mode });

export const readJournal = (file) =>
  existsSync(file) ? parseJournal(readFileSync(file, "utf8")) : { events: [], rejected: 0 };

export const PROMPT_SEEN = Object.freeze(["yes", "no", "uncertain"]);
export const PROMPT_ACTIONS = Object.freeze(["allow", "deny", "close", "none", "uncertain"]);

/** The instruction an observation speaks about. Refused when the step is unknown or was given in more than one run. */
export function observationTarget(events, { nonce, candidate, step, runId, prompt, action }) {
  if (!PROMPT_SEEN.includes(prompt)) return { ok: false, reason: `--prompt ${PROMPT_SEEN.join("|")}` };
  if (!PROMPT_ACTIONS.includes(action)) return { ok: false, reason: `--action ${PROMPT_ACTIONS.join("|")}` };
  const given = events.filter(
    (event) =>
      event.kind === "operator-instruction" &&
      event.nonce === nonce &&
      event.candidate === candidate &&
      event.mode === "official" &&
      String(event.detail?.step) === String(step) &&
      (!runId || event.runId === runId),
  );
  const runs = [...new Set(given.map((event) => event.runId))];
  if (runs.length === 0) return { ok: false, reason: "no such instruction in this browser's official journal" };
  if (runs.length > 1)
    return { ok: false, reason: `this step was given in more than one run: name it with --run ${runs.join(" | ")}` };
  const last = given.at(-1);
  return {
    ok: true,
    scenario: last.scenario,
    of: { runId: last.runId, attempt: last.attempt },
    step: last.detail.step,
  };
}

/** Coherent only for a gesture asked with no access held, an instruction given in that attempt, and one single account. */
function confirmedBy(seen, trail) {
  const asked = trail.some(
    (item) =>
      item.kind === "permission-observation" && item.gestureRequested === true && item.accessHeldBefore === false,
  );
  const instructed = (step) => trail.some((item) => item.kind === "operator-instruction" && item.step === step);
  const accounts = new Set(seen.map((event) => `${event.prompt}|${event.action}`));
  if (!asked || accounts.size !== 1 || !seen.every((event) => instructed(event.step)))
    return { prompt: "uncertain", action: "uncertain" };
  return { prompt: seen[0].prompt, action: seen[0].action };
}

/**
 * The writer of one process. The envelope fixes who wrote what: candidate, nonce, browser, run, mode, and a monotonic sequence
 * number of this writer. `guard` is told to refuse a write (a closed scenario scope); a write that fails is reported through
 * `onError` and never throws into the campaign.
 */
export function createWriter({
  file,
  nonce,
  candidate,
  browser,
  runId,
  mode = "official",
  now = () => new Date().toISOString(),
  append = appendEvent,
  onError = () => {},
  onBroken = () => {},
}) {
  let seq = 0;
  // Once an event could not be made durable the journal is BROKEN for good: no later line is trusted to stand for the lost one,
  // and the campaign is told (onBroken) so it stops. Lines that were written before stay exactly as written.
  let broken = null;
  return {
    /** null while every line was made durable; otherwise what failed (a code, never a path). */
    health: () => broken,
    emit(kind, data = {}) {
      seq += 1;
      const event = { v: JOURNAL_VERSION, seq, at: now(), nonce, candidate, browser, runId, mode, kind, ...data };
      if (broken) return event;
      // A lock held for a moment (antivirus, an indexer) must not lose a result: a few tries, then it is reported.
      for (let attempt = 1; ; attempt += 1) {
        try {
          append(file, event);
          break;
        } catch (error) {
          if (attempt >= 3) {
            broken = { kind, code: String(error?.code ?? error?.name ?? "error"), seq };
            onError(error, event);
            try {
              onBroken(broken);
            } catch {
              /* reporting the failure must not hide it */
            }
            break;
          }
        }
      }
      return event;
    },
  };
}

const INFRA = new Set(["infrastructure", "missing-human"]);

/**
 * The state of one browser, reconstructed from its journal. `data` has the shape the report reads (results, answers, install,
 * attempts, grant, observations, stopCondition) plus what only a journal can say: `interrupted`, `runs`, `trail`, `history`.
 */
export function reduceJournal(events, { nonce, candidate, mode = "official" }) {
  const data = {
    nonce,
    candidate,
    version: null,
    extensionId: null,
    install: undefined,
    attempts: [],
    grant: "unknown",
    observations: {},
    results: {},
    answers: {},
    confirmed: {},
    stopCondition: null,
    interrupted: [],
    runs: [],
    trail: {},
    history: {},
    operations: [], // the operations that failed, timed out or were slow, with their durations (never more than 200)
    foreign: 0,
  };
  const started = new Map(); // `${runId}|${attempt}|${scenario}` -> { event, at: index of the line }
  const completed = new Set();
  const humans = [];
  const current = new Map(); // scenario -> `${runId}|${attempt}` of the result that stands
  const outcomes = []; // { order, id, result, event }: applied in the order the lines were written
  const place = (id, result, event) => {
    const earlier = data.results[id];
    const history = data.history[id] ?? [];
    if (earlier) {
      if (earlier.status === "failed")
        history.push({
          run: earlier.run,
          classification: earlier.classification,
          failures: earlier.failures,
          interrupted: earlier.interrupted === true,
        });
      // An earlier failure about the product or the reach of a grant is never replaced: not by a pass, and not by a later
      // failure of any class either (an interruption must not hide it).
      if (earlier.status === "failed" && !INFRA.has(earlier.classification)) {
        data.history[id] = [
          ...history,
          {
            run: event.runId,
            status: result.status,
            classification: result.classification,
            note: "a later result does not replace an earlier product failure",
          },
        ];
        return;
      }
    }
    data.results[id] = { ...result, run: event.runId, attempts: (earlier?.attempts ?? 0) + 1 };
    current.set(id, `${event.runId}|${event.attempt}`);
    if (history.length > 0) data.history[id] = history;
  };
  for (const [order, event] of events.entries()) {
    if (event.nonce !== nonce || event.candidate !== candidate) {
      data.foreign += 1;
      continue;
    }
    // A diagnostic run is evidence about the tooling, never about the campaign: each is reduced on its own.
    if ((event.mode ?? "official") !== mode) continue;
    const key = `${event.runId}|${event.attempt}|${event.scenario}`;
    switch (event.kind) {
      case "install-attempt":
        data.attempts.push({ at: event.at, ...(event.info ?? {}) });
        break;
      case "install-verified":
        data.extensionId = event.extensionId;
        data.version = event.version ?? data.version;
        data.install = { verified: true, ...event.install, extensionId: event.extensionId };
        outcomes.push({ order, id: STEP.install, result: { status: "passed", failures: [] }, event });
        break;
      case "run-started":
        data.runs.push({
          runId: event.runId,
          at: event.at,
          groups: event.groups ?? "all",
          version: event.version,
          extensionId: event.extensionId,
          artifacts: event.artifacts,
        });
        data.version = event.version ?? data.version;
        break;
      case "scenario-started":
        started.set(key, { event, order });
        data.trail[event.scenario] = [
          ...(data.trail[event.scenario] ?? []),
          { kind: "scenario-started", attempt: event.attempt, runId: event.runId, at: event.at },
        ];
        break;
      case "operator-instruction":
      case "readiness-acknowledged":
      case "permission-observation":
      case "subcheck":
      case "browser-terminated":
      case "browser-started":
      case "browser-close-requested":
      case "browser-exited":
      case "browser-close-failed":
      case "profile-observed":
      case "persistence-observed":
        if (event.scenario)
          data.trail[event.scenario] = [
            ...(data.trail[event.scenario] ?? []),
            { kind: event.kind, attempt: event.attempt, runId: event.runId, at: event.at, ...(event.detail ?? {}) },
          ];
        break;
      case "scenario-completed": {
        completed.add(key);
        outcomes.push({
          order,
          id: event.scenario,
          result: {
            status: event.failures?.length > 0 ? "failed" : "passed",
            failures: event.failures ?? [],
            ...(event.classification ? { classification: event.classification } : {}),
            ...(event.subchecks ? { subchecks: event.subchecks } : {}),
          },
          event,
        });
        if (event.observations) data.observations[event.scenario] = event.observations;
        break;
      }
      case "step-result":
        outcomes.push({
          order,
          id: event.id,
          result: {
            status: event.status,
            failures: event.failures ?? [],
            ...(event.classification ? { classification: event.classification } : {}),
          },
          event,
        });
        break;
      case "operation":
        if (data.operations.length < 200)
          data.operations.push({
            operation: event.operation,
            outcome: event.outcome,
            durationMs: event.durationMs,
            limitMs: event.limitMs,
            human: event.human === true,
            scenario: event.scenario ?? null,
            reason: event.reason ?? null,
          });
        break;
      case "grant":
        data.grant = event.grant;
        break;
      case "stop-condition":
        data.stopCondition ??= { scenario: event.scenario, classification: event.classification, detail: event.detail };
        break;
      case "interrupted":
        data.interrupted.push({
          at: event.at,
          runId: event.runId,
          reason: event.reason,
          operation: event.operation ?? null,
          elapsedMs: event.elapsedMs ?? null,
          scenario: event.scenario ?? null,
        });
        break;
      case "human-observation":
        humans.push(event);
        break;
      case "answer":
        if (mayAnswer(data.answers[event.id], event.status))
          data.answers[event.id] = { status: event.status, note: event.note ?? "" };
        break;
      default:
        break;
    }
  }
  // A scenario that started and has no completion was interrupted: it is a failure of the infrastructure, never a pass. It takes
  // effect where the run that began it ended (the next line of another run, or the end of the journal), so a later attempt that
  // completes it is applied after, never before, and the sub-checks that did finish are kept for the record.
  for (const [key, { event, order }] of started) {
    if (completed.has(key)) continue;
    const next = events.findIndex((other, at) => at > order && other.runId !== event.runId);
    const finished = (data.trail[event.scenario] ?? []).filter(
      (item) => item.kind === "subcheck" && item.attempt === event.attempt && item.runId === event.runId,
    );
    outcomes.push({
      order: next < 0 ? events.length : next - 0.5,
      id: event.scenario,
      result: {
        status: "failed",
        failures: ["interrupted: the run ended before the scenario completed"],
        classification: "infrastructure",
        interrupted: true,
        ...(finished.length > 0
          ? { subchecks: finished.map((item) => ({ name: item.name, status: item.status })) }
          : {}),
      },
      event,
    });
  }
  for (const { id, result, event } of outcomes.sort((a, b) => a.order - b.order)) place(id, result, event);
  for (const [scenario, bound] of current) {
    const seen = humans.filter((e) => e.scenario === scenario && `${e.of?.runId}|${e.of?.attempt}` === bound);
    if (seen.length === 0) continue;
    const trail = (data.trail[scenario] ?? []).filter((item) => `${item.runId}|${item.attempt}` === bound);
    data.confirmed[scenario] = confirmedBy(seen, trail);
  }
  return data;
}
