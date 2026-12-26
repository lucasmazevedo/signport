// SPDX-License-Identifier: GPL-3.0-or-later
// W05–W08: what a person saw is recorded apart and bound to the attempt; the refusal runs on a profile never asked for access.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runD3 } from "../browser/d3-run.mjs";
import { refusalPrecondition } from "../browser/windows/groups.mjs";
import { createWriter, observationTarget, readJournal, reduceJournal } from "../browser/windows/journal.mjs";
import { buildReport, STATUS } from "../browser/windows/lib.mjs";
import { ID, OBSERVE, STEP } from "../browser/windows/matrix.mjs";
import { createOperator } from "../browser/windows/operator.mjs";
import { STEP_SCENARIOS } from "../browser/windows/steps.mjs";

const NONCE = "n0nce";
const CANDIDATE = "c".repeat(40);
const dirs = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function journal() {
  const dir = mkdtempSync(join(tmpdir(), "signport-human-test-"));
  dirs.push(dir);
  const file = join(dir, "events.jsonl");
  const writer = (runId) => createWriter({ file, nonce: NONCE, candidate: CANDIDATE, browser: "chrome", runId });
  const events = () => readJournal(file).events;
  const observe = ({ step = 1, prompt = "yes", action = "allow", runId } = {}) => {
    const given = { nonce: NONCE, candidate: CANDIDATE, step, runId, prompt, action };
    const target = observationTarget(events(), given);
    if (target.ok)
      writer("observe").emit("human-observation", {
        scenario: target.scenario,
        of: target.of,
        step: target.step,
        prompt,
        action,
      });
    return target;
  };
  const rows = () => {
    const data = reduceJournal(events(), { nonce: NONCE, candidate: CANDIDATE });
    const report = buildReport({ candidate: CANDIDATE, browsers: { chrome: data } });
    return Object.fromEntries(report.browsers.chrome.rows.map((row) => [row.row, row.status]));
  };
  return { writer, observe, rows };
}

function attempt(w, scenario, { step = 1, held = false, asked = true, failures = [] } = {}) {
  w.emit("scenario-started", { scenario, attempt: 1 });
  w.emit("operator-instruction", { scenario, attempt: 1, detail: { step } });
  w.emit("permission-observation", {
    scenario,
    attempt: 1,
    detail: { accessHeldBefore: held, gestureRequested: asked },
  });
  w.emit("scenario-completed", { scenario, attempt: 1, failures });
}

function campaign(options) {
  const j = journal();
  const w = j.writer("r1");
  attempt(w, STEP.refusal, { step: 1, ...options });
  attempt(w, ID.probe, { step: 2, ...options });
  w.emit("step-result", { id: STEP.probeGranted, status: "passed", failures: [] });
  w.emit("answer", { id: OBSERVE.promptText, status: "PASS", note: "texto" });
  return j;
}
const prompts = (rows) => [rows.W05, rows.W06, rows.W07, rows.W08];
const waiting = Array(4).fill(STATUS.HUMAN_REQUIRED);

describe("what the person saw (W05–W08)", () => {
  it("is never derived from the browser's result or from the wording answer", () => {
    expect(prompts(campaign().rows())).toEqual(waiting);
  });

  it("passes with an explicit coherent account of each attempt", () => {
    const j = campaign();
    j.observe({ step: 1, action: "deny" });
    j.observe({ step: 2 });
    expect(prompts(j.rows())).toEqual(Array(4).fill(STATUS.PASS));
  });

  it.each([
    ["no", "none"],
    ["uncertain", "uncertain"],
    ["yes", "uncertain"],
    ["no", "allow"],
  ])("does not pass with prompt %s and action %s", (prompt, action) => {
    const j = campaign();
    j.observe({ step: 1, prompt, action });
    j.observe({ step: 2, prompt, action });
    expect(prompts(j.rows())).toEqual(waiting);
  });

  it("does not take an allow for the refusal, nor a deny for the grant", () => {
    const j = campaign();
    j.observe({ step: 1, action: "allow" });
    j.observe({ step: 2, action: "deny" });
    expect(prompts(j.rows())).toEqual(waiting);
  });

  it("does not pass when access was already held or no gesture was asked", () => {
    for (const options of [{ held: true }, { asked: false }, { held: null }]) {
      const j = campaign(options);
      j.observe({ step: 1, action: "deny" });
      j.observe({ step: 2 });
      expect(prompts(j.rows())).toEqual(waiting);
    }
  });

  it("keeps conflicting accounts from passing, whatever is said last", () => {
    const j = campaign();
    j.observe({ step: 2 });
    j.observe({ step: 2, prompt: "no", action: "none" });
    j.observe({ step: 2 });
    expect(j.rows().W05).toBe(STATUS.HUMAN_REQUIRED);
  });

  it("does not carry an account to another attempt, and asks which run when the step repeats", () => {
    const j = campaign();
    j.observe({ step: 2 });
    expect(j.rows().W05).toBe(STATUS.PASS);
    attempt(j.writer("r2"), ID.probe, { step: 2 });
    expect(j.rows().W05).toBe(STATUS.HUMAN_REQUIRED);
    expect(j.observe({ step: 2 })).toMatchObject({ ok: false, reason: expect.stringMatching(/--run r1 \| r2/) });
    j.observe({ step: 2, runId: "r1" });
    expect(j.rows().W05).toBe(STATUS.HUMAN_REQUIRED);
    j.observe({ step: 2, runId: "r2" });
    expect(j.rows().W05).toBe(STATUS.PASS);
  });

  it("refuses a step that was never given and values outside the lists", () => {
    const j = campaign();
    expect(j.observe({ step: 9 }).ok).toBe(false);
    expect(j.observe({ step: 2, prompt: "maybe" }).ok).toBe(false);
    expect(j.observe({ step: 2, action: "clicked" }).ok).toBe(false);
  });

  it("never erases a failure", () => {
    const j = campaign({ failures: ["access left"] });
    j.observe({ step: 1, action: "deny" });
    j.observe({ step: 2 });
    expect(j.rows().W08).toBe(STATUS.FAIL);
    expect(j.rows().W05).toBe(STATUS.FAIL);
  });

  it("counts only for an instruction and an attempt that exist in the result's trail", () => {
    const j = campaign();
    const given = { scenario: ID.probe, of: { runId: "r1", attempt: 1 }, step: 2, prompt: "yes", action: "allow" };
    j.writer("observe").emit("human-observation", { ...given, of: { runId: "r1", attempt: 2 } });
    expect(j.rows().W05).toBe(STATUS.HUMAN_REQUIRED);
    j.writer("observe").emit("human-observation", given);
    expect(j.rows().W05).toBe(STATUS.PASS);
    j.writer("observe").emit("human-observation", { ...given, step: 9 });
    expect(j.rows().W05).toBe(STATUS.HUMAN_REQUIRED);
  });

  it("does not borrow the gesture of an earlier attempt", () => {
    const j = campaign();
    attempt(j.writer("r2"), ID.probe, { step: 2, asked: false });
    j.observe({ step: 2, runId: "r2" });
    expect(j.rows().W05).toBe(STATUS.HUMAN_REQUIRED);
  });

  it("takes only an official instruction of this campaign and candidate", () => {
    const instruction = {
      kind: "operator-instruction",
      nonce: NONCE,
      candidate: CANDIDATE,
      mode: "official",
      runId: "r1",
      attempt: 1,
      scenario: ID.probe,
      detail: { step: 2 },
    };
    const given = { nonce: NONCE, candidate: CANDIDATE, step: 2, prompt: "yes", action: "allow" };
    const found = (over) => observationTarget([{ ...instruction, ...over }], given).ok;
    expect(found({})).toBe(true);
    expect(found({ mode: "diagnostic" })).toBe(false);
    expect(found({ nonce: "other" })).toBe(false);
    expect(found({ candidate: "d".repeat(40) })).toBe(false);
  });

  it("is asked for with the number of the instruction, also when nothing answered", async () => {
    const lines = [];
    const ports = { say: (line) => lines.push(line), gate: { arm: () => 7, acknowledged: () => true } };
    const operator = createOperator({ browser: "chrome", scenarioId: STEP.refusal, ports });
    await operator.beforePermission({ origin: "https://a.example.invalid", expect: "DENY" });
    await operator.afterPermission({ answered: false });
    expect(lines.at(-1)).toMatch(/observe --browser chrome --step 7 /);
  });
});

describe("the refusal comes before any grant", () => {
  const empty = { events: [], rejected: 0 };

  it("accepts only a profile with no earlier run, request or unreadable line, in either mode", () => {
    expect(refusalPrecondition(empty, empty).ok).toBe(true);
    expect(refusalPrecondition({ events: [{ kind: "install-verified" }], rejected: 0 }, empty).ok).toBe(true);
    for (const kind of ["run-started", "scenario-started", "operator-instruction", "permission-observation", "grant"]) {
      const used = { events: [{ kind }], rejected: 0 };
      expect(refusalPrecondition(used, empty).ok, kind).toBe(false);
      expect(refusalPrecondition(empty, used).ok, kind).toBe(false);
    }
    expect(refusalPrecondition({ events: [], rejected: 1 }, empty).ok).toBe(false);
  });

  const scenario = (id, extra = {}) => ({ id, suite: "onboarding", tier: "auto", run: async () => {}, ...extra });
  async function order(stopAfter) {
    const ran = [];
    const session = {
      kit: async () => ({ openOptions: async () => ({ close: async () => {} }) }),
      close: async () => {},
    };
    await runD3({
      target: "chrome",
      label: "Chrome",
      mode: "native",
      catalog: {
        auto: [scenario("a"), scenario("probe", { probe: true }), scenario("refusal", { preGrant: true })],
        granted: [],
      },
      evidence: {},
      deps: {
        clock: { setTimeout, clearTimeout },
        fs: { resetState: async () => {}, readTrace: async () => [] },
      },
      open: async (name) => ({ space: {}, name, session }),
      registerHost: async () => {},
      clearHost: async () => {},
      record: (entry) => ran.push(entry.id),
      stopped: () => ran.length >= stopAfter,
    });
    return ran;
  }

  it("runs it first, and a stop there runs nothing else", async () => {
    expect(await order(Number.POSITIVE_INFINITY)).toEqual(["chrome: refusal", "chrome: a", "chrome: probe"]);
    expect(await order(1)).toEqual(["chrome: refusal"]);
  });

  it("marks the refusal step for it", () => {
    expect(STEP_SCENARIOS.filter((s) => s.preGrant).map((s) => [s.id, s.tier])).toEqual([[STEP.refusal, "auto"]]);
  });
});
