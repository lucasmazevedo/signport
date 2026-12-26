// SPDX-License-Identifier: GPL-3.0-or-later
// The durable evidence of the assisted campaign, the watchdog that supervises it, and the selection of what runs. Real files
// and real child processes where the point is concurrency or a blocked process; a fake clock everywhere else.
import { fork, spawn } from "node:child_process";
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { GROUPS, resumePlan, selectCatalog } from "../browser/windows/groups.mjs";
import {
  appendEvent,
  createWriter,
  journalFile,
  lineOf,
  parseJournal,
  readJournal,
  reduceJournal,
} from "../browser/windows/journal.mjs";
import { buildReport, STATUS } from "../browser/windows/lib.mjs";
import { ID, STEP } from "../browser/windows/matrix.mjs";
import { createWatchdog, superviseChild } from "../browser/windows/supervisor.mjs";

const NONCE = "n0nce";
const CANDIDATE = "c".repeat(40);
const dirs = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
const tmp = () => {
  const dir = mkdtempSync(join(tmpdir(), "signport-journal-test-"));
  dirs.push(dir);
  return dir;
};
const writerIn = (dir, extra = {}) =>
  createWriter({
    file: join(dir, "events.jsonl"),
    nonce: NONCE,
    candidate: CANDIDATE,
    browser: "chrome",
    runId: "r1",
    ...extra,
  });
const reduce = (dir, mode = "official") =>
  reduceJournal(readJournal(join(dir, "events.jsonl")).events, { nonce: NONCE, candidate: CANDIDATE, mode });

describe("the journal file", () => {
  it("round-trips events and rejects a line whose checksum does not match", () => {
    const text = lineOf({ kind: "a", n: 1 }) + lineOf({ kind: "b" });
    expect(parseJournal(text).events.map((event) => event.kind)).toEqual(["a", "b"]);
    const tampered = text.replace('"n":1', '"n":2');
    expect(parseJournal(tampered)).toMatchObject({ rejected: 1 });
    expect(parseJournal(tampered).events.map((event) => event.kind)).toEqual(["b"]);
  });

  it("an incomplete last line (an interrupted writer) is ignored, and the next append starts a clean line", () => {
    const dir = tmp();
    const file = join(dir, "events.jsonl");
    appendEvent(file, { kind: "first" });
    appendFileSync(file, lineOf({ kind: "torn" }).slice(0, 20)); // the process died mid-line
    appendEvent(file, { kind: "second" });
    const { events, rejected } = readJournal(file);
    expect(events.map((event) => event.kind)).toEqual(["first", "second"]);
    expect(rejected).toBe(1);
  });

  it("keeps every line when several processes append at the same time (no lost update)", async () => {
    const dir = tmp();
    const file = join(dir, "events.jsonl");
    const script = join(dir, "append.mjs");
    const moduleUrl = new URL("../browser/windows/journal.mjs", import.meta.url).href;
    writeFileSync(
      script,
      `import { appendEvent } from ${JSON.stringify(moduleUrl)};
       const [file, who] = process.argv.slice(2);
       for (let i = 0; i < 60; i += 1) appendEvent(file, { kind: "answer", who, i, pad: "x".repeat(200) });`,
    );
    await Promise.all(
      ["run", "answer", "start", "supervisor"].map(
        (who) =>
          new Promise((done, fail) => {
            const child = spawn(process.execPath, [script, file, who], { stdio: "ignore" });
            child.on("exit", (code) => (code === 0 ? done() : fail(new Error(`exit ${code}`))));
          }),
      ),
    );
    const { events, rejected } = readJournal(file);
    expect(rejected).toBe(0);
    expect(events).toHaveLength(240);
    for (const who of ["run", "answer", "start", "supervisor"])
      expect(events.filter((event) => event.who === who).map((event) => event.i)).toEqual([...Array(60).keys()]);
  });

  it("a write that fails is reported, never thrown into the campaign", () => {
    const errors = [];
    const writer = createWriter({
      file: "/nonexistent-dir/events.jsonl",
      nonce: NONCE,
      candidate: CANDIDATE,
      browser: "chrome",
      runId: "r",
      onError: (error) => errors.push(error.message),
    });
    expect(() => writer.emit("scenario-started", { scenario: "x" })).not.toThrow();
    expect(errors).toHaveLength(1);
  });

  it("names the diagnostic journal apart from the official one", () => {
    expect(journalFile("/e", "chrome")).toBe("/e/events-chrome.jsonl");
    expect(journalFile("/e", "chrome", "diagnostic")).toBe("/e/diagnostic-chrome.jsonl");
  });
});

describe("reconstructing a browser's state from the journal", () => {
  const started = (w, scenario, attempt = 1) => w.emit("scenario-started", { scenario, attempt });
  const completed = (w, scenario, extra = {}) =>
    w.emit("scenario-completed", { scenario, attempt: 1, failures: [], ...extra });

  it("completed scenarios are results; an interrupted one is a failed infrastructure result, never a pass", () => {
    const dir = tmp();
    const w = writerIn(dir);
    started(w, ID.defaultPort);
    completed(w, ID.defaultPort);
    started(w, ID.workerRestart);
    w.emit("subcheck", { scenario: ID.workerRestart, attempt: 1, detail: { name: "stop observed", status: "passed" } });
    // the process is killed here: no completion line
    const data = reduce(dir);
    expect(data.results[ID.defaultPort]).toMatchObject({ status: "passed" });
    expect(data.results[ID.workerRestart]).toMatchObject({
      status: "failed",
      classification: "infrastructure",
      interrupted: true,
      subchecks: [{ name: "stop observed", status: "passed" }],
    });
  });

  it("the report is constructible after an interruption, and an interrupted row is FAIL", () => {
    const dir = tmp();
    const w = writerIn(dir);
    w.emit("install-verified", { extensionId: "e".repeat(32), version: "159", install: {} });
    started(w, ID.workerRestart);
    w.emit("interrupted", {
      reason: "no heartbeat",
      operation: "worker.evaluate",
      scenario: ID.workerRestart,
      elapsedMs: 45_000,
    });
    const data = reduce(dir);
    const report = buildReport({ candidate: CANDIDATE, browsers: { chrome: data } });
    const row = report.browsers.chrome.rows.find((item) => item.title === "Service worker restart");
    expect(row.status).toBe(STATUS.FAIL);
    expect(report.overall).toBe(STATUS.FAIL);
    expect(data.interrupted).toEqual([
      expect.objectContaining({ reason: "no heartbeat", operation: "worker.evaluate" }),
    ]);
  });

  it("an answer written by `answer` while `run` writes is neither lost nor overwritten", () => {
    const dir = tmp();
    const run = writerIn(dir);
    const answer = writerIn(dir, { runId: "answer" });
    started(run, ID.available);
    answer.emit("answer", { id: "observe: the text of the native prompt", status: "PASS", note: "texto" });
    completed(run, ID.available);
    started(run, ID.unknown);
    answer.emit("answer", { id: "observe: keyboard navigation of the options page", status: "FAIL", note: "" });
    completed(run, ID.unknown);
    const data = reduce(dir);
    expect(Object.keys(data.answers)).toHaveLength(2);
    expect(data.results[ID.available].status).toBe("passed");
    expect(data.results[ID.unknown].status).toBe("passed");
  });

  it("a person's PASS never replaces their earlier FAIL", () => {
    const dir = tmp();
    const w = writerIn(dir);
    w.emit("answer", { id: "q", status: "FAIL", note: "bad" });
    w.emit("answer", { id: "q", status: "PASS", note: "ok" });
    expect(reduce(dir).answers.q).toEqual({ status: "FAIL", note: "bad" });
  });

  it("lines of another campaign or another candidate are not evidence", () => {
    const dir = tmp();
    const w = writerIn(dir);
    const foreign = writerIn(dir, { nonce: "other" });
    const otherSha = writerIn(dir, { candidate: "d".repeat(40) });
    started(w, ID.available);
    completed(w, ID.available);
    started(foreign, ID.unknown);
    completed(foreign, ID.unknown);
    started(otherSha, ID.recognised);
    completed(otherSha, ID.recognised);
    const data = reduce(dir);
    expect(Object.keys(data.results)).toEqual([ID.available]);
    expect(data.foreign).toBe(4);
  });

  it("a diagnostic run is reduced apart and counts for nothing in the campaign", () => {
    const dir = tmp();
    const official = writerIn(dir);
    const diagnostic = writerIn(dir, { mode: "diagnostic", runId: "d" });
    started(diagnostic, ID.workerRestart);
    completed(diagnostic, ID.workerRestart);
    started(official, ID.available);
    completed(official, ID.available);
    expect(Object.keys(reduce(dir).results)).toEqual([ID.available]);
    expect(Object.keys(reduce(dir, "diagnostic").results)).toEqual([ID.workerRestart]);
  });

  it("an earlier product failure stays recorded and is not replaced by a later pass; an infrastructure one may be", () => {
    const dir = tmp();
    const w1 = writerIn(dir, { runId: "r1" });
    const w2 = writerIn(dir, { runId: "r2" });
    started(w1, ID.defaultPort);
    completed(w1, ID.defaultPort, { failures: ["wrong reach"], classification: "security-violation" });
    started(w1, ID.workerRestart);
    completed(w1, ID.workerRestart, { failures: ["scenario error: timeout"], classification: "infrastructure" });
    started(w2, ID.defaultPort);
    completed(w2, ID.defaultPort);
    started(w2, ID.workerRestart);
    completed(w2, ID.workerRestart);
    const data = reduce(dir);
    expect(data.results[ID.defaultPort].status).toBe("failed");
    expect(data.results[ID.workerRestart].status).toBe("passed");
    expect(data.history[ID.workerRestart]).toEqual([expect.objectContaining({ classification: "infrastructure" })]);
    expect(data.history[ID.defaultPort]).toBeDefined();
  });

  it("a later interruption never hides an earlier product failure, and resume does not run it again", () => {
    const dir = tmp();
    const a = writerIn(dir, { runId: "a1" });
    const b = writerIn(dir, { runId: "b2" });
    started(a, ID.defaultPort);
    completed(a, ID.defaultPort, { failures: ["wrong reach"], classification: "product-assertion" });
    started(b, ID.defaultPort); // killed: no completion
    const data = reduce(dir);
    expect(data.results[ID.defaultPort]).toMatchObject({ status: "failed", classification: "product-assertion" });
    const plan = resumePlan({ data: { ...data, runs: [] }, ids: [ID.defaultPort], identity: {} });
    expect(plan.todo).toEqual([]);
  });

  it("an interruption of an earlier run does not override a later run's completion of the same scenario", () => {
    const dir = tmp();
    const w1 = writerIn(dir, { runId: "r1" });
    const w2 = writerIn(dir, { runId: "r2" });
    started(w1, ID.workerRestart);
    w2.emit("run-started", { version: "159", extensionId: "e", artifacts: {} });
    started(w2, ID.workerRestart);
    completed(w2, ID.workerRestart);
    expect(reduce(dir).results[ID.workerRestart]).toMatchObject({ status: "passed", attempts: 2 });
  });

  it("the stop condition, grant and installation come from their own lines, and the first stop condition stays", () => {
    const dir = tmp();
    const w = writerIn(dir);
    w.emit("install-attempt", { info: { outcome: "not-verified" } });
    w.emit("install-verified", { extensionId: "e".repeat(32), version: "159", install: { recovered: false } });
    w.emit("grant", { grant: "granted" });
    w.emit("stop-condition", { scenario: "a", classification: "security-violation", detail: "x" });
    w.emit("stop-condition", { scenario: "b", classification: "security-violation", detail: "y" });
    const data = reduce(dir);
    expect(data).toMatchObject({ grant: "granted", extensionId: "e".repeat(32), stopCondition: { scenario: "a" } });
    expect(data.attempts).toEqual([expect.objectContaining({ outcome: "not-verified" })]);
    expect(data.results[STEP.install].status).toBe("passed");
  });
});

describe("selecting and resuming", () => {
  const catalog = {
    auto: [{ id: ID.probe }, { id: ID.available }],
    granted: [{ id: ID.workerRestart }, { id: ID.browserRestart }, { id: ID.defaultPort }],
  };

  it("selects scenarios by group, once each, and refuses an unknown group", () => {
    expect(selectCatalog(["worker-restart"], catalog)).toEqual({ auto: [], granted: [{ id: ID.workerRestart }] });
    expect(selectCatalog(["lifecycle", "worker-restart"], catalog).granted.map((s) => s.id)).toEqual([
      ID.workerRestart,
      ID.browserRestart,
    ]);
    expect(() => selectCatalog(["nope"], catalog)).toThrow(/unknown group nope/);
    expect(Object.keys(GROUPS)).toEqual(
      expect.arrayContaining([
        "artifact",
        "permission-probe",
        "ports",
        "frames",
        "worker-restart",
        "browser-restart",
        "revocation",
        "reconciliation",
        "human",
      ]),
    );
  });

  const data = (extra = {}) => ({
    stopCondition: null,
    runs: [{ version: "159", extensionId: "e", artifacts: { a: 1 } }],
    results: {},
    ...extra,
  });
  const identity = { version: "159", extensionId: "e", artifacts: { a: 1 } };

  it("resumes only what has no usable result: missing, or failed by infrastructure or a missing person", () => {
    const plan = resumePlan({
      data: data({
        results: {
          a: { status: "passed" },
          b: { status: "failed", classification: "product-assertion" },
          c: { status: "failed", classification: "infrastructure" },
          d: { status: "failed", classification: "missing-human" },
        },
      }),
      ids: ["a", "b", "c", "d", "e"],
      identity,
    });
    expect(plan).toEqual({ ok: true, todo: ["c", "d", "e"] });
  });

  it("refuses to resume after a stop condition, or when the browser, extension or artifact differ", () => {
    expect(resumePlan({ data: data({ stopCondition: { scenario: "x" } }), ids: [], identity }).ok).toBe(false);
    for (const changed of [{ version: "160" }, { extensionId: "z" }, { artifacts: { a: 2 } }]) {
      const plan = resumePlan({ data: data(), ids: [], identity: { ...identity, ...changed } });
      expect(plan.ok).toBe(false);
      expect(plan.reason).toMatch(/mix evidence/);
    }
  });
});

describe("the watchdog", () => {
  const fixed = () => {
    let at = 0;
    return {
      now: () => at,
      advance: (ms) => {
        at += ms;
      },
    };
  };
  const snapshot = (extra = {}) => ({
    operation: null,
    scenario: "s",
    elapsedMs: 0,
    limitMs: null,
    remainingMs: null,
    ...extra,
  });

  it("is quiet while heartbeats come and operations stay within their bound", () => {
    const clock = fixed();
    const dog = createWatchdog({ now: clock.now, totalBudgetMs: 1_000_000 });
    dog.beat(snapshot({ operation: "x", elapsedMs: 1000, limitMs: 15_000, remainingMs: 14_000 }));
    clock.advance(10_000);
    expect(dog.verdict()).toBeNull();
  });

  it("ends the run when the heartbeat stops (blocked loop or lost process), naming the last operation", () => {
    const clock = fixed();
    const dog = createWatchdog({ now: clock.now, totalBudgetMs: 1_000_000 });
    dog.beat(snapshot({ operation: "kit.worker.permissions", elapsedMs: 2000, limitMs: 15_000, remainingMs: 13_000 }));
    clock.advance(91_000);
    expect(dog.verdict()).toMatchObject({
      operation: "kit.worker.permissions",
      reason: expect.stringMatching(/no heartbeat/),
    });
  });

  it("ends the run when an operation is still there long after its own bound although the beats go on", () => {
    const clock = fixed();
    const dog = createWatchdog({ now: clock.now, totalBudgetMs: 1_000_000, graceMs: 20_000 });
    dog.beat(snapshot({ operation: "worker.evaluate", elapsedMs: 16_000, limitMs: 15_000, remainingMs: 0 }));
    expect(dog.verdict()).toBeNull();
    clock.advance(25_000);
    dog.beat(snapshot({ operation: "worker.evaluate", elapsedMs: 41_000, limitMs: 15_000, remainingMs: 0 }));
    expect(dog.verdict()).toMatchObject({
      reason: "an operation is still running past its own bound",
      operation: "worker.evaluate",
    });
  });

  it("a person's wait is not silence and not an overrun, within its own window", () => {
    const clock = fixed();
    const dog = createWatchdog({ now: clock.now, totalBudgetMs: 10_000_000 });
    for (let at = 0; at < 600_000; at += 5_000) {
      dog.beat(
        snapshot({
          operation: "readiness of step 3",
          waitingForHuman: true,
          elapsedMs: at,
          limitMs: 605_000,
          remainingMs: 605_000 - at,
        }),
      );
      clock.advance(5_000);
      expect(dog.verdict()).toBeNull();
    }
  });

  it("ends a run that exceeds its total budget, or never reports at all", () => {
    const clock = fixed();
    const dog = createWatchdog({ now: clock.now, totalBudgetMs: 100_000, startupMs: 60_000 });
    clock.advance(61_000);
    expect(dog.verdict()).toMatchObject({ reason: "the campaign never reported a heartbeat" });
    dog.beat(snapshot());
    clock.advance(40_000);
    dog.beat(snapshot());
    expect(dog.verdict()).toMatchObject({ reason: "the run exceeded its total budget" });
  });

  describe("supervising a real child process", () => {
    const child = fileURLToPath(new URL("./fixtures-campaign/worker-child.mjs", import.meta.url));
    const supervise = (mode, dogOptions = {}, options = {}) => {
      const process_ = fork(child, [mode], { stdio: ["ignore", "ignore", "ignore", "ipc"] });
      const lines = [];
      return superviseChild(
        process_,
        createWatchdog({ totalBudgetMs: 30_000, silenceMs: 300, graceMs: 100, startupMs: 1_000, ...dogOptions }),
        { pollMs: 50, killAfterMs: 500, onLine: (line) => lines.push(line), ...options },
      ).then((result) => ({ ...result, lines }));
    };

    it("lets a child that finishes by itself finish, and relays its progress lines", async () => {
      const result = await supervise("finish");
      expect(result).toMatchObject({ code: 0, finished: true, verdict: null, lines: ["[Chrome] hello"] });
    });

    it("ends a child whose event loop is blocked: no in-process timeout could", async () => {
      const result = await supervise("blocked-loop");
      expect(result.finished).toBe(false);
      expect(result.verdict.reason).toMatch(/no heartbeat/);
    });

    it("ends a child whose operation outlives its own bound while it still beats", async () => {
      const result = await supervise("overrun");
      expect(result.verdict).toMatchObject({
        operation: "worker.evaluate",
        reason: "an operation is still running past its own bound",
      });
    });

    it("sees a child that dies without finishing", async () => {
      const result = await supervise("crash");
      expect(result).toMatchObject({ code: 7, finished: false });
    });

    it("does not end a child that is only waiting for a person within the person's window", async () => {
      const result = await supervise("human-wait");
      expect(result).toMatchObject({ finished: true, verdict: null });
    });
  });
});

describe("the journal as the evidence of the official campaign", () => {
  it("the file the campaign reads is the journal, not a snapshot someone could rewrite", () => {
    const dir = tmp();
    const w = writerIn(dir);
    w.emit("grant", { grant: "granted" });
    expect(readFileSync(join(dir, "events.jsonl"), "utf8").split("\n").filter(Boolean)).toHaveLength(1);
  });
});
