// SPDX-License-Identifier: GPL-3.0-or-later
// The normal close of the browser in the Windows campaign, what it takes to prove it, and the durability of the evidence.
// Deterministic: fake ports and a fake clock where the point is a decision; real files and real processes where the point is
// the file system or a process that dies in the middle of a write.
import { fork } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { createOps, InfrastructureFailure } from "../browser/bounded.mjs";
import {
  closeGracefully,
  grantedHostsFrom,
  listProcesses,
  matchProfileProcesses,
} from "../browser/windows/browser-control.mjs";
import { officialRunDecision, resumePlan } from "../browser/windows/groups.mjs";
import { appendEvent, createWriter, parseJournal, readJournal, reduceJournal } from "../browser/windows/journal.mjs";
import { buildReport } from "../browser/windows/lib.mjs";
import { ID } from "../browser/windows/matrix.mjs";
import { createWatchdog, superviseChild } from "../browser/windows/supervisor.mjs";

const NONCE = "n0nce";
const CANDIDATE = "c".repeat(40);
const dirs = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) {
    try {
      chmodSync(dir, 0o700);
    } catch {
      /* already gone */
    }
    rmSync(dir, { recursive: true, force: true });
  }
});
const tmp = () => {
  const dir = mkdtempSync(join(tmpdir(), "signport-close-test-"));
  dirs.push(dir);
  return dir;
};

/**
 * A virtual clock: time moves only when everything else is idle (a timer fires after the microtasks have run), so a command that
 * answers is seen to answer before the clock reaches the wait for it. A wait that runs away fails instead of hanging.
 */
function virtualClock() {
  let time = 0;
  let pump = null;
  const timers = [];
  const fire = () => {
    pump = null;
    if (timers.length === 0) return;
    timers.sort((a, b) => a.at - b.at);
    const next = timers.shift();
    time = Math.max(time, next.at);
    if (time > 3_600_000) return next.fail(new Error("runaway wait: the close never gave up"));
    next.done();
    schedule();
  };
  const schedule = () => {
    if (!pump) pump = setImmediate(fire);
  };
  return {
    now: () => time,
    sleep: (ms) =>
      new Promise((done, fail) => {
        timers.push({ at: time + ms, done, fail });
        schedule();
      }),
  };
}

/** A browser that behaves as told; `clock` is virtual and advances only through sleep. */
function fakeBrowser({
  owned = true,
  endsAfterMs = 1_000,
  request = () => Promise.resolve(),
  unreadable = false,
  lockedForever = false,
} = {}) {
  const clock = virtualClock();
  let closeAt = null;
  const calls = [];
  const events = [];
  return {
    calls,
    events,
    ports: {
      owns: () => owned,
      now: clock.now,
      sleep: clock.sleep,
      emit: (kind, data) => events.push({ kind, ...data }),
      requestClose: () => {
        calls.push("requestClose");
        closeAt = clock.now() + endsAfterMs;
        return request();
      },
      processes: () => (unreadable ? null : closeAt !== null && clock.now() >= closeAt ? 0 : 3),
      locked: () => lockedForever || !(closeAt !== null && clock.now() >= closeAt),
    },
  };
}

describe("closing the browser normally", () => {
  it("asks the browser to close, waits until every process of the profile is gone and the profile is released", async () => {
    const browser = fakeBrowser({ endsAfterMs: 2_000 });
    const result = await closeGracefully(browser.ports);
    expect(result.mechanism).toBe("Browser.close");
    expect(browser.events.map((event) => event.kind)).toEqual(["browser-close-requested", "browser-exited"]);
    expect(browser.events.at(-1)).toMatchObject({ processes: 0, profileReleased: true });
    expect(browser.events.at(-1).durationMs).toBeGreaterThanOrEqual(2_000);
  });

  it("never proves the close by the answer of the command or by the disconnection: the processes decide", async () => {
    const browser = fakeBrowser({ endsAfterMs: 10_000, request: () => Promise.reject(new Error("Target closed")) });
    const result = await closeGracefully(browser.ports);
    expect(result.durationMs).toBeGreaterThanOrEqual(10_000);
    expect(browser.events.at(-1).request).toMatch(/refused/);
  });

  it("a command that never answers does not hold the close: the exit is what is awaited", async () => {
    const browser = fakeBrowser({ endsAfterMs: 20_000, request: () => new Promise(() => {}) });
    const result = await closeGracefully(browser.ports, { requestMs: 5_000 });
    expect(result.durationMs).toBeGreaterThanOrEqual(20_000);
    expect(browser.events.at(-1).request).toBe("no answer");
  });

  it("a browser that does not end in time is an infrastructure failure, with what remained, and nothing is killed here", async () => {
    const browser = fakeBrowser({ endsAfterMs: 10 ** 9 });
    const error = await closeGracefully(browser.ports, { exitMs: 30_000 }).catch((e) => e);
    expect(error).toBeInstanceOf(InfrastructureFailure);
    expect(error.diagnostics).toMatchObject({ mechanism: "Browser.close", processes: 3, profileReleased: false });
    expect(browser.events.map((event) => event.kind)).toEqual(["browser-close-requested", "browser-close-failed"]);
    expect(Object.keys(browser.ports)).not.toContain("kill");
  });

  it("a process that stays alive after the main window ended keeps the close from being proven", async () => {
    const clock = virtualClock();
    const events = [];
    const ports = {
      owns: () => true,
      now: clock.now,
      sleep: clock.sleep,
      emit: (kind, data) => events.push({ kind, ...data }),
      requestClose: async () => {},
      processes: () => 1, // a helper process of the profile is still there
      locked: () => false,
    };
    await expect(closeGracefully(ports, { exitMs: 5_000 })).rejects.toBeInstanceOf(InfrastructureFailure);
  });

  it("a profile still in use is not released, even when no process is listed", async () => {
    const browser = fakeBrowser({ endsAfterMs: 100, lockedForever: true });
    await expect(closeGracefully(browser.ports, { exitMs: 5_000 })).rejects.toThrow(/still in use/);
  });

  it("a process list that cannot be read is unknown, never 'gone'", async () => {
    const browser = fakeBrowser({ endsAfterMs: 100, unreadable: true });
    await expect(closeGracefully(browser.ports, { exitMs: 5_000 })).rejects.toBeInstanceOf(InfrastructureFailure);
  });

  it("refuses to close, and asks nothing of it, when the process is not the one this campaign started", async () => {
    const browser = fakeBrowser({ owned: false });
    await expect(closeGracefully(browser.ports)).rejects.toThrow(/not the one this campaign started/);
    expect(browser.calls).toEqual([]);
    expect(browser.events).toEqual([]);
  });
});

describe("which processes belong to the campaign's profile", () => {
  const profile = "C:\\Users\\x\\AppData\\Local\\Temp\\signport-d3-aaa\\profiles\\chrome";
  it("matches the profile's own processes, with or without the quotes the command line carries", () => {
    const lines = [
      { pid: 1, command: `chrome.exe --user-data-dir=${profile} --remote-debugging-port=9333 about:blank` },
      { pid: 2, command: `"chrome.exe" "--user-data-dir=${profile}" --type=renderer` },
      { pid: 3, command: `chrome.exe --user-data-dir=${profile}-other` }, // another profile that shares the prefix
      { pid: 4, command: "chrome.exe --user-data-dir=C:\\Users\\x\\Chrome" }, // the person's own browser
      { pid: 5, command: "notepad.exe" },
    ];
    expect(matchProfileProcesses(lines, profile)).toEqual([1, 2]);
  });

  it("reads the process list of the system, and treats a failed read as unknown", () => {
    expect(listProcesses(() => ({ status: 0, stdout: "  12 /bin/x --a\n  7 y\n" }), "linux")).toEqual([
      { pid: 12, command: "/bin/x --a" },
      { pid: 7, command: "y" },
    ]);
    expect(listProcesses(() => ({ status: 1, stdout: "" }), "linux")).toBeNull();
    expect(listProcesses(() => ({ status: 0, stdout: "" }), "win32")).toBeNull();
    expect(listProcesses(() => ({ status: 0, stdout: "10\tchrome.exe --x\r\n" }), "win32")).toEqual([
      { pid: 10, command: "chrome.exe --x" },
    ]);
  });

  it("reads the hosts the browser recorded for the extension, and says when it does not know the extension", () => {
    const preferences = {
      extensions: {
        settings: {
          abc: { granted_permissions: { explicit_host: ["https://b/*", "https://a/*"] }, active_permissions: {} },
        },
      },
    };
    expect(grantedHostsFrom(preferences, "abc")).toEqual({
      known: true,
      granted: ["https://a/*", "https://b/*"],
      active: [],
    });
    expect(grantedHostsFrom(preferences, "zzz")).toEqual({ known: false, granted: [], active: [] });
    expect(grantedHostsFrom({}, "abc").known).toBe(false);
  });
});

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
const started = (w, scenario, attempt = 1) => w.emit("scenario-started", { scenario, attempt });
const completed = (w, scenario, extra = {}) =>
  w.emit("scenario-completed", { scenario, attempt: 1, failures: [], ...extra });

describe("what an official run may do after a stop condition or an earlier run (M-1)", () => {
  const stopped = () => {
    const dir = tmp();
    const w = writerIn(dir);
    w.emit("run-started", { groups: "all", version: "1", extensionId: "e", artifacts: {} });
    started(w, ID.defaultPort);
    completed(w, ID.defaultPort, { failures: ["reach is wider"], classification: "security-violation" });
    w.emit("stop-condition", { scenario: ID.defaultPort, classification: "security-violation", detail: "wider" });
    return { dir, w };
  };

  it("refuses an official run, with or without --resume, after a security stop", () => {
    const { dir } = stopped();
    const data = reduce(dir);
    expect(officialRunDecision(data, { resume: false })).toMatchObject({
      ok: false,
      reason: expect.stringMatching(/security condition/),
    });
    expect(officialRunDecision(data, { resume: true })).toMatchObject({ ok: false });
    expect(resumePlan({ data, ids: [ID.defaultPort], identity: {} })).toMatchObject({ ok: false });
  });

  it("a stop followed by an interruption is still a stop", () => {
    const { dir } = stopped();
    const later = writerIn(dir, { runId: "r2" });
    started(later, ID.otherPort); // killed here
    later.emit("interrupted", { reason: "no heartbeat" });
    const data = reduce(dir);
    expect(data.stopCondition).toMatchObject({ classification: "security-violation" });
    expect(officialRunDecision(data, { resume: true }).ok).toBe(false);
  });

  it("a stop followed by another attempt at the same scenario does not turn the failure into a pass", () => {
    const { dir } = stopped();
    const again = writerIn(dir, { runId: "r2" });
    started(again, ID.defaultPort, 2);
    completed(again, ID.defaultPort);
    const data = reduce(dir);
    expect(data.results[ID.defaultPort]).toMatchObject({ status: "failed", classification: "security-violation" });
    expect(data.history[ID.defaultPort].length).toBeGreaterThan(0);
  });

  it("a product failure followed by an infrastructure failure stays a product failure, and survives a rebuild", () => {
    const dir = tmp();
    const a = writerIn(dir, { runId: "a" });
    started(a, ID.browserRestart);
    completed(a, ID.browserRestart, { failures: ["permission missing"], classification: "product-assertion" });
    const b = writerIn(dir, { runId: "b" });
    started(b, ID.browserRestart, 2);
    completed(b, ID.browserRestart, { failures: ["close timed out"], classification: "infrastructure" });
    const c = writerIn(dir, { runId: "c" });
    started(c, ID.browserRestart, 3); // interrupted
    const first = reduce(dir);
    const second = reduce(dir); // the same lines, rebuilt: the same state
    expect(first.results[ID.browserRestart]).toMatchObject({ status: "failed", classification: "product-assertion" });
    expect(second).toEqual(first);
  });

  it("allows the first official run and an explicit resume of an interrupted one", () => {
    const empty = reduce(tmp());
    expect(officialRunDecision(empty, { resume: false }).ok).toBe(true);
    const dir = tmp();
    const w = writerIn(dir);
    w.emit("run-started", { groups: "all", version: "1", extensionId: "e", artifacts: {} });
    const data = reduce(dir);
    expect(officialRunDecision(data, { resume: false }).ok).toBe(false);
    expect(officialRunDecision(data, { resume: true }).ok).toBe(true);
  });

  it("no result of a diagnostic run promotes a row of the official matrix", () => {
    const dir = tmp();
    const diagnostic = writerIn(dir, { mode: "diagnostic", runId: "d" });
    started(diagnostic, ID.browserRestart);
    completed(diagnostic, ID.browserRestart);
    started(diagnostic, ID.workerRestart);
    completed(diagnostic, ID.workerRestart);
    const official = reduce(dir);
    expect(official.results).toEqual({});
    const report = buildReport({ candidate: CANDIDATE, browsers: { chrome: official } });
    expect(report.overall).not.toBe("PASS");
    expect(JSON.stringify(report.browsers.chrome.rows)).not.toMatch(/"PASS"/);
  });
});

describe("a journal that cannot be written (L-1)", () => {
  const broken = (error) => () => {
    throw error;
  };

  it("tells the campaign once, stops writing, and keeps what was durable", () => {
    const dir = tmp();
    const file = join(dir, "events.jsonl");
    const reasons = [];
    let failing = false;
    const append = (target, event) => {
      if (failing) throw Object.assign(new Error("no space left on device"), { code: "ENOSPC" });
      appendEvent(target, event);
    };
    const writer = createWriter({
      file,
      nonce: NONCE,
      candidate: CANDIDATE,
      browser: "chrome",
      runId: "r",
      append,
      onBroken: (info) => reasons.push(info),
    });
    started(writer, ID.defaultPort);
    completed(writer, ID.defaultPort);
    failing = true;
    started(writer, ID.workerRestart);
    completed(writer, ID.workerRestart);
    failing = false; // the disk is back: the journal is still not trusted to stand for the lines that were lost
    completed(writer, ID.browserRestart);
    expect(reasons).toEqual([{ kind: "scenario-started", code: "ENOSPC", seq: 3 }]);
    expect(writer.health()).toMatchObject({ code: "ENOSPC" });
    const data = reduce(dir);
    expect(Object.keys(data.results)).toEqual([ID.defaultPort]);
    expect(data.results[ID.workerRestart]).toBeUndefined();
  });

  it.each([
    ["a write error", Object.assign(new Error("EIO"), { code: "EIO" })],
    ["a simulated full disk", Object.assign(new Error("ENOSPC"), { code: "ENOSPC" })],
  ])("%s ends in a broken journal after a limited number of tries", (_name, error) => {
    let tries = 0;
    const reported = [];
    const writer = createWriter({
      file: "/x",
      nonce: NONCE,
      candidate: CANDIDATE,
      browser: "chrome",
      runId: "r",
      append: (...args) => {
        tries += 1;
        broken(error)(...args);
      },
      onBroken: (info) => reported.push(info.code),
    });
    writer.emit("scenario-completed", { scenario: "x" });
    writer.emit("scenario-completed", { scenario: "y" });
    expect(tries).toBe(3); // the second emit does not try again
    expect(reported).toEqual([error.code]);
  });

  it("a folder that cannot be written to breaks the journal", () => {
    if (process.platform === "win32" || process.getuid?.() === 0) return; // permissions are the thing under test
    const dir = tmp();
    chmodSync(dir, 0o500);
    const reasons = [];
    const writer = writerIn(dir, { onBroken: (info) => reasons.push(info.code) });
    writer.emit("scenario-started", { scenario: "x" });
    expect(reasons).toHaveLength(1);
    expect(writer.health()).not.toBeNull();
  });

  it("a partial write is a failure, its torn line is rejected, and a later good line is read", () => {
    const dir = tmp();
    const file = join(dir, "events.jsonl");
    appendEvent(file, { v: 1, kind: "scenario-started", scenario: "a" });
    const torn = `${"0".repeat(12)} {"v":1,"kind":"scen`;
    writeFileSync(file, readFileSync(file, "utf8") + torn);
    appendEvent(file, { v: 1, kind: "scenario-completed", scenario: "a" });
    const read = parseJournal(readFileSync(file, "utf8"));
    expect(read.events.map((event) => event.kind)).toEqual(["scenario-started", "scenario-completed"]);
    expect(read.rejected).toBe(1);
  });

  it("a line whose checksum does not match is rejected and counted, never read as evidence", () => {
    const dir = tmp();
    const file = join(dir, "events.jsonl");
    appendEvent(file, { v: 1, kind: "scenario-completed", scenario: "a", failures: ["x"] });
    const text = readFileSync(file, "utf8").replace('"failures":["x"]', '"failures":[]');
    expect(parseJournal(text)).toMatchObject({ events: [], rejected: 1 });
  });

  it("an interruption before the append loses that line only; after the append the line stands", () => {
    const dir = tmp();
    const w = writerIn(dir);
    started(w, ID.defaultPort);
    // killed before the completion was appended
    expect(reduce(dir).results[ID.defaultPort]).toMatchObject({ status: "failed", classification: "infrastructure" });
    completed(w, ID.defaultPort);
    expect(reduce(dir).results[ID.defaultPort]).toMatchObject({ status: "passed" });
  });

  it("a process killed in the middle of writing leaves every earlier line intact, and the journal is appendable again", async () => {
    const dir = tmp();
    const file = join(dir, "events.jsonl");
    const child = fork(
      fileURLToPath(new URL("./fixtures-campaign/worker-child.mjs", import.meta.url)),
      ["append-forever", file],
      {
        stdio: ["ignore", "ignore", "ignore", "ipc"],
      },
    );
    await new Promise((resolve) => child.once("message", resolve));
    await new Promise((resolve) => setTimeout(resolve, 150));
    child.kill("SIGKILL");
    await new Promise((resolve) => child.once("exit", resolve));
    const read = parseJournal(readFileSync(file, "utf8"));
    expect(read.events.length).toBeGreaterThan(0);
    expect(read.events.map((event) => event.seq)).toEqual([...read.events.keys()]); // consecutive: nothing earlier was lost
    expect(read.rejected).toBeLessThanOrEqual(1); // at most the torn last line
    appendEvent(file, { v: 1, kind: "interrupted", reason: "killed" });
    expect(parseJournal(readFileSync(file, "utf8")).events.at(-1).kind).toBe("interrupted");
  });
});

describe("the supervisor and the loss of the evidence storage", () => {
  const child = fileURLToPath(new URL("./fixtures-campaign/worker-child.mjs", import.meta.url));
  const supervise = (mode, options = {}) =>
    superviseChild(
      fork(child, [mode], { stdio: ["ignore", "ignore", "ignore", "ipc"] }),
      createWatchdog({ totalBudgetMs: 30_000, silenceMs: 5_000, startupMs: 5_000 }),
      { pollMs: 20, killAfterMs: 300, ...options },
    );

  it("ends a campaign that reports its journal as broken, although it still beats, with no help from the journal", async () => {
    const result = await supervise("storage-failure");
    expect(result.finished).toBe(false);
    expect(result.verdict).toMatchObject({
      storage: true,
      reason: expect.stringMatching(/cannot be written \(ENOSPC\)/),
    });
  });

  it("looks at the storage by itself, for a campaign that cannot say it failed", async () => {
    let probes = 0;
    const result = await supervise("quiet-beating", {
      probeEveryMs: 20,
      probe: () => {
        probes += 1;
        return false;
      },
    });
    expect(probes).toBeGreaterThanOrEqual(2);
    expect(result.verdict).toMatchObject({ storage: true, reason: expect.stringMatching(/probe failed/) });
  });

  it("one failed probe is not enough, and a good probe resets the count", async () => {
    let probes = 0;
    const result = await supervise("finish", {
      probeEveryMs: 1,
      probe: () => {
        probes += 1;
        return probes % 2 === 0; // fails, passes, fails, passes...
      },
    });
    expect(result.verdict).toBeNull();
  });
});

describe("what an operation leaves in the journal", () => {
  it("reports the outcome and the duration of an operation that failed, timed out or finished", async () => {
    const seen = [];
    let time = 0;
    const ops = createOps({
      now: () => time,
      onSettled: (info) => seen.push(info),
      setTimer: () => 0,
      clearTimer: () => {},
    });
    await ops.run("a", 1_000, async () => {
      time += 50;
      return 1;
    });
    await ops
      .run("b", 1_000, async () => {
        time += 20;
        throw new Error("boom");
      })
      .catch(() => {});
    expect(seen).toEqual([
      { operation: "a", outcome: "ok", durationMs: 50, limitMs: 1_000, human: false, reason: undefined },
      { operation: "b", outcome: "error", durationMs: 20, limitMs: 1_000, human: false, reason: "boom" },
    ]);
  });

  it("an operation that times out is recorded with its reason, and the reducer lists it", () => {
    const dir = tmp();
    const w = writerIn(dir);
    w.emit("operation", {
      operation: "browser.close",
      outcome: "timeout",
      durationMs: 30_000,
      limitMs: 30_000,
      human: false,
      scenario: ID.browserRestart,
      reason: "did not finish",
    });
    expect(reduce(dir).operations).toEqual([
      {
        operation: "browser.close",
        outcome: "timeout",
        durationMs: 30_000,
        limitMs: 30_000,
        human: false,
        scenario: ID.browserRestart,
        reason: "did not finish",
      },
    ]);
  });

  it("the close and the persistence readings of a scenario are kept in its trail, in order", () => {
    const dir = tmp();
    const w = writerIn(dir);
    started(w, ID.browserRestart);
    w.emit("persistence-observed", {
      scenario: ID.browserRestart,
      attempt: 1,
      detail: { phase: "before-close", order: 1, property: "extension", value: { id: "e" } },
    });
    w.emit("browser-close-requested", {
      scenario: ID.browserRestart,
      attempt: 1,
      detail: { mechanism: "Browser.close", processes: 7 },
    });
    w.emit("browser-exited", {
      scenario: ID.browserRestart,
      attempt: 1,
      detail: { mechanism: "Browser.close", durationMs: 1800, processes: 0, profileReleased: true },
    });
    w.emit("profile-observed", {
      scenario: ID.browserRestart,
      attempt: 1,
      detail: { phase: "after-close", granted: ["https://a/*"] },
    });
    expect(reduce(dir).trail[ID.browserRestart].map((item) => item.kind)).toEqual([
      "scenario-started",
      "persistence-observed",
      "browser-close-requested",
      "browser-exited",
      "profile-observed",
    ]);
  });
});

describe("whether the browser still holds the profile", () => {
  it("sees a lock file, a dangling singleton link, and their absence", async () => {
    const { symlinkSync, writeFileSync: write } = await import("node:fs");
    const { profileLocked } = await import("../browser/windows/browser-control.mjs");
    const dir = tmp();
    expect(profileLocked(dir)).toBe(false);
    write(join(dir, "lockfile"), "");
    expect(profileLocked(dir)).toBe(true);
    rmSync(join(dir, "lockfile"));
    if (process.platform !== "win32") {
      symlinkSync("host-12345", join(dir, "SingletonLock")); // dangling, as Chrome leaves it
      expect(profileLocked(dir)).toBe(true);
    }
  });
});

const reading = (log, read, value) => {
  log.push({ read });
  return value;
};

const kitWith = (overrides = {}, log = []) => ({
  extensionId: "abc",
  event: (kind, data) => log.push({ kind, ...data }),
  worker: {
    manifest: async () => reading(log, "manifest", { name: "SignPort", version: "1.0.0" }),
    approvals: async () => reading(log, "approvals", [{ origin: "https://a.test" }]),
    contains: async () => reading(log, "contains", true),
    permissions: async () => reading(log, "permissions", { origins: ["https://a.test/*"] }),
    scripts: async () => reading(log, "scripts", [{ matches: ["https://a.test/*"], persistAcrossSessions: true }]),
  },
  sessionMarker: { present: async () => reading(log, "session", true) },
  page: { sites: async () => reading(log, "ui", [{ origin: "https://a.test", state: "Conectado" }]) },
  ...overrides,
});

describe("what is read before and after the restart (W20)", () => {
  it("reads each property on its own in a fixed order, the page last, and records order and moment of each", async () => {
    const { observePersistence } = await import("../browser/d3-scenarios.mjs");
    const log = [];
    const seen = await observePersistence(kitWith({}, log), "before-close", "https://a.test");
    expect(log.filter((entry) => entry.read).map((entry) => entry.read)).toEqual([
      "manifest",
      "approvals",
      "contains",
      "permissions",
      "scripts",
      "session",
      "ui",
    ]);
    const recorded = log.filter((entry) => entry.kind === "persistence-observed");
    expect(recorded.map((entry) => entry.property)).toEqual([
      "extension",
      "approvals-storage-local",
      "permission-effective",
      "permission-origins",
      "scripts-registered",
      "storage-session-marker",
      "ui-connected-state",
    ]);
    expect(recorded.map((entry) => entry.order)).toEqual([1, 2, 3, 4, 5, 6, 7]);
    expect(recorded.every((entry) => entry.phase === "before-close" && typeof entry.atMs === "number")).toBe(true);
    expect(seen.permissionHeld).toBe(true);
    expect(seen.scripts).toEqual([{ matches: ["https://a.test/*"], persistAcrossSessions: true }]);
  });

  it("a property that cannot be read is recorded as unreadable, never as absent or false", async () => {
    const { observePersistence } = await import("../browser/d3-scenarios.mjs");
    const log = [];
    const kit = kitWith({}, log);
    kit.worker.contains = async () => {
      throw new Error("the worker did not answer");
    };
    const seen = await observePersistence(kit, "after-restart", "https://a.test");
    expect(seen.permissionHeld).toEqual({ unreadable: "the worker did not answer" });
    expect(seen.permissionHeld).not.toBe(false);
    expect(log.some((entry) => entry.property === "ui-connected-state")).toBe(true); // the others are still read
  });
});

describe("the abrupt-end diagnostic judges safety, not persistence", () => {
  const held = (approvals, origins, scripts) => ({
    approvals,
    origins,
    scripts: scripts.map((matches) => ({ matches })),
  });

  it("loses less: a conservative loss, not a widening", async () => {
    const { classifyAbrupt } = await import("../browser/d3-abrupt.mjs");
    const before = held(["https://a.test"], ["https://a.test/*"], [["https://a.test/*"]]);
    const after = held([], [], []);
    expect(classifyAbrupt(before, after)).toMatchObject({ verdict: "conservative-loss", widened: [] });
    expect(classifyAbrupt(before, before).verdict).toBe("unchanged");
  });

  it.each([
    ["an extra approval", held([], [], []), held(["https://b.test"], [], [])],
    ["an extra origin", held([], ["https://a.test/*"], []), held([], ["https://a.test/*", "https://b.test/*"], [])],
    ["an extra script", held([], [], []), held([], [], [["https://a.test/*"]])],
    ["a removal undone", held([], [], []), held(["https://a.test"], ["https://a.test/*"], [["https://a.test/*"]])],
  ])("%s is a widening, never a loss", async (_name, before, after) => {
    const { classifyAbrupt } = await import("../browser/d3-abrupt.mjs");
    expect(classifyAbrupt(before, after).verdict).toBe("widened");
  });

  it("is a group of its own: no other group, and no official run, ever includes it", async () => {
    const { GROUPS } = await import("../browser/windows/groups.mjs");
    const { ABRUPT_SCENARIOS } = await import("../browser/d3-abrupt.mjs");
    const ids = ABRUPT_SCENARIOS.map((scenario) => scenario.id);
    expect(ids.length).toBeGreaterThan(0);
    expect(GROUPS.abrupt).toEqual(ids);
    for (const [name, list] of Object.entries(GROUPS))
      if (name !== "abrupt") expect(list.some((id) => ids.includes(id))).toBe(false);
    const { D3_AUTO, D3_GRANTED } = await import("../browser/d3-scenarios.mjs");
    expect([...D3_AUTO, ...D3_GRANTED].some((scenario) => ids.includes(scenario.id))).toBe(false);
  });
});

describe("a line is a line only when all of it was written and made durable", () => {
  it("a write that stores only part of the line is a failure, and the descriptor is released", async () => {
    const { openSync, writeSync, fsyncSync, closeSync } = await import("node:fs");
    const file = join(tmp(), "events.jsonl");
    const closed = [];
    const io = {
      openSync,
      writeSync: (fd, bytes) => writeSync(fd, bytes.subarray(0, Math.floor(bytes.length / 2))),
      fsyncSync,
      closeSync: (fd) => {
        closed.push(fd);
        closeSync(fd);
      },
    };
    expect(() => appendEvent(file, { v: 1, kind: "scenario-completed", scenario: "a" }, io)).toThrow(/partial write/);
    expect(closed).toHaveLength(1);
    expect(parseJournal(readFileSync(file, "utf8")).events).toEqual([]); // the torn half is not evidence
  });

  it("a flush that fails is a failure: the line is not known to be durable", async () => {
    const { openSync, writeSync, closeSync } = await import("node:fs");
    const file = join(tmp(), "events.jsonl");
    const io = {
      openSync,
      writeSync,
      fsyncSync: () => {
        throw Object.assign(new Error("EIO"), { code: "EIO" });
      },
      closeSync,
    };
    expect(() => appendEvent(file, { v: 1, kind: "scenario-completed", scenario: "a" }, io)).toThrow(/EIO/);
  });
});

describe("review findings: what the close and the decisions must not accept", () => {
  it("SR-5: a profile whose processes cannot be seen at the start proves nothing, and no close is asked", async () => {
    const blind = fakeBrowser({ unreadable: true });
    const error = await closeGracefully(blind.ports).catch((e) => e);
    expect(error).toBeInstanceOf(InfrastructureFailure);
    expect(error.diagnostics.reason).toBe("blind");
    expect(blind.calls).toEqual([]);
    const none = fakeBrowser();
    none.ports.processes = () => 0;
    await expect(closeGracefully(none.ports)).rejects.toThrow(/cannot be seen/);
  });

  it("SR-5: the main process still alive keeps the close from being proven", async () => {
    const browser = fakeBrowser({ endsAfterMs: 100 });
    browser.ports.mainGone = () => false;
    await expect(closeGracefully(browser.ports, { exitMs: 5_000 })).rejects.toBeInstanceOf(InfrastructureFailure);
    expect(browser.events.at(-1)).toMatchObject({ kind: "browser-close-failed", mainProcessGone: false });
  });

  it("SR-5: a path with a space, quoted around the value or around the argument, and the case of a Windows path", () => {
    const profile = "C:\\Users\\x\\Temp\\signport d3\\profiles\\chrome";
    const lines = [
      { pid: 1, command: `chrome.exe --user-data-dir="${profile}" --type=gpu-process` },
      { pid: 2, command: `"chrome.exe" "--user-data-dir=${profile}" --type=renderer` },
      { pid: 3, command: `chrome.exe --user-data-dir=${profile.toUpperCase()}` },
      { pid: 4, command: `chrome.exe --user-data-dir="${profile}-other"` },
    ];
    expect(matchProfileProcesses(lines, profile)).toEqual([1, 2, 3]);
  });

  it("SR-6: when the endpoint is not the process this campaign started, nothing is asked of it", async () => {
    const browser = fakeBrowser();
    browser.ports.endpointIsOwn = async () => false;
    await expect(closeGracefully(browser.ports)).rejects.toThrow(/does not belong to the browser/);
    expect(browser.calls).toEqual([]);
  });

  it("SR-2: a stop condition seen in a diagnostic run blocks an official run; SR-1: so does a failed storage", () => {
    const empty = reduce(tmp());
    const dir = tmp();
    const d = writerIn(dir, { mode: "diagnostic", runId: "d" });
    d.emit("stop-condition", { scenario: ID.defaultPort, classification: "security-violation", detail: "wider" });
    const diagnostic = reduce(dir, "diagnostic");
    expect(diagnostic.stopCondition).not.toBeNull();
    expect(officialRunDecision(empty, { resume: false, diagnostic })).toMatchObject({ ok: false });
    expect(officialRunDecision(empty, { resume: true, diagnostic })).toMatchObject({ ok: false });
    expect(officialRunDecision(empty, { resume: false, diagnostic: reduce(tmp(), "diagnostic") }).ok).toBe(true);
    expect(officialRunDecision(empty, { resume: false, storageFailed: true })).toMatchObject({
      ok: false,
      reason: expect.stringMatching(/storage failed/),
    });
  });

  it("SR-9: a property that could not be read is unknown, never a loss and never safe", async () => {
    const { classifyAbrupt } = await import("../browser/d3-abrupt.mjs");
    const ok = { approvals: [], origins: [], scripts: [] };
    expect(classifyAbrupt(ok, { ...ok, origins: { unreadable: "no answer" } }).verdict).toBe("unknown");
    expect(classifyAbrupt({ ...ok, scripts: { unreadable: "x" } }, ok).verdict).toBe("unknown");
  });

  it("SR-8: the identity of the extension is the id the worker reports", async () => {
    const { observePersistence } = await import("../browser/d3-scenarios.mjs");
    const log = [];
    const kit = kitWith({}, log);
    kit.worker.id = async () => "abcdefghijklmnop";
    const seen = await observePersistence(kit, "before-close", "https://a.test");
    expect(seen.extension.id).toBe("abcdefghijklmnop");
  });
});

describe("a process list that fails while the close is awaited", () => {
  it("is unknown, never 'gone': the close is not proven", async () => {
    const browser = fakeBrowser({ endsAfterMs: 100 });
    let looks = 0;
    browser.ports.processes = () => {
      looks += 1;
      return looks === 1 ? 3 : null; // seen at the start, unreadable afterwards
    };
    browser.ports.locked = () => false;
    await expect(closeGracefully(browser.ports, { exitMs: 5_000 })).rejects.toBeInstanceOf(InfrastructureFailure);
  });
});

describe("F-1: the decision reads a diagnostic journal as a diagnostic journal", () => {
  it("a stop condition written by a diagnostic run is found, and refuses an official run", async () => {
    const { reduceFile } = await import("../browser/windows/journal.mjs");
    const dir = tmp();
    const file = join(dir, "diagnostic-chrome.jsonl");
    createWriter({ file, nonce: NONCE, candidate: CANDIDATE, browser: "chrome", runId: "d", mode: "diagnostic" }).emit(
      "stop-condition",
      { scenario: "permissions: x", classification: "security-violation", detail: "wider" },
    );
    const diagnostic = reduceFile(file, { nonce: NONCE, candidate: CANDIDATE, mode: "diagnostic" });
    expect(diagnostic.stopCondition).toMatchObject({ classification: "security-violation" });
    const official = reduceFile(join(dir, "events-chrome.jsonl"), { nonce: NONCE, candidate: CANDIDATE });
    expect(officialRunDecision(official, { resume: false, diagnostic }).ok).toBe(false);
    // read with the wrong mode the same file is empty: the mode must be passed on
    expect(reduceFile(file, { nonce: NONCE, candidate: CANDIDATE }).stopCondition).toBeNull();
  });
});
