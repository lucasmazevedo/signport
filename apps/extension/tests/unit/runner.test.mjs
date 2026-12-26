// SPDX-License-Identifier: GPL-3.0-or-later
// The browser runner's control flow with an injected driver, file system, signals and hashing. No browser, no
// network, no real host registration. These tests exercise the actual orchestration, not the source text.
import { EventEmitter } from "node:events";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { buildScenarios, fixtureDigests } from "../browser/fixtures.mjs";
import * as realIdentity from "../browser/identity.mjs";
import {
  checkTexts,
  checkTrace,
  createCleanup,
  EXIT,
  groupTrace,
  isOwnedDirectory,
  run,
  STATUS,
  WORK_PREFIX,
} from "../browser/runner.mjs";

const SHA = (c) => c.repeat(64);
const ENTRY = {
  platform: "linux64",
  version: "156.0.8078.4",
  revision: "1248",
  archiveSha256: SHA("a"),
  archiveBytes: 5,
  treeDigest: SHA("b"),
  executable: "chrome-linux64/chrome",
};
const FULL = buildScenarios();
const PLAN = {
  scenarios: FULL.scenarios.slice(0, 3),
  matrix: FULL.matrix,
  fixtureDigests: fixtureDigests(),
};
const UUID = (n) => `01936f3c-0000-7000-8000-${String(n).padStart(12, "0")}`;
const plain = (pattern) => pattern.replace(/^\^/, "").replace(/\$$/, "").replace(/\.\*/g, "x").replace(/\\(.)/g, "$1");
const BASIC_IDS = {
  "host absent": ["Not available", "HOST_MISSING: x", []],
  "origin refused": ["Not available", "ORIGIN_DENIED: x", []],
  disconnect: ["Not available", "NATIVE_DISCONNECTED: x", [["getVersion"]]],
  "wrong request id": ["Not available", "INVALID_MESSAGE: x", [["getVersion"]]],
  timeout: ["Not available", "TIMEOUT: x", [["getVersion"]]],
};
const SCENARIOS_PER_TARGET = 5 + PLAN.scenarios.length;

/** A world that behaves as a correct browser and host would; `tweak` changes one thing. */
function world(tweak = {}) {
  const created = [];
  const removed = [];
  const launches = [];
  const closed = [];
  const clock = { setTimeout, clearTimeout };
  const proc = new EventEmitter();
  let current = null;
  const events = [];
  const busySessions = new Set(); // sessions whose worker still has an unresolved native call
  let treeCalls = 0;
  let leak = 0;
  let snapshotCalls = 0;
  let digestCalls = 0;
  const traceFor = (id) => {
    if (tweak.trace) return tweak.trace(id);
    const key = id.replace(/^[a-z]+: /, "");
    const expected =
      BASIC_IDS[key]?.[2] ??
      PLAN.scenarios.find((scenario) => id.endsWith(scenario.id))?.trace ??
      (id.includes("registered profile") && !id.includes("unregistered")
        ? [["getVersion"], ["getVersion", "getCapabilities"]]
        : []);
    let n = 0;
    return expected.flatMap((actions, index) =>
      actions.map((action) => ({
        process: index + 1,
        action,
        requestId: UUID(100 + ++n + created.length * 1000),
        valid: !tweak.invalidRequests,
      })),
    );
  };
  const deps = {
    env: { SIGNPORT_BROWSER_PATH: "/tree/chrome-linux64/chrome", SIGNPORT_BROWSER_DIR: "/tree", ...(tweak.env ?? {}) },
    platform: "linux64",
    pin: { version: "156.0.8078.4", revision: "1248" },
    approvedList: tweak.approved ?? [ENTRY],
    identity: {
      selectApproved: realIdentity.selectApproved,
      verifyArchive: async () => ({ failures: tweak.archive ?? [] }),
      verifyTree: async () => {
        treeCalls += 1;
        return { digest: SHA("b"), fileCount: 3, failures: (treeCalls === 1 ? tweak.tree : tweak.treeAfter) ?? [] };
      },
    },
    plan: PLAN,
    targets: ["chrome", "edge"],
    host: "org.signport.extensiontest",
    otherId: UUID(9),
    shutdownMs: 200,
    clock,
    proc,
    log: () => {},
    artifacts: {
      evidence: {
        "synthetic/chrome-mv3": { digest: "d1" },
        "synthetic/edge-mv3": { digest: "d2" },
        ...(tweak.evidence ?? {}),
      },
      directory: (name) => `/out/${name}`,
      read: async (name) => new Map([["x", Buffer.from(name)]]),
      inventory: (files) => files,
      digest: (files) =>
        tweak.digest
          ? tweak.digest(files, ++digestCalls)
          : [...files.keys()].join() && (files.get("x").toString().includes("chrome") ? "d1" : "d2"),
    },
    driver: {
      name: "fake",
      describeLaunch: () => ({ chromiumSandbox: true, args: ["--load-extension=<artifact>"] }),
      async launch(options) {
        launches.push(options);
        if (tweak.launch) await tweak.launch(launches.length, options);
        const id = launches.length;
        return {
          version: async () => tweak.version ?? "156.0.8078.4",
          origin: async () => `chrome-extension://${"a".repeat(32)}`,
          async runPopup({ scenarioId }) {
            if (tweak.popup) await tweak.popup(scenarioId, proc);
            const key = scenarioId.replace(/^[a-z]+: /, "");
            const timedOut = key === "timeout";
            current = scenarioId;
            const found = BASIC_IDS[key];
            const planned = PLAN.scenarios.find((scenario) => scenarioId.endsWith(scenario.id));
            let texts = found
              ? { status: found[0], error: found[1], source: "extension" }
              : planned
                ? Object.fromEntries(Object.entries(planned.texts).map(([k, v]) => [k, plain(v)]))
                : scenarioId.includes("unregistered")
                  ? { status: "Not available", error: "HOST_MISSING: x", source: "extension" }
                  : { status: "Connected", error: "—" };
            // The transport refuses a diagnostic while an earlier native call is unresolved (RATE_LIMITED), and the
            // timeout scenario leaves one unresolved in its worker. Only a fresh session is free of it.
            if (busySessions.has(id) && !timedOut)
              texts = { ...texts, status: "Not available", error: "RATE_LIMITED: x" };
            if (timedOut) busySessions.add(id);
            if (tweak.texts) texts = tweak.texts(scenarioId, texts);
            return { texts, errors: [] };
          },
          async close() {
            if (!closed.includes(id)) {
              closed.push(id); // the real driver's close is idempotent too
              events.push(`close-${id}`);
            }
          },
        };
      },
    },
    fs: {
      async mkdtemp(prefix) {
        const dir = `/tmp/${prefix}${created.length}`;
        created.push(dir);
        return dir;
      },
      mkdir: async () => {},
      writeHostWrapper: async () => {},
      writeRegistration: async () => {},
      clearRegistration: async () => {},
      resetState: async () => {},
      async readTrace(_space, id) {
        if (id === undefined) {
          // The isolation check reads the registered profile's trace before and after the other profile ran.
          leak += tweak.leak ? 1 : 0;
          return Array.from({ length: 3 + leak }, () => ({}));
        }
        return traceFor(id);
      },
      async rmOwned(dir) {
        if (tweak.rmFails) throw new Error("busy");
        removed.push(dir);
        events.push(`remove-${dir}`);
      },
      async snapshot() {
        snapshotCalls += 1;
        return tweak.snapshot ? tweak.snapshot(snapshotCalls) : { "/etc/x": null };
      },
    },
  };
  return {
    deps,
    created,
    removed,
    launches,
    closed,
    events,
    proc,
    get current() {
      return current;
    },
  };
}

describe("fails closed before any launch", () => {
  it("is NOT RUN, counting every scenario as skipped, when no browser is named", async () => {
    const w = world({ env: { SIGNPORT_BROWSER_PATH: undefined, SIGNPORT_BROWSER_DIR: undefined } });
    const { exitCode, evidence } = await run(w.deps);
    expect([exitCode, evidence.status, evidence.executed]).toEqual([EXIT.NOT_RUN, STATUS.NOT_RUN, false]);
    expect(evidence.counts).toEqual({ passed: 0, failed: 0, skipped: 2 * SCENARIOS_PER_TARGET, blocked: 0 });
    expect(w.launches).toHaveLength(0);
  });
  it.each([
    ["no approved identity at all", { approved: [] }, /no approved browser identity/],
    [
      "an identity for another platform",
      { approved: [{ ...ENTRY, platform: "mac-arm64" }] },
      /no approved browser identity/,
    ],
    [
      "an identity for another version",
      { approved: [{ ...ENTRY, version: "157.0.0.0" }] },
      /no approved browser identity/,
    ],
    ["a missing tree digest", { approved: [{ ...ENTRY, treeDigest: undefined }] }, /lacks treeDigest/],
    ["a placeholder digest", { approved: [{ ...ENTRY, archiveSha256: "TODO" }] }, /not a SHA-256/],
    ["an empty digest", { approved: [{ ...ENTRY, treeDigest: "" }] }, /lacks treeDigest/],
    [
      "an executable outside the tree",
      { approved: [{ ...ENTRY, executable: "../chrome" }] },
      /not a path inside the tree/,
    ],
    ["two ambiguous identities", { approved: [ENTRY, ENTRY] }, /ambiguous/],
    [
      "a tree that differs from the approved one",
      { tree: ["extracted tree digest differs from the approved digest"] },
      /tree digest differs/,
    ],
    [
      "an archive that differs",
      { env: { SIGNPORT_BROWSER_ARCHIVE: "/a.zip" }, archive: ["archive SHA-256 differs from the approved digest"] },
      /archive SHA-256 differs/,
    ],
    [
      "an artifact that differs from the evidence build",
      { evidence: { "synthetic/edge-mv3": { digest: "other" } } },
      /artifact digest differs/,
    ],
    [
      "a missing evidence build",
      { evidence: { "synthetic/chrome-mv3": undefined, "synthetic/edge-mv3": undefined } },
      /artifact digest differs/,
    ],
    [
      "a host that is already registered",
      { snapshot: () => ({ "/etc/x": ["org.signport.extensiontest.json abc"] }) },
      /already registers/,
    ],
  ])("is BLOCKED before launch on %s", async (_name, tweak, message) => {
    const w = world(tweak);
    const { exitCode, evidence } = await run(w.deps);
    expect([exitCode, evidence.status, evidence.executed]).toEqual([EXIT.BLOCKED, STATUS.BLOCKED, false]);
    expect(evidence.reasons.join()).toMatch(message);
    expect(w.launches).toHaveLength(0);
    expect(w.created).toHaveLength(0);
    expect(evidence.counts.passed).toBe(0);
  });
});

describe("a complete run", () => {
  it("launches with the sandbox, a minimal environment and the verified browser, and records the evidence", async () => {
    const w = world();
    const { exitCode, evidence } = await run(w.deps);
    expect(evidence.reasons).toEqual([]);
    expect([exitCode, evidence.status, evidence.executed]).toEqual([EXIT.PASSED, STATUS.PASSED, true]);
    expect(w.launches.length).toBe(6); // two isolation profiles, then per target one profile and one for timeout
    for (const launch of w.launches) {
      expect(launch.sandbox).toBe(true);
      expect(launch.executablePath).toBe("/tree/chrome-linux64/chrome");
      expect(Object.keys(launch.env).sort()).toEqual(["HOME", "PATH", "TMPDIR"]);
      expect(launch.env.HOME).toMatch(new RegExp(`^/tmp/${WORK_PREFIX}`));
      expect(launch.profileDir.startsWith(launch.env.HOME)).toBe(true);
    }
    expect(evidence.launch.args).not.toContain("--no-sandbox");
    expect(evidence.launch.chromiumSandbox).toBe(true);
    expect(evidence.launch.sandbox).toBe(true);
    expect(new Set(w.launches.map((launch) => launch.profileDir)).size).toBe(6);
    expect(evidence.browser).toMatchObject({
      platform: "linux64",
      version: "156.0.8078.4",
      revision: "1248",
      archiveSha256: SHA("a"),
      treeDigest: SHA("b"),
      executable: "chrome-linux64/chrome",
    });
    expect(evidence.artifacts.before).toEqual(evidence.artifacts.after);
    expect(evidence.artifacts.labels.chrome).toBe("Chrome-targeted synthetic artifact executed in Chrome for Testing");
    expect(evidence.artifacts.labels.edge).toBe("Edge-targeted synthetic artifact executed in Chrome for Testing");
    expect(
      evidence.scenarios.every(
        (scenario) =>
          /^(Chrome|Edge)-targeted synthetic artifact executed in Chrome for Testing$/.test(scenario.label ?? "") ||
          scenario.group === undefined,
      ),
    ).toBe(true);
    expect(evidence.counts).toEqual({ passed: 2 * SCENARIOS_PER_TARGET, failed: 0, skipped: 0, blocked: 0 });
    expect(evidence.isolation).toMatchObject({
      status: "passed",
      separateDirectories: true,
      registeredTraceUnchangedByOtherProfile: true,
    });
    expect(evidence.registrationsUnchanged).toBe(true);
    expect(evidence.cleanup.ok).toBe(true);
    expect(w.removed.sort()).toEqual(w.created.sort());
    expect(w.closed.length).toBe(6);
  });
  it("reports a version that is not the pinned one as a failure and cleans up", async () => {
    const w = world({ version: "157.0.0.0" });
    const { exitCode, evidence } = await run(w.deps);
    expect([exitCode, evidence.status]).toEqual([EXIT.FAILED, STATUS.FAILED]);
    expect(evidence.reasons.join()).toMatch(/browser reports 157/);
    expect(w.removed.sort()).toEqual(w.created.sort());
    expect(evidence.counts.blocked).toBe(2 * SCENARIOS_PER_TARGET);
  });
});

describe("external observation points and the smoke scope", () => {
  it("calls the observation hook at the two points, in order, before any scenario is recorded", async () => {
    const w = world();
    const phases = [];
    const { evidence, exitCode } = await run({
      ...w.deps,
      observe: async (phase) => phases.push([phase, w.launches.length]),
    });
    expect(exitCode).toBe(EXIT.PASSED);
    expect(phases.map(([phase]) => phase)).toEqual(["browser-up", "host-live"]);
    expect(phases[0][1]).toBe(1); // after the first launch, before the second profile exists
    expect(phases[1][1]).toBe(4); // the silent-host scenario of the first target: its profile is the fourth launch
    expect(evidence.counts.passed).toBe(2 * SCENARIOS_PER_TARGET);
  });
  it("stops the run, launching nothing further, when the observation refuses", async () => {
    const w = world();
    const { evidence, exitCode } = await run({
      ...w.deps,
      observe: async () => {
        throw new Error("the external observation refused the run at browser-up");
      },
    });
    expect([exitCode, evidence.status]).toEqual([EXIT.FAILED, STATUS.FAILED]);
    expect(evidence.reasons.join()).toMatch(/refused the run at browser-up/);
    expect(evidence.scenarios).toEqual([]);
    expect(w.launches.length).toBe(1);
    expect(w.removed.sort()).toEqual(w.created.sort());
  });
  it("the smoke scope runs the two isolation launches and one held silent host, counts the rest as blocked, and is not a full pass", async () => {
    const w = world();
    const { evidence, exitCode } = await run({ ...w.deps, scope: "smoke" });
    expect([exitCode, evidence.status, evidence.scope]).toEqual([EXIT.PASSED, STATUS.PASSED, "smoke"]);
    expect(w.launches.length).toBe(3);
    expect(evidence.scenarios.map((scenario) => scenario.id)).toEqual([
      "smoke: registered profile",
      "smoke: unregistered profile",
      "smoke: silent host held for observation",
    ]);
    expect(evidence.counts.passed).toBe(3);
    expect(evidence.counts.blocked).toBe(2 * SCENARIOS_PER_TARGET - 3);
    expect(evidence.isolation.status).toBe("passed");
  });
  it("the full scope is the default and records no scope", async () => {
    const w = world();
    const { evidence } = await run(w.deps);
    expect(evidence.scope).toBeUndefined();
  });
});

describe("failure handling and cleanup", () => {
  it("cleans up after a failed launch", async () => {
    const w = world({
      launch: async () => {
        throw new Error("no display");
      },
    });
    const { exitCode, evidence } = await run(w.deps);
    expect([exitCode, evidence.status]).toEqual([EXIT.FAILED, STATUS.FAILED]);
    expect(w.created).toHaveLength(1);
    expect(w.removed).toEqual(w.created);
    expect(evidence.cleanup.ok).toBe(true);
  });
  it("closes the first browser and removes both directories when the second launch fails", async () => {
    const w = world({
      launch: async (n) => {
        if (n === 2) throw new Error("partial");
      },
    });
    const { exitCode } = await run(w.deps);
    expect(exitCode).toBe(EXIT.FAILED);
    expect(w.closed).toEqual([1]);
    expect(w.removed.sort()).toEqual(w.created.sort());
    expect(w.created).toHaveLength(2);
  });
  it("cleans up after a failure once the browser is running (crash)", async () => {
    const w = world({
      popup: async (id) => {
        if (id.includes("disconnect")) throw new Error("Target closed");
      },
    });
    const { exitCode, evidence } = await run(w.deps);
    expect(exitCode).toBe(EXIT.FAILED);
    expect(evidence.reasons.join()).toMatch(/Target closed/);
    expect(w.removed.sort()).toEqual(w.created.sort());
    expect(w.closed.length).toBe(w.launches.length);
  });
  it("fails the run on an assertion failure and still verifies and cleans up", async () => {
    const w = world({
      texts: (id, texts) => (id.includes("origin refused") ? { ...texts, error: "HOST_MISSING: x" } : texts),
    });
    const { exitCode, evidence } = await run(w.deps);
    expect([exitCode, evidence.status]).toEqual([EXIT.FAILED, STATUS.FAILED]);
    expect(evidence.counts.failed).toBe(2);
    expect(evidence.scenarios.find((scenario) => scenario.status === "failed").failures[0]).toMatch(/#error/);
    expect(w.removed.sort()).toEqual(w.created.sort());
  });
  it("fails on a retried request (native host failure)", async () => {
    const w = world({
      trace: (id) =>
        id.includes("disconnect")
          ? [
              { process: 1, action: "getVersion", requestId: UUID(1) },
              { process: 1, action: "getVersion", requestId: UUID(1) },
            ]
          : world().deps.fs.readTrace({}, id),
    });
    const { evidence } = await run(w.deps);
    expect(evidence.scenarios.some((scenario) => scenario.failures.some((failure) => /reused/.test(failure)))).toBe(
      true,
    );
  });
  it("fails when data fields that must stay empty are not empty", async () => {
    const empty = PLAN.scenarios.find((scenario) => scenario.empty.length > 0);
    const w = world({ texts: (id, texts) => (id.endsWith(empty.id) ? { ...texts, application: "leaked" } : texts) });
    const { evidence } = await run(w.deps);
    expect(
      evidence.scenarios.some((scenario) =>
        scenario.failures.some((failure) => /not empty|#application/.test(failure)),
      ),
    ).toBe(true);
  });
  it("fails the isolation experiment when the other profile reaches the registered host", async () => {
    const w = world({ leak: true });
    const { exitCode, evidence } = await run(w.deps);
    expect([exitCode, evidence.isolation.status]).toEqual([EXIT.FAILED, "failed"]);
    expect(evidence.scenarios).toHaveLength(0);
    expect(evidence.counts.blocked).toBe(2 * SCENARIOS_PER_TARGET);
    expect(w.removed.sort()).toEqual(w.created.sort());
  });
  it("fails when an artifact changed during the run", async () => {
    const w = world({
      digest: (files, call) => (call > 2 ? "changed" : files.get("x").toString().includes("chrome") ? "d1" : "d2"),
    });
    const { exitCode, evidence } = await run(w.deps);
    expect(exitCode).toBe(EXIT.FAILED);
    expect(evidence.reasons.join()).toMatch(/artifact changed during the run/);
  });
  it("fails when a registration outside the temporary profiles changed", async () => {
    const w = world({ snapshot: (call) => (call === 1 ? { "/etc/x": ["a "] } : { "/etc/x": ["a ", "b "] }) });
    const { exitCode, evidence } = await run(w.deps);
    expect([exitCode, evidence.registrationsUnchanged]).toEqual([EXIT.FAILED, false]);
  });
  it("reports a directory it could not remove, instead of claiming success", async () => {
    const w = world({ rmFails: true });
    const { exitCode, evidence } = await run(w.deps);
    expect(exitCode).toBe(EXIT.FAILED);
    expect(evidence.cleanup.ok).toBe(false);
    expect(evidence.cleanup.results.some((result) => !result.ok && /busy/.test(result.error))).toBe(true);
  });
});

describe("interruption", () => {
  it.each([
    ["SIGINT", EXIT.SIGINT],
    ["SIGTERM", EXIT.SIGTERM],
  ])("releases everything on %s and counts what did not run", async (signal, code) => {
    const w = world({
      popup: async (id, proc) => {
        if (id.includes("disconnect")) {
          proc.emit(signal);
          await new Promise(() => {});
        }
      },
    });
    const { exitCode, evidence } = await run(w.deps);
    expect([exitCode, evidence.status]).toEqual([code, STATUS.FAILED]);
    expect(evidence.reasons.join()).toMatch(new RegExp(`interrupted by ${signal}`));
    expect(w.removed.sort()).toEqual(w.created.sort());
    expect(w.closed.length).toBe(w.launches.length);
    expect(evidence.counts.skipped).toBeGreaterThan(0);
    expect(w.proc.listenerCount("SIGINT") + w.proc.listenerCount("SIGTERM")).toBe(0);
    expect(evidence.cleanup.ok).toBe(true);
  });
});

describe("partial browser configuration (F5)", () => {
  it.each([
    ["only the browser path", { SIGNPORT_BROWSER_PATH: "/tree/chrome", SIGNPORT_BROWSER_DIR: undefined }],
    ["only the browser directory", { SIGNPORT_BROWSER_PATH: undefined, SIGNPORT_BROWSER_DIR: "/tree" }],
    [
      "only the archive",
      { SIGNPORT_BROWSER_PATH: undefined, SIGNPORT_BROWSER_DIR: undefined, SIGNPORT_BROWSER_ARCHIVE: "/a.zip" },
    ],
    ["an empty path", { SIGNPORT_BROWSER_PATH: "", SIGNPORT_BROWSER_DIR: "/tree" }],
    ["an empty directory", { SIGNPORT_BROWSER_PATH: "/tree/chrome", SIGNPORT_BROWSER_DIR: "" }],
  ])("is BLOCKED, not an intentional skip, with %s", async (_name, env) => {
    const w = world({ env });
    const { exitCode, evidence } = await run(w.deps);
    expect([exitCode, evidence.status, evidence.executed]).toEqual([EXIT.BLOCKED, STATUS.BLOCKED, false]);
    expect(evidence.reasons.join()).toMatch(/was requested/);
    expect(evidence.counts.blocked).toBe(2 * SCENARIOS_PER_TARGET);
    expect(evidence.counts.skipped).toBe(0);
    expect(w.launches).toHaveLength(0);
  });
  it("is NOT RUN only with no browser configuration at all, and the headed switch alone does not request one", async () => {
    const w = world({
      env: { SIGNPORT_BROWSER_PATH: undefined, SIGNPORT_BROWSER_DIR: undefined, SIGNPORT_BROWSER_HEADED: "1" },
    });
    const { exitCode, evidence } = await run(w.deps);
    expect([exitCode, evidence.status]).toEqual([EXIT.NOT_RUN, STATUS.NOT_RUN]);
  });
  it("keeps a missing approved identity BLOCKED when a full configuration is supplied", async () => {
    const { exitCode } = await run(world({ approved: [] }).deps);
    expect(exitCode).toBe(EXIT.BLOCKED);
  });
});

describe("scenario isolation (F1)", () => {
  it("runs the timeout scenario last, alone, in its own profile, and nothing inherits its state", async () => {
    const w = world();
    const { exitCode, evidence } = await run(w.deps);
    expect(evidence.reasons).toEqual([]);
    expect(exitCode).toBe(EXIT.PASSED);
    for (const target of ["chrome", "edge"]) {
      const ids = evidence.scenarios.filter((scenario) => scenario.target === target).map((scenario) => scenario.id);
      expect(ids.at(-1)).toBe(`${target}: timeout`);
      expect(ids).toHaveLength(SCENARIOS_PER_TARGET);
    }
    // 2 isolation + per target 1 main + 1 timeout profile, each with its own directory and its own close.
    expect(w.launches).toHaveLength(6);
    expect(new Set(w.launches.map((launch) => launch.profileDir)).size).toBe(6);
  });
  it("the fake worker really refuses a diagnostic after a timeout in the same session (so the order matters)", async () => {
    const w = world();
    const session = await w.deps.driver.launch({ profileDir: "/p", extensionDir: "/e", executablePath: "/x", env: {} });
    await session.runPopup({ scenarioId: "chrome: timeout" });
    const next = await session.runPopup({ scenarioId: "chrome: disconnect" });
    expect(next.texts.error).toMatch(/^RATE_LIMITED/);
    const fresh = await w.deps.driver.launch({ profileDir: "/q", extensionDir: "/e", executablePath: "/x", env: {} });
    expect((await fresh.runPopup({ scenarioId: "chrome: disconnect" })).texts.error).toMatch(/^NATIVE_DISCONNECTED/);
  });
});

describe("partial launch and interruption (F3)", () => {
  it("closes a browser that finishes starting after the run was interrupted, before removing its directory", async () => {
    const w = world({
      launch: async (n, _options) => {
        if (n === 1) {
          w.proc.emit("SIGINT");
          await new Promise((resolve) => setTimeout(resolve, 60));
        }
      },
    });
    const { exitCode, evidence } = await run(w.deps);
    expect(exitCode).toBe(EXIT.SIGINT);
    expect(evidence.cleanup.ok).toBe(true);
    expect(w.closed).toEqual([1]);
    const close = w.events.indexOf("close-1");
    const remove = w.events.findIndex((event) => event.startsWith("remove-"));
    expect(close).toBeGreaterThanOrEqual(0);
    expect(close).toBeLessThan(remove);
  });
  it("reports, and still closes later, a browser that does not finish starting within the shutdown bound", async () => {
    const w = world({
      launch: async (n) => {
        if (n === 1) {
          w.proc.emit("SIGTERM");
          await new Promise((resolve) => setTimeout(resolve, 400)); // longer than shutdownMs (200)
        }
      },
    });
    const { exitCode, evidence } = await run(w.deps);
    expect(exitCode).toBe(EXIT.SIGTERM);
    expect(evidence.cleanup.ok).toBe(false);
    expect(evidence.cleanup.results.some((result) => !result.ok && /^close /.test(result.label))).toBe(true);
    await new Promise((resolve) => setTimeout(resolve, 300));
    expect(w.closed).toEqual([1]); // it was not abandoned: it is closed once it finishes starting
  });
  it("creates nothing further once interrupted", async () => {
    const w = world({
      popup: async (id, proc) => {
        if (id.includes("isolation: registered")) proc.emit("SIGINT");
      },
    });
    const { exitCode } = await run(w.deps);
    expect(exitCode).toBe(EXIT.SIGINT);
    expect(w.launches.length).toBeLessThanOrEqual(2);
    expect(w.removed.sort()).toEqual(w.created.sort());
  });
  it("starts no browser when the interruption arrives while the profile is being prepared", async () => {
    const w = world();
    const original = w.deps.fs.writeHostWrapper;
    w.deps.fs.writeHostWrapper = async (space) => {
      w.proc.emit("SIGINT");
      return original(space);
    };
    const { exitCode } = await run(w.deps);
    expect(exitCode).toBe(EXIT.SIGINT);
    expect(w.launches).toHaveLength(0);
    expect(w.removed.sort()).toEqual(w.created.sort());
  });
  it("creates no further directory once the interruption arrived during an earlier launch", async () => {
    const w = world({
      launch: async (n) => {
        if (n === 1) w.proc.emit("SIGINT");
      },
    });
    const { exitCode } = await run(w.deps);
    expect(exitCode).toBe(EXIT.SIGINT);
    expect(w.created).toHaveLength(1);
    expect(w.launches).toHaveLength(1);
    expect(w.removed.sort()).toEqual(w.created.sort());
  });
  it("closes the browser when its version cannot be read", async () => {
    const w = world();
    const original = w.deps.driver.launch;
    w.deps.driver.launch = async (options) => {
      const session = await original(options);
      session.version = async () => {
        throw new Error("no version");
      };
      return session;
    };
    const { exitCode, evidence } = await run(w.deps);
    expect(exitCode).toBe(EXIT.FAILED);
    expect(evidence.reasons.join()).toMatch(/no version/);
    expect(w.closed).toEqual([1]);
    expect(w.removed.sort()).toEqual(w.created.sort());
  });
});

describe("browser tree after the run (F7)", () => {
  it("is verified again, and a change invalidates the evidence", async () => {
    const w = world({ treeAfter: ["extracted tree digest differs from the approved digest"] });
    const { exitCode, evidence } = await run(w.deps);
    expect([exitCode, evidence.status]).toEqual([EXIT.FAILED, STATUS.FAILED]);
    expect(evidence.browser.treeVerifiedAfterRun).toBe(false);
    expect(evidence.invalidated).toBe(true);
    expect(evidence.reasons.join()).toMatch(/browser tree changed during the run/);
  });
  it("records a clean second verification", async () => {
    const { evidence } = await run(world().deps);
    expect(evidence.browser.treeVerifiedAfterRun).toBe(true);
    expect(evidence.invalidated).toBeUndefined();
  });
});

describe("the request schema of every host request (F6)", () => {
  it("fails a scenario whose trace shows an invalid request from the extension", async () => {
    const { exitCode, evidence } = await run(world({ invalidRequests: true }).deps);
    expect(exitCode).toBe(EXIT.FAILED);
    // The very first scenario is the isolation experiment, and it already rejects the invalid request.
    expect(evidence.isolation.status).toBe("failed");
    expect(evidence.isolation.registeredProfile.failures.join()).toMatch(/request schema/);
  });
});

describe("cleanup manager", () => {
  it("runs each disposer once, newest first, and is idempotent", async () => {
    const order = [];
    const cleanup = createCleanup(100);
    cleanup.add("first", () => order.push("first"));
    cleanup.add("second", () => order.push("second"));
    const a = await cleanup.run();
    const b = await cleanup.run();
    expect(order).toEqual(["second", "first"]);
    expect(b).toBe(a);
  });
  it("reports a failing or hanging disposer and still runs the rest", async () => {
    const cleanup = createCleanup(30);
    let ran = false;
    cleanup.add("last", () => {
      ran = true;
    });
    cleanup.add("hangs", () => new Promise(() => {}));
    cleanup.add("throws", () => {
      throw new Error("broken");
    });
    const results = await cleanup.run();
    expect(ran).toBe(true);
    expect(results.map((result) => [result.label, result.ok])).toEqual([
      ["throws", false],
      ["hangs", false],
      ["last", true],
    ]);
    expect(results[1].error).toBe("timed out");
  });
  it("releases a registration added after the run was released", async () => {
    const cleanup = createCleanup(30);
    await cleanup.run();
    let released = false;
    cleanup.add("late", () => {
      released = true;
    });
    await new Promise((resolve) => setTimeout(resolve, 5));
    expect(released).toBe(true);
  });
});

describe("ownership of directories", () => {
  const temporary = "/tmp";
  it.each([
    [`/tmp/${WORK_PREFIX}abc`, true],
    ["/tmp/other", false],
    ["/tmp", false],
    ["/", false],
    [`/tmp/${WORK_PREFIX}abc/profile`, false],
    [`/tmp/../etc/${WORK_PREFIX}x`, false],
    [`/home/user/${WORK_PREFIX}abc`, false],
  ])("%s -> %s", (path, owned) => {
    expect(isOwnedDirectory(path, temporary)).toBe(owned);
  });
});

describe("trace and text checks", () => {
  const line = (process, action, n) => ({ process, action, requestId: UUID(n), valid: true });
  it("groups requests by process", () => {
    expect(groupTrace([line(2, "getVersion", 3), line(1, "getVersion", 1), line(2, "getCapabilities", 4)])).toEqual([
      ["getVersion"],
      ["getVersion", "getCapabilities"],
    ]);
  });
  it.each([
    ["an unexpected sequence", [line(1, "getVersion", 1), line(1, "getVersion", 2)], [["getVersion"]]],
    ["a repeated request id", [line(1, "getVersion", 1), line(2, "getVersion", 1)], [["getVersion"], ["getVersion"]]],
    ["a request id that is not a UUID", [{ process: 1, action: "getVersion", requestId: "x" }], [["getVersion"]]],
    ["an excluded operation", [line(1, "signHash", 1)], [["signHash"]]],
    [
      "a request that did not pass the request schema",
      [{ ...line(1, "getVersion", 1), valid: false }],
      [["getVersion"]],
    ],
    [
      "a request without a validity record",
      [{ process: 1, action: "getVersion", requestId: UUID(1) }],
      [["getVersion"]],
    ],
  ])("rejects %s", (_name, lines, expected) => {
    expect(checkTrace(lines, expected).length).toBeGreaterThan(0);
  });
  it("accepts the specified flow", () => {
    expect(
      checkTrace(
        [line(1, "getVersion", 1), line(2, "getVersion", 2), line(2, "getCapabilities", 3)],
        [["getVersion"], ["getVersion", "getCapabilities"]],
      ),
    ).toEqual([]);
  });
  it("compares texts by pattern and names the field", () => {
    expect(checkTexts({ status: "Connected" }, { status: "^Connected$", error: "^—$" })).toEqual([
      "#error is null, expected ^—$",
    ]);
  });
});

describe("approved browser identity", () => {
  const dirs = [];
  afterEach(() => {
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });
  const tree = () => {
    const dir = mkdtempSync(join(tmpdir(), "signport-identity-test-"));
    dirs.push(dir);
    mkdirSync(join(dir, "app/lib"), { recursive: true });
    writeFileSync(join(dir, "app/chrome"), "binary");
    chmodSync(join(dir, "app/chrome"), 0o755);
    writeFileSync(join(dir, "app/lib/a.so"), "library");
    return dir;
  };
  const entry = (digest) => ({ ...ENTRY, executable: "app/chrome", treeDigest: digest });
  it("digests the whole tree and changes when a supporting library changes by one byte", async () => {
    const dir = tree();
    const before = await realIdentity.hashTree(dir);
    writeFileSync(join(dir, "app/lib/a.so"), "libraryX");
    const after = await realIdentity.hashTree(dir);
    expect(after.digest).not.toBe(before.digest);
    expect((await realIdentity.verifyTree(dir, join(dir, "app/chrome"), entry(before.digest))).failures).not.toEqual(
      [],
    );
  });
  it("accepts a tree that matches, and refuses another executable path or a non-executable file", async () => {
    const dir = tree();
    const { digest } = await realIdentity.hashTree(dir);
    expect((await realIdentity.verifyTree(dir, join(dir, "app/chrome"), entry(digest))).failures).toEqual([]);
    expect((await realIdentity.verifyTree(dir, join(dir, "app/lib/a.so"), entry(digest))).failures.join()).toMatch(
      /approved path/,
    );
    expect(
      (
        await realIdentity.verifyTree(dir, join(dir, "app/chrome"), { ...entry(digest), executable: "app/lib/a.so" })
      ).failures.join(),
    ).toMatch(/not an executable/);
  });
  it("refuses a symbolic link in the tree", async () => {
    const dir = tree();
    symlinkSync("/etc/hosts", join(dir, "app/link"));
    const result = await realIdentity.verifyTree(dir, join(dir, "app/chrome"), entry(SHA("c")));
    expect(result.failures.join()).toMatch(/not a regular file/);
  });
  it("compares the archive by size and SHA-256 before extraction", async () => {
    const good = await realIdentity.verifyArchive("x", ENTRY, async () => ({ sha256: SHA("a"), bytes: 5 }));
    expect(good.failures).toEqual([]);
    const bad = await realIdentity.verifyArchive("x", ENTRY, async () => ({ sha256: SHA("d"), bytes: 6 }));
    expect(bad.failures).toHaveLength(2);
  });
  it("ships with exactly the one accepted Linux identity and no other platform", async () => {
    const list = await realIdentity.loadApproved(new URL("../browser/approved-browser.json", import.meta.url));
    expect(list).toHaveLength(1);
    expect(list[0]).toMatchObject({
      platform: "linux64",
      version: "156.0.8078.4",
      revision: "1248",
      archiveSha256: "43fd31766c7533a02dda2ded5ad50c2f861cd5400be7509c0abad71129f79d79",
      treeDigest: "802495a348194f4f20253153737c702171749ebbd94f01b1b5e7f858fc44bafb",
      executable: "chrome-linux64/chrome",
    });
    expect(
      realIdentity.selectApproved(list, { platform: "mac-arm64", version: "156.0.8078.4", revision: "1248" }).entry,
    ).toBeUndefined();
  });
});

describe("the P3-D3 suites in the campaign accounting", () => {
  /** A D3 runner that records `auto` passing scenarios per target, and `granted` more when the grant was observed. */
  const d3 = ({ auto = 3, granted = 2, observed = "granted", skip = 0, throws = false } = {}) => ({
    auto,
    granted,
    humanRequired: [{ property: "native prompt", status: "not executed: needs a person in a branded browser" }],
    suiteCounts: (scenarios) => ({ seen: scenarios.length }),
    async run(ctx) {
      if (throws) throw new Error("driver exploded");
      ctx.evidence.grant = observed;
      ctx.evidence.unavailable = [];
      const entry = (n, suite, tier) => ({
        id: `${ctx.target}: d3 ${n}`,
        group: `d3-${suite}`,
        suite,
        tier,
        target: ctx.target,
      });
      for (let n = 0; n < auto - skip; n += 1) ctx.record(entry(n, "onboarding", "auto"), []);
      for (let n = 0; n < granted; n += 1) {
        if (observed === "granted") ctx.record(entry(`g${n}`, "revocation", "granted"), []);
        else
          ctx.evidence.unavailable.push({ id: `${ctx.target}: d3 g${n}`, suite: "revocation", reason: "not granted" });
      }
    },
  });
  const D1 = 2 * SCENARIOS_PER_TARGET;

  it("counts the auto and the granted scenarios as planned when the grant was observed, and lists the human tier", async () => {
    const w = world();
    const { exitCode, evidence } = await run({ ...w.deps, d3: d3() });
    expect(evidence.reasons).toEqual([]);
    expect(exitCode).toBe(EXIT.PASSED);
    expect(evidence.counts).toEqual({ passed: D1 + 2 * (3 + 2), failed: 0, skipped: 0, blocked: 0 });
    expect(evidence.d3.plan).toEqual({ auto: 3, granted: 2, humanRequired: 1 });
    expect(evidence.d3.targets.chrome.grant).toBe("granted");
    expect(evidence.d3.humanRequired[0].status).toMatch(/^not executed/);
    expect(evidence.suites).toEqual({ seen: D1 + 10 });
  });
  it("in the limited mode plans only the executed scenarios, needs no grant, and still fails when one is missing", async () => {
    const limited = (n) => ({
      ...d3({ auto: 3, granted: 0, observed: "not-attempted", skip: n }),
      mode: "limited",
      executed: 3,
      deferred: 2,
    });
    const w = world();
    const ok = await run({ ...w.deps, d3: limited(0) });
    expect(ok.evidence.reasons).toEqual([]);
    expect([ok.exitCode, ok.evidence.d3.mode, ok.evidence.d3.readiness]).toEqual([
      EXIT.PASSED,
      "limited",
      "PENDING_HUMAN",
    ]);
    expect(ok.evidence.d3.plan).toEqual({ mode: "limited", executed: 3, deferred: 2, humanRequired: 1 });
    const short = await run({ ...world().deps, d3: limited(1) });
    expect([short.exitCode, short.evidence.status]).toEqual([EXIT.FAILED, STATUS.FAILED]);
    expect(short.evidence.reasons.join()).toMatch(/incomplete: 2 planned scenarios were not recorded/);
  });
  it("the smoke scope (isolation only) is not an incomplete D3 campaign and runs no D3 suite", async () => {
    const w = world();
    const { exitCode, evidence } = await run({ ...w.deps, scope: "smoke", d3: d3({ observed: "refused" }) });
    expect([exitCode, evidence.status, evidence.scope]).toEqual([EXIT.PASSED, STATUS.PASSED, "smoke"]);
    expect(evidence.reasons).toEqual([]);
    expect(evidence.counts.passed).toBe(3);
  });
  it("does not plan, and never counts, the granted scenarios a browser did not grant", async () => {
    const w = world();
    const { exitCode, evidence } = await run({ ...w.deps, d3: d3({ observed: "refused" }) });
    // Incomplete, so never PASSED: the harness's own status must not be the claim people quote.
    expect([exitCode, evidence.status]).toEqual([EXIT.FAILED, STATUS.FAILED]);
    expect(evidence.reasons.join()).toMatch(/incomplete: chrome-targeted artifact/);
    expect(evidence.counts).toEqual({ passed: D1 + 2 * 3, failed: 0, skipped: 0, blocked: 0 });
    expect(evidence.d3.targets.edge.unavailable).toHaveLength(2);
  });
  it("blocks an auto scenario that was planned and did not run: the campaign is not complete", async () => {
    const w = world();
    const { exitCode, evidence } = await run({ ...w.deps, d3: d3({ skip: 1 }) });
    expect([exitCode, evidence.status]).toEqual([EXIT.FAILED, STATUS.FAILED]);
    expect(evidence.reasons.join()).toMatch(/2 planned scenarios were not recorded/);
    expect(evidence.counts.blocked).toBe(2);
    expect(evidence.counts.passed).toBe(D1 + 2 * (2 + 2));
  });
  it("reports a failing D3 run as a failed campaign, with the reason, and still cleans up", async () => {
    const w = world();
    const { exitCode, evidence } = await run({ ...w.deps, d3: d3({ throws: true }) });
    expect([exitCode, evidence.status]).toEqual([EXIT.FAILED, STATUS.FAILED]);
    expect(evidence.reasons.join()).toMatch(/driver exploded/);
    expect(w.removed.sort()).toEqual(w.created.sort());
  });
  it("leaves the D1 accounting exactly as it was when no D3 runner is supplied", async () => {
    const w = world();
    const { evidence } = await run(w.deps);
    expect(evidence.d3).toBeUndefined();
    expect(evidence.suites).toBeUndefined();
    expect(evidence.counts).toEqual({ passed: D1, failed: 0, skipped: 0, blocked: 0 });
  });
});
