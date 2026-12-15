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

/** A world that behaves as a correct browser and host would; `tweak` changes one thing. */
function world(tweak = {}) {
  const created = [];
  const removed = [];
  const launches = [];
  const closed = [];
  const clock = { setTimeout, clearTimeout };
  const proc = new EventEmitter();
  let current = null;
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
      actions.map((action) => ({ process: index + 1, action, requestId: UUID(100 + ++n + created.length * 1000) })),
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
      verifyTree: async () => ({ digest: SHA("b"), fileCount: 3, failures: tweak.tree ?? [] }),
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
            current = scenarioId;
            const found = BASIC_IDS[key];
            const planned = PLAN.scenarios.find((scenario) => scenarioId.endsWith(scenario.id));
            let texts = found
              ? { status: found[0], error: found[1] }
              : planned
                ? Object.fromEntries(Object.entries(planned.texts).map(([k, v]) => [k, plain(v)]))
                : scenarioId.includes("unregistered")
                  ? { status: "Not available", error: "HOST_MISSING: x" }
                  : { status: "Connected", error: "—" };
            if (tweak.texts) texts = tweak.texts(scenarioId, texts);
            return { texts, errors: [] };
          },
          async close() {
            if (!closed.includes(id)) closed.push(id); // the real driver's close is idempotent too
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
    proc,
    get current() {
      return current;
    },
  };
}

describe("fails closed before any launch", () => {
  it("is NOT RUN, counting every scenario as skipped, when no browser is named", async () => {
    const w = world({ env: { SIGNPORT_BROWSER_PATH: "", SIGNPORT_BROWSER_DIR: "" } });
    const { exitCode, evidence } = await run(w.deps);
    expect([exitCode, evidence.status, evidence.executed]).toEqual([EXIT.NOT_RUN, STATUS.NOT_RUN, false]);
    expect(evidence.counts).toEqual({ passed: 0, failed: 0, skipped: 2 * (5 + PLAN.scenarios.length), blocked: 0 });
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
    expect(w.launches.length).toBe(4); // two isolation profiles, then one per target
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
    expect(new Set(w.launches.map((launch) => launch.profileDir)).size).toBe(4);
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
    expect(evidence.counts).toEqual({ passed: 2 * (5 + PLAN.scenarios.length), failed: 0, skipped: 0, blocked: 0 });
    expect(evidence.isolation).toMatchObject({
      status: "passed",
      separateDirectories: true,
      registeredTraceUnchangedByOtherProfile: true,
    });
    expect(evidence.registrationsUnchanged).toBe(true);
    expect(evidence.cleanup.ok).toBe(true);
    expect(w.removed.sort()).toEqual(w.created.sort());
    expect(w.closed.length).toBe(4);
  });
  it("reports a version that is not the pinned one as a failure and cleans up", async () => {
    const w = world({ version: "157.0.0.0" });
    const { exitCode, evidence } = await run(w.deps);
    expect([exitCode, evidence.status]).toEqual([EXIT.FAILED, STATUS.FAILED]);
    expect(evidence.reasons.join()).toMatch(/browser reports 157/);
    expect(w.removed.sort()).toEqual(w.created.sort());
    expect(evidence.counts.blocked).toBe(2 * (5 + PLAN.scenarios.length));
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
    expect(evidence.counts.blocked).toBe(2 * (5 + PLAN.scenarios.length));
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
  const line = (process, action, n) => ({ process, action, requestId: UUID(n) });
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
  it("ships with no approved identity: nothing may run until the maintainer adds one", async () => {
    const list = await realIdentity.loadApproved(new URL("../browser/approved-browser.json", import.meta.url));
    expect(list).toEqual([]);
  });
});
