// SPDX-License-Identifier: GPL-3.0-or-later
// The bounded, identity-bound access to the candidate's service worker, and the isolation of operations that never answer.
// The workers here are FAKES: they prove the orchestration (which worker is used, what is bounded, what is recorded, what can
// never turn into a pass). That a real browser restarts a real extension worker as these fakes do is established separately,
// in a stock browser, by tests/browser/worker-lifecycle-check.mjs, and for SignPort's own extension only by the Windows
// diagnostic.
import { afterEach, describe, expect, it } from "vitest";
import {
  createBudget,
  createOps,
  createProgress,
  createScope,
  InfrastructureFailure,
  InfrastructureTimeout,
  LIMITS,
  limitFor,
  wrapKit,
} from "../browser/bounded.mjs";
import { runD3 } from "../browser/d3-run.mjs";
import { allow, connect, SITE } from "../browser/d3-scenarios.mjs";
import { candidateMatcher, createWorkerAccess } from "../browser/d3-worker.mjs";

const ID = "a".repeat(32);
const OTHER_ID = "b".repeat(32);
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

afterEach(() => {
  globalThis.chrome = undefined;
  globalThis.__d3Epoch = undefined;
});

/** A service worker whose evaluation runs `fn` in a fake extension context; a dormant one answers only once started. */
function fakeWorker(url, { id = ID, name = "SignPort", version = "1.0.0", dormant = false } = {}) {
  const pending = [];
  const worker = {
    url: () => url,
    dormant,
    calls: 0,
    chromeFor: () => ({
      runtime: { id, getManifest: () => ({ name, version }) },
    }),
    run(fn, arg) {
      globalThis.chrome = worker.chromeFor();
      return fn(arg);
    },
    evaluate(fn, arg) {
      worker.calls += 1;
      if (worker.dormant) return new Promise((resolve) => pending.push(() => resolve(worker.run(fn, arg))));
      return Promise.resolve(worker.run(fn, arg));
    },
    stop() {
      worker.dormant = true;
    },
    start() {
      worker.dormant = false;
      globalThis.__d3Epoch = undefined; // a new execution context
      for (const release of pending.splice(0)) release();
    },
  };
  return worker;
}

const fakeContext = (workers) => ({ serviceWorkers: () => workers });
const ops = () => createOps();
const runWith = (o) => (name, ms, fn) => o.run(name, ms, fn);
const CANDIDATE_URL = `chrome-extension://${ID}/background.js`;
const BUILTIN_URL = `chrome-extension://${OTHER_ID}/thunk.js`;

function access(workers, extra = {}) {
  const o = ops();
  return {
    o,
    access: createWorkerAccess({
      context: fakeContext(workers),
      extensionId: ID,
      scriptPath: "background.js",
      expect: { name: "SignPort", version: "1.0.0" },
      readState: async () => ({ origins: ["x"], approvals: 1, scripts: 1 }),
      wake: async () => {},
      run: runWith(o),
      sleep: (ms) => sleep(Math.min(ms, 5)),
      limits: { first: 30, report: 80, stop: 80, restart: 80 },
      ...extra,
    }),
  };
}

describe("the worker is the candidate's, never the first one", () => {
  it("matches the verified extension origin and its worker script exactly", () => {
    const mine = candidateMatcher({ extensionId: ID, scriptPath: "background.js" });
    expect(mine(CANDIDATE_URL)).toBe(true);
    expect(mine(BUILTIN_URL)).toBe(false);
    expect(mine(`chrome-extension://${ID}/other.js`)).toBe(false);
    expect(mine(`chrome-extension://${ID}x/background.js`)).toBe(false);
    expect(mine(`https://${ID}/background.js`)).toBe(false);
    expect(mine("not a url")).toBe(false);
    expect(candidateMatcher({ extensionId: ID })(`chrome-extension://${ID}/anything.js`)).toBe(true);
  });

  it("uses the candidate when a built-in worker is listed first", async () => {
    const builtin = fakeWorker(BUILTIN_URL, { id: OTHER_ID, name: "Hangouts" });
    const candidate = fakeWorker(CANDIDATE_URL);
    const { access: a } = access([builtin, candidate]);
    expect(await a.evaluate(() => chrome.runtime.id)).toBe(ID);
    expect(builtin.calls).toBe(0);
  });

  it("never borrows another extension's worker: with none of its own it fails, with diagnostics", async () => {
    const builtin = fakeWorker(BUILTIN_URL, { id: OTHER_ID });
    let woken = 0;
    const { access: a } = access([builtin], {
      wake: async () => {
        woken += 1;
      },
    });
    const error = await a.ensure(40).catch((e) => e);
    expect(error).toBeInstanceOf(InfrastructureFailure);
    expect(error.diagnostics.workers).toEqual([{ candidate: false, url: BUILTIN_URL }]);
    expect(woken).toBe(1);
    expect(builtin.calls).toBe(0);
  });

  it("refuses a worker at the candidate's URL that is not the candidate (runtime id or manifest differ)", async () => {
    const impostor = fakeWorker(CANDIDATE_URL, { id: OTHER_ID });
    const wrongVersion = fakeWorker(CANDIDATE_URL, { version: "9.9.9" });
    for (const worker of [impostor, wrongVersion]) {
      const { access: a } = access([worker]);
      await expect(a.evaluate(() => 1)).rejects.toBeInstanceOf(InfrastructureFailure);
    }
  });

  it("does not take any 'serviceworker' event as proof of the candidate (only a matching worker counts)", async () => {
    const builtin = fakeWorker(BUILTIN_URL, { id: OTHER_ID });
    const list = [builtin];
    // The wake starts ANOTHER extension's worker first: it must not satisfy the lookup. Then the candidate appears.
    const { access: a } = access(list, {
      wake: async () => {
        list.push(fakeWorker(`chrome-extension://${"c".repeat(32)}/service_worker.js`, { id: "c".repeat(32) }));
        setTimeout(() => list.push(fakeWorker(CANDIDATE_URL)), 10);
      },
    });
    expect((await a.ensure(500)).url()).toBe(CANDIDATE_URL);
  });
});

describe("a dormant or stale worker never leaves an evaluation pending", () => {
  it("cuts a dormant worker's evaluation off with an infrastructure timeout naming the operation", async () => {
    const worker = fakeWorker(CANDIDATE_URL);
    const o = ops();
    const a = createWorkerAccess({
      context: fakeContext([worker]),
      extensionId: ID,
      wake: async () => {},
      run: runWith(o),
      sleep: () => sleep(1),
    });
    await a.verifyIdentity();
    worker.stop();
    const error = await o.run("probe", 30, () => worker.evaluate(() => 1)).catch((e) => e);
    expect(error).toBeInstanceOf(InfrastructureTimeout);
    expect(error.operation).toBe("probe");
    expect(error.elapsedMs).toBeGreaterThanOrEqual(25);
    expect(o.orphans).toHaveLength(1);
  });

  it("wakes a dormant worker and repeats the read on a fresh lookup", async () => {
    const worker = fakeWorker(CANDIDATE_URL);
    let wakes = 0;
    const { access: a } = access([worker], {
      wake: async () => {
        wakes += 1;
        worker.start();
      },
    });
    await a.verifyIdentity();
    worker.stop();
    expect(await a.evaluate(() => chrome.runtime.id)).toBe(ID);
    expect(wakes).toBeGreaterThanOrEqual(1);
  });

  it("an old handle that is retained across a restart answers again once the worker started (same object, new context)", async () => {
    const worker = fakeWorker(CANDIDATE_URL);
    const { access: a } = access([worker]);
    globalThis.__d3Epoch = "before";
    worker.stop();
    const asked = worker.evaluate(() => globalThis.__d3Epoch ?? "gone");
    worker.start();
    expect(await asked).toBe("gone");
    expect(await a.evaluate(() => chrome.runtime.id)).toBe(ID);
  });

  it("a new worker object after the restart replaces the old handle (the old one is never used again)", async () => {
    const old = fakeWorker(CANDIDATE_URL);
    const list = [old];
    const { access: a } = access(list);
    await a.verifyIdentity();
    old.stop();
    list.splice(0, 1, fakeWorker(CANDIDATE_URL));
    expect(await a.evaluate(() => chrome.runtime.id)).toBe(ID);
    expect(old.calls).toBe(1); // the identity check only
  });

  it("a wake that fails is an infrastructure failure, not a hang", async () => {
    const { access: a } = access([], {
      wake: async () => {
        throw new Error("the options page did not load");
      },
    });
    await expect(a.ensure(50)).rejects.toThrow(/options page/);
  });
});

/** The browser's report of one worker version, as ServiceWorker.workerVersionUpdated delivers it. */
function fakeCdp(worker, { reportStopped = true, versionId = "7" } = {}) {
  const handlers = [];
  const report = (status) => {
    for (const handler of handlers)
      handler({ versions: [{ versionId, scriptURL: worker.url(), runningStatus: status }] });
  };
  const cdp = {
    sent: [],
    detached: false,
    on: (event, handler) => event === "ServiceWorker.workerVersionUpdated" && handlers.push(handler),
    async send(method, params) {
      cdp.sent.push({ method, params });
      if (method === "ServiceWorker.enable") setTimeout(() => report("running"), 1);
      if (method === "ServiceWorker.stopWorker") {
        worker.stop();
        if (reportStopped)
          setTimeout(() => {
            report("stopping");
            report("stopped");
          }, 1);
      }
      return {};
    },
    detach: async () => {
      cdp.detached = true;
    },
    report,
  };
  return cdp;
}

describe("the restart of the candidate's worker is established, not assumed", () => {
  const lifecycleOf = async ({ cdpOptions, wakeStarts = true, restartsContext = true } = {}) => {
    const builtin = fakeWorker(BUILTIN_URL, { id: OTHER_ID });
    const worker = fakeWorker(CANDIDATE_URL);
    const cdp = fakeCdp(worker, cdpOptions);
    const { access: a } = access([builtin, worker], {
      wake: async () => {
        if (!wakeStarts) return;
        worker.start();
        if (!restartsContext) globalThis.__d3Epoch = "old";
        setTimeout(() => cdp.report("running"), 1);
      },
    });
    let closed = false;
    const result = await a
      .lifecycle({
        openProbe: async () => ({
          cdp,
          close: async () => {
            closed = true;
          },
        }),
      })
      .catch((error) => error);
    return { result, cdp, builtin, worker, closed };
  };

  it("stops only the candidate's version, observes stopped then running, and a new execution context", async () => {
    const { result, cdp, builtin, closed } = await lifecycleOf();
    expect(result.verified).toBe(true);
    expect(result.transitions).toEqual(["stopping", "stopped", "running"]);
    expect(result.epochChanged).toBe(true);
    expect(result.after).toEqual(result.before);
    expect(cdp.sent.filter((s) => s.method === "ServiceWorker.stopWorker")).toEqual([
      { method: "ServiceWorker.stopWorker", params: { versionId: "7" } },
    ]);
    expect(cdp.sent.map((s) => s.method)).not.toContain("ServiceWorker.stopAllWorkers");
    expect(builtin.calls).toBe(0);
    expect(cdp.detached).toBe(true);
    expect(closed).toBe(true);
  });

  it("fails with diagnostics when the stop is never reported (no sleep stands in for the observation)", async () => {
    const { result } = await lifecycleOf({ cdpOptions: { reportStopped: false } });
    expect(result).toBeInstanceOf(InfrastructureFailure);
    expect(result.message).toMatch(/stop of the candidate's worker/);
    expect(result.diagnostics.steps).toContain("stopWorker was issued for the candidate's version only");
  });

  it("fails when the worker answers with its earlier execution context (it was not restarted)", async () => {
    const { result } = await lifecycleOf({ restartsContext: false });
    expect(result).toBeInstanceOf(InfrastructureFailure);
    expect(result.message).toMatch(/earlier execution context/);
  });

  it("fails when the worker never starts again, and still detaches and closes the probe", async () => {
    const { result, cdp, closed } = await lifecycleOf({ wakeStarts: false });
    expect(result).toBeInstanceOf(InfrastructureFailure);
    expect(cdp.detached).toBe(true);
    expect(closed).toBe(true);
  });

  it("a CDP command that never resolves is cut off by its bound", async () => {
    const worker = fakeWorker(CANDIDATE_URL);
    const cdp = fakeCdp(worker);
    cdp.send = async (method) => (method === "ServiceWorker.stopWorker" ? new Promise(() => {}) : {});
    cdp.on("ServiceWorker.workerVersionUpdated", () => {});
    const o = createOps();
    const { access: a } = access([worker], { run: (name, ms, fn) => o.run(name, Math.min(ms, 60), fn) });
    const cdp2 = {
      ...cdp,
      on: (_event, handler) =>
        setTimeout(
          () => handler({ versions: [{ versionId: "7", scriptURL: CANDIDATE_URL, runningStatus: "running" }] }),
          1,
        ),
      send: cdp.send,
      detach: async () => {},
    };
    const error = await a.lifecycle({ openProbe: async () => ({ cdp: cdp2, close: async () => {} }) }).catch((e) => e);
    expect(error).toBeInstanceOf(InfrastructureTimeout);
    expect(error.operation).toBe("lifecycle.stopWorker");
  });
});

describe("bounded operations", () => {
  it("returns the value, clears its timer, and keeps no orphan when the operation finishes in time", async () => {
    const o = createOps();
    expect(await o.run("quick", 100, async () => 42)).toBe(42);
    expect(o.orphans).toEqual([]);
  });

  it("gives up at the deadline, records the orphan, and swallows its late outcome", async () => {
    const o = createOps();
    let release;
    const error = await o.run("slow", 20, () => new Promise((resolve) => (release = resolve))).catch((e) => e);
    expect(error).toMatchObject({ kind: "infrastructure", operation: "slow", limitMs: 20 });
    release("late");
    await sleep(5);
    expect(o.late).toEqual([{ operation: "slow", outcome: "resolved late" }]);
  });

  it("a rejection after the deadline is swallowed, never an unhandled rejection", async () => {
    const o = createOps();
    let fail;
    await o.run("slow", 10, () => new Promise((_resolve, reject) => (fail = reject))).catch(() => {});
    fail(new Error("late"));
    await sleep(5);
    expect(o.late).toEqual([{ operation: "slow", outcome: "rejected late" }]);
  });

  it("draws the automated budget only while a person is not being waited for", async () => {
    let clock = 0;
    const budget = createBudget({ automatedMs: 100, now: () => clock });
    const o = createOps({ budget, now: () => clock });
    clock = 60;
    expect(budget.remainingMs()).toBe(40);
    const waiting = o.run(
      "native prompt",
      10_000,
      async () => {
        clock += 5_000;
        return "answered";
      },
      { human: true },
    );
    expect(await waiting).toBe("answered");
    expect(budget.spentMs()).toBe(60);
    expect(budget.remainingMs()).toBe(40);
    clock += 50;
    expect(() => o.assertBudget("next")).toThrow(InfrastructureTimeout);
  });

  it("clamps an automated operation to what is left of the scenario", async () => {
    let clock = 0;
    const budget = createBudget({ automatedMs: 50, now: () => clock });
    const o = createOps({ budget });
    clock = 40;
    const error = await o.run("op", 10_000, () => new Promise(() => {})).catch((e) => e);
    expect(error.limitMs).toBe(10);
  });

  it("refuses new work once its scenario has ended, as a rejected promise", async () => {
    const o = createOps();
    o.close();
    await expect(o.run("late", 50, async () => 1)).rejects.toBeInstanceOf(InfrastructureTimeout);
  });

  it("wraps the asynchronous methods of a kit, deeply, and leaves data and synchronous calls alone", async () => {
    const o = createOps();
    const kit = {
      data: [1],
      sync: () => 5,
      worker: { hangs: () => new Promise(() => {}), ok: async () => "ok" },
      openOptions: async () => ({ click: () => new Promise(() => {}), raw: { keep: true } }),
    };
    const wrapped = wrapKit(kit, o, { limits: () => ({ ms: 20 }) });
    expect(wrapped.sync()).toBe(5);
    expect(wrapped.data).toEqual([1]);
    expect(await wrapped.worker.ok()).toBe("ok");
    expect(await wrapped.worker.hangs().catch((e) => e.operation)).toBe("kit.worker.hangs");
    const page = await wrapped.openOptions();
    expect(page.raw).toEqual({ keep: true });
    expect(await page.click().catch((e) => e.operation)).toBe("kit.openOptions.click");
  });

  it("has a bound for every kind of operation the campaign names", () => {
    expect(limitFor("kit.restartWorker", []).ms).toBeGreaterThan(LIMITS.workerRecovery);
    expect(limitFor("kit.worker.contains", []).ms).toBe(LIMITS.operation);
    expect(limitFor("kit.openOptions", []).ms).toBe(LIMITS.navigation);
    expect(limitFor("kit.grantOutsideManager", [SITE, 300_000])).toMatchObject({ ms: 315_000, human: true });
  });
});

describe("a scope closes with its scenario", () => {
  it("drops what an orphaned operation writes afterwards, and counts it", () => {
    const scope = createScope();
    const written = [];
    const write = scope.guard((line) => written.push(line));
    write("during");
    scope.close();
    write("after");
    expect(written).toEqual(["during"]);
    expect(scope.dropped).toBe(1);
  });
});

describe("progress", () => {
  it("renders the shape the maintainer asked for, without paths or browser data", () => {
    let clock = 0;
    const lines = [];
    const progress = createProgress({ browser: "chrome", now: () => clock, emit: (line) => lines.push(line) });
    progress.scenario("reconciliation: the connection survives a service worker restart", "W19/W23");
    progress.phase("Reiniciando service worker");
    progress.begin("lifecycle.stopWorker", { limitMs: 60_000 });
    clock = 18_000;
    expect(progress.render()).toBe(
      "[Chrome][W19/W23] Reiniciando service worker. Etapa: lifecycle.stopWorker. Tempo: 18 s de 60 s.",
    );
    progress.begin("readiness of step 3", { limitMs: 600_000, human: true, action: "negar permissão" });
    expect(progress.render()).toBe(
      "[Chrome][W19/W23] Aguardando confirmação do mantenedor. Ação: negar permissão. Tempo restante: 10 min.",
    );
    expect(progress.snapshot()).toMatchObject({ waitingForHuman: true, remainingMs: 600_000, limitMs: 600_000 });
    progress.end("readiness of step 3");
    expect(progress.snapshot().operation).toBe("lifecycle.stopWorker");
  });

  it("emits a line at the set interval and a heartbeat sooner", () => {
    const lines = [];
    const beats = [];
    const timers = [];
    const progress = createProgress({ browser: "edge", emit: (l) => lines.push(l), beat: (s) => beats.push(s) });
    const stop = progress.start({
      everyMs: 30_000,
      beatMs: 5_000,
      setIntervalFn: (fn, ms) => {
        timers.push({ fn, ms });
        return { unref() {} };
      },
      clearIntervalFn: () => {},
    });
    expect(timers.map((t) => t.ms)).toEqual([30_000, 5_000]);
    timers[0].fn();
    timers[1].fn();
    expect(lines).toHaveLength(1);
    expect(beats.length).toBeGreaterThanOrEqual(2);
    stop();
  });
});

// ---- the executor, with a fake ctx -------------------------------------------------------------------------------------

function harness({ scenarios, limitMs = 40, automatedMs = 10_000 }) {
  const log = [];
  const records = [];
  const events = [];
  const evidence = {};
  const scopes = [];
  const ctx = {
    target: "chrome",
    label: "Chrome",
    mode: "native",
    catalog: { auto: scenarios, granted: [] },
    evidence,
    initialGrant: "granted",
    deps: { clock: { setTimeout, clearTimeout }, fs: { resetState: async () => {}, readTrace: async () => [] } },
    open: async (name) => {
      log.push(`open ${name}`);
      return { space: {}, name, session: { kit: async () => baseKit, close: async () => log.push("close") } };
    },
    reopen: async () => log.push("reopen"),
    recover: async () => log.push("recover"),
    registerHost: async () => {},
    clearHost: async () => {},
    beginScenario: (scenario) => {
      const budget = createBudget({ automatedMs });
      const o = createOps({ budget });
      const scope = createScope();
      scopes.push(scope);
      events.push({ kind: "scenario-started", scenario: scenario.id });
      return {
        ops: o,
        budget,
        scope,
        wrap: (kit) => wrapKit(kit, o, { limits: () => ({ ms: limitMs }) }),
        human: (label, ms, fn) => o.run(label, ms, fn, { human: true }),
        event: scope.guard((kind, data) => events.push({ kind, scenario: scenario.id, data })),
        say: scope.guard(() => {}),
        closeQuietly: (fn) =>
          createOps()
            .run("close", 30, fn)
            .catch(() => {}),
        end: () => scope.close(),
      };
    },
    record: (entry, failures, extra) => {
      records.push({ id: entry.id, failures, ...extra });
      events.push({ kind: "scenario-completed", scenario: entry.id });
    },
    stopped: () => false,
  };
  const baseKit = {
    openOptions: async () => ({ close: async () => {} }),
    worker: { hang: () => new Promise(() => {}), ok: async () => true },
  };
  return { ctx, log, records, events, scopes, baseKit };
}

const scenarioOf = (id, run, extra = {}) => ({ id, suite: "reconciliation", tier: "granted", run, ...extra });

describe("a timeout during a scenario", () => {
  it("is an infrastructure failure naming the operation, never a pass, and the next scenario starts on a fresh connection", async () => {
    const h = harness({
      scenarios: [
        scenarioOf("first", async (k) => {
          await k.worker.hang();
        }),
        scenarioOf("second", async (k) => {
          await k.worker.ok();
        }),
      ],
    });
    await runD3(h.ctx);
    expect(h.records.map((r) => [r.id, r.failures.length > 0, r.classification])).toEqual([
      ["chrome: first", true, "infrastructure"],
      ["chrome: second", false, undefined],
    ]);
    expect(h.records[0].failures[0]).toMatch(/infrastructure timeout: kit\.worker\.hang did not finish in 40 ms/);
    expect(h.log).toContain("recover");
  });

  it("an orphan that completes later cannot add evidence to another scenario", async () => {
    let lateWrite;
    const h = harness({
      scenarios: [
        scenarioOf("first", async (k) => {
          lateWrite = () => k.event("permission-observation", { late: true });
          await k.worker.hang();
        }),
        scenarioOf("second", async (k) => {
          await k.worker.ok();
          lateWrite();
        }),
      ],
    });
    await runD3(h.ctx);
    expect(h.events.filter((e) => e.kind === "permission-observation")).toEqual([]);
    expect(h.scopes[0].dropped).toBeGreaterThanOrEqual(1);
  });

  it("a page that never closes does not hold the campaign, and its failure is not a result", async () => {
    const h = harness({
      scenarios: [
        scenarioOf("only", async (k) => {
          k.page = { close: () => new Promise(() => {}) };
        }),
      ],
    });
    const finished = runD3(h.ctx);
    const outcome = await Promise.race([finished.then(() => "done"), sleep(2000).then(() => "held")]);
    expect(outcome).toBe("done");
    expect(h.records[0].failures).toEqual([]);
  });

  it("a timeout in preparation (opening the options page) fails that scenario as infrastructure", async () => {
    const h = harness({ scenarios: [scenarioOf("only", async () => {})] });
    h.baseKit.openOptions = () => new Promise(() => {});
    await runD3(h.ctx);
    expect(h.records[0]).toMatchObject({ classification: "infrastructure" });
    expect(h.records[0].failures[0]).toMatch(/openOptions/);
  });

  it("the automated budget ends a scenario that only spends automated time, but not one that waits for a person", async () => {
    const h = harness({
      automatedMs: 60,
      scenarios: [
        scenarioOf("spends", async () => {
          await sleep(2500);
        }),
      ],
    });
    h.ctx.deps.clock = { setTimeout: (fn) => setTimeout(fn, 10), clearTimeout };
    await runD3(h.ctx);
    expect(h.records[0].failures[0]).toMatch(/exceeded its deadline/);
    const patient = harness({
      automatedMs: 60,
      scenarios: [
        scenarioOf("waits", async (k) => {
          await k.human("native prompt", 1000, () => sleep(150));
        }),
      ],
    });
    patient.ctx.deps.clock = { setTimeout: (fn) => setTimeout(fn, 10), clearTimeout };
    await runD3(patient.ctx);
    expect(patient.records[0].failures).toEqual([]);
  });

  it("a person who never answers ends as missing-human within its own window, never as a grant or a refusal", async () => {
    const h = harness({
      scenarios: [
        scenarioOf("asks", async (k) => {
          await k.human("native prompt", 30, () => new Promise(() => {}));
        }),
      ],
    });
    await runD3(h.ctx);
    expect(h.records[0].failures[0]).toMatch(/native prompt did not finish in 30 ms/);
  });
});

describe("a permission that the browser already holds", () => {
  const kitWith = ({ held, clicks = [], events = [] }) => ({
    operator: {
      beforePermission: async () => clicks.push("instruction"),
      afterPermission: async () => {},
    },
    worker: { contains: async () => held },
    page: {
      click: async () => clicks.push("click"),
      waitForText: async () => "Site conectado",
    },
    event: (kind, data) => events.push({ kind, data }),
  });

  it("does not ask the person when only the connection is needed, and records it as existing access", async () => {
    const clicks = [];
    const events = [];
    const given = await allow(kitWith({ held: true, clicks, events }), { origin: SITE });
    expect(clicks).toEqual(["click"]);
    expect(given).toMatchObject({ outcome: "granted", existingAccess: true });
    expect(events[0].data).toMatchObject({ accessHeldBefore: true, gestureRequested: false, outcome: "granted" });
  });

  it("asks the person when the browser holds nothing, and says a gesture was requested", async () => {
    const clicks = [];
    const events = [];
    const given = await allow(kitWith({ held: false, clicks, events }), { origin: SITE });
    expect(clicks).toEqual(["instruction", "click"]);
    expect(given.existingAccess).toBe(false);
    expect(events[0].data).toMatchObject({ accessHeldBefore: false, gestureRequested: true });
  });

  it("an unreadable precondition is not a proven one for a test that needs the gesture", async () => {
    const k = kitWith({ held: false });
    k.worker.contains = async () => {
      throw new Error("no worker");
    };
    await expect(allow(k, { origin: SITE, fresh: true })).rejects.toBeInstanceOf(InfrastructureFailure);
  });

  it("never skips a test that needs the real gesture: held access there is a broken precondition, not a pass", async () => {
    for (const options of [{ fresh: true }, { expect: "DENY" }]) {
      const clicks = [];
      const error = await allow(kitWith({ held: true, clicks }), { origin: SITE, ...options }).catch((e) => e);
      expect(error).toBeInstanceOf(InfrastructureFailure);
      expect(error.diagnostics.heldBefore).toBe(true);
      expect(clicks).toEqual([]);
    }
  });

  it("connect() keeps its own check: existing access still has to end connected", async () => {
    const fails = [];
    const t = { match: () => {}, eq: (a, b, m) => a !== b && fails.push(m), fail: () => {} };
    const k = kitWith({ held: true });
    k.page.fill = async () => {};
    k.page.waitForText = async (_selector, pattern) =>
      pattern.test("Site conectado") ? "Site conectado" : "O SignPort Desktop reconhece este site";
    await connect(k, t, SITE);
    expect(fails).toEqual([]);
  });
});
