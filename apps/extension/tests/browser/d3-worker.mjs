// SPDX-License-Identifier: GPL-3.0-or-later
// The candidate's service worker, as the P3-D3 campaigns reach it. Test only.
//
// What Chrome 159 and Playwright 1.64.1 do (observed in worker-lifecycle-check.mjs, not assumed):
//   - context.serviceWorkers() lists the browser's own extension workers too (a branded Chrome has three or more), in no
//     order that puts the candidate first: "the first worker" is not the candidate's.
//   - a worker stopped through the DevTools protocol stays in context.serviceWorkers() (no "close" event); an evaluation on
//     its Worker object stays pending until the worker starts again, and then continues on the SAME Worker object, in a new
//     execution context (a global set before the stop is gone).
//   - the next "serviceworker" event after a restart can belong to ANOTHER extension: it proves nothing about the candidate.
// So: every lookup is bound to the verified extension id (and the worker script of its manifest), every use is bounded, a
// handle is checked for its runtime identity, and the restart is established from the browser's own report of the worker
// version's running status (ServiceWorker.workerVersionUpdated), a fresh execution context and the persisted state, never
// from a Worker object disappearing and never from a sleep.
import { InfrastructureFailure, InfrastructureTimeout, LIMITS, monotonicMs, withTimeout } from "./bounded.mjs";

const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Whether a worker URL is the candidate's: this extension's origin and, when known, exactly its manifest's worker script. */
export function candidateMatcher({ extensionId, scriptPath }) {
  const origin = `chrome-extension://${extensionId}`;
  return (url) => {
    try {
      const parsed = new URL(String(url));
      if (`${parsed.protocol}//${parsed.host}` !== origin) return false;
      return !scriptPath || parsed.pathname === `/${String(scriptPath).replace(/^\/+/, "")}`;
    } catch {
      return false;
    }
  };
}

/** A bounded, sanitized description of the workers the browser reports, for the diagnostics of a failure. */
export function describeWorkers(context, mine) {
  return context
    .serviceWorkers()
    .map((worker) => ({ candidate: mine(worker.url()), url: String(worker.url()).slice(0, 120) }));
}

const READ_STATE = async () => {
  const stored = (await chrome.storage.local.get("approvals")).approvals;
  const held = await chrome.permissions.getAll();
  return {
    origins: held.origins ?? [],
    approvals: Array.isArray(stored) ? stored.length : Object.keys(stored ?? {}).length,
    scripts: (await chrome.scripting.getRegisteredContentScripts()).length,
  };
};

export function createWorkerAccess({
  context,
  extensionId,
  scriptPath,
  expect = {},
  readState = READ_STATE,
  limits = {},
  onStep = () => {},
  wake,
  run = withTimeout,
  sleep = pause,
  now = monotonicMs,
}) {
  // First look at a worker handle: a live worker answers in milliseconds, so a handle that does not is dormant and is woken.
  const bound = { first: 5_000, report: 10_000, stop: 20_000, restart: LIMITS.workerRecovery - 15_000, ...limits };
  const mine = candidateMatcher({ extensionId, scriptPath });
  const verified = new WeakSet();
  const matching = () => context.serviceWorkers().filter((worker) => mine(worker.url()));

  /** The newest worker object of the candidate, waking the extension when there is none. Never another extension's. */
  async function ensure(budgetMs = LIMITS.workerRecovery) {
    const until = now() + budgetMs;
    let woke = false;
    for (;;) {
      const found = matching().at(-1);
      if (found) return found;
      if (now() >= until)
        throw new InfrastructureFailure("the candidate's service worker did not appear", {
          waitedMs: budgetMs,
          workers: describeWorkers(context, mine),
        });
      if (!woke) {
        woke = true;
        await wake();
      }
      await sleep(100);
    }
  }

  /** The worker says who it is: the runtime id of the candidate and, when known, the name and version of its manifest. */
  async function verifyHandle(worker) {
    if (verified.has(worker)) return;
    const who = await run("worker.identity", LIMITS.operation, () =>
      worker.evaluate(() => ({
        id: chrome.runtime.id,
        name: chrome.runtime.getManifest().name,
        version: chrome.runtime.getManifest().version,
      })),
    );
    const wrong =
      who?.id !== extensionId ||
      (expect.name !== undefined && who.name !== expect.name) ||
      (expect.version !== undefined && who.version !== expect.version);
    if (wrong)
      throw new InfrastructureFailure("the service worker is not the candidate extension's", {
        expected: { id: extensionId, ...expect },
        found: { id: who?.id, name: who?.name, version: who?.version },
        workers: describeWorkers(context, mine),
      });
    verified.add(worker);
  }

  const stale = (error) => /closed|destroyed|detached|Target|context/i.test(String(error?.message ?? error));

  /**
   * Evaluates in the candidate's worker. A dormant worker (an evaluation that does not answer) or a stale handle is woken and
   * the evaluation repeated once on a fresh lookup: only reads and idempotent resets go through here.
   */
  async function evaluate(fn, arg) {
    let worker = await ensure();
    for (let attempt = 0; ; attempt += 1) {
      try {
        await verifyHandle(worker);
        return await run("worker.evaluate", attempt === 0 ? bound.first : LIMITS.workerRecovery, () =>
          worker.evaluate(fn, arg),
        );
      } catch (error) {
        const recoverable = error instanceof InfrastructureTimeout || stale(error);
        if (attempt > 0 || !recoverable || error instanceof InfrastructureFailure) throw error;
        await wake();
        worker = await ensure();
      }
    }
  }

  /**
   * The lifecycle test of the candidate's worker. `openProbe()` gives a CDP session on an extension page (it is closed here).
   * Resolves with the evidence of the restart or throws InfrastructureFailure with diagnostics:
   *   1. the candidate's worker is active (its runtime id answers) and carries a marker global;
   *   2. the browser reports a RUNNING version of the candidate's worker script;
   *   3. that version, and only that one, is stopped through ServiceWorker.stopWorker;
   *   4. the browser reports it STOPPED (the transition is observed, not slept through);
   *   5. the worker is woken and the browser reports it RUNNING again;
   *   6. the candidate answers again, with the same runtime id and WITHOUT the marker (a new execution context);
   *   7. permissions, approvals and registered scripts are as they were.
   */
  async function lifecycle({ openProbe }) {
    const evidence = { steps: [], versions: [] };
    const record = (step) => evidence.steps.push(step);
    const fail = (message) => {
      throw new InfrastructureFailure(message, { ...evidence, workers: describeWorkers(context, mine) });
    };
    const first = await ensure();
    await verifyHandle(first);
    const marked = await run("worker.marker", LIMITS.operation, () =>
      first.evaluate(() => {
        globalThis.__d3Epoch ??= Math.random().toString(36).slice(2);
        return { epoch: globalThis.__d3Epoch, id: chrome.runtime.id };
      }),
    );
    record("the candidate's worker was active");
    const before = await evaluate(readState);

    const probe = await run("lifecycle.probe", LIMITS.navigation, openProbe);
    try {
      const history = [];
      probe.cdp.on("ServiceWorker.workerVersionUpdated", (event) => {
        for (const version of event.versions ?? [])
          if (mine(version.scriptURL)) history.push({ versionId: version.versionId, status: version.runningStatus });
      });
      await run("lifecycle.enable", LIMITS.operation, () => probe.cdp.send("ServiceWorker.enable"));
      const poll = async (name, ms, predicate) => {
        onStep(name);
        const until = now() + ms;
        while (!predicate()) {
          if (now() >= until) fail(`${name}: not observed within ${ms} ms`);
          await sleep(100);
        }
      };
      await poll("the browser's report of the candidate's running worker", bound.report, () =>
        history.some((entry) => entry.status === "running"),
      );
      const versionId = [...history].reverse().find((entry) => entry.status === "running").versionId;
      evidence.versions = history;
      record("the browser reported the candidate's worker version as running");

      const mark = history.length;
      await run("lifecycle.stopWorker", LIMITS.operation, () =>
        probe.cdp.send("ServiceWorker.stopWorker", { versionId }),
      );
      record("stopWorker was issued for the candidate's version only");
      await poll("the stop of the candidate's worker", bound.stop, () =>
        history.slice(mark).some((entry) => entry.versionId === versionId && entry.status === "stopped"),
      );
      record("the browser reported the candidate's worker version as stopped");

      await wake();
      // A "running" report counts only after the "stopped" one: an earlier one says nothing about the restart.
      const started = () => {
        const mine = history.slice(mark).filter((entry) => entry.versionId === versionId);
        const stoppedAt = mine.findIndex((entry) => entry.status === "stopped");
        return stoppedAt >= 0 && mine.slice(stoppedAt + 1).some((entry) => entry.status === "running");
      };
      if (!started()) {
        // The page did not wake it: ask the browser to start the registration, then wait for the report all the same.
        await run("lifecycle.startWorker", LIMITS.operation, () =>
          probe.cdp.send("ServiceWorker.startWorker", { scopeURL: `chrome-extension://${extensionId}/` }),
        ).catch(() => {});
      }
      await poll("the restart of the candidate's worker", bound.restart, started);
      record("the browser reported the candidate's worker version as running again");
      evidence.versions = history;

      const worker = await ensure();
      const after = await run("worker.after-restart", LIMITS.workerRecovery, () =>
        worker.evaluate(() => ({ epoch: globalThis.__d3Epoch ?? null, id: chrome.runtime.id })),
      );
      if (after.id !== extensionId) fail("after the restart the worker is not the candidate's");
      if (after.epoch !== null) fail("the worker answered with its earlier execution context: it was not restarted");
      verified.add(worker);
      record("the candidate answered again in a new execution context");
      const persisted = await evaluate(readState);
      return {
        verified: true,
        steps: evidence.steps,
        transitions: history
          .slice(mark)
          .filter((entry) => entry.versionId === versionId)
          .map((entry) => entry.status),
        epochChanged: after.epoch !== marked.epoch,
        before,
        after: persisted,
      };
    } finally {
      await run("lifecycle.detach", LIMITS.operation, () => probe.cdp.detach()).catch(() => {});
      await run("lifecycle.close", LIMITS.operation, () => probe.close()).catch(() => {});
    }
  }

  return { matching, ensure, evaluate, verifyIdentity: async () => verifyHandle(await ensure()), lifecycle, mine };
}
