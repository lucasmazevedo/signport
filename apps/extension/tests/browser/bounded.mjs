// SPDX-License-Identifier: GPL-3.0-or-later
// Bounded waiting for the browser automation of the P3-D3 campaigns. Test only.
//
// Why it exists: in Playwright 1.64.1 `Worker.evaluate` awaits the worker's execution context OUTSIDE any timeout (coreBundle.js,
// class Worker: `evaluateExpression` awaits `_executionContextPromise` before `progress.race`). A service worker that was
// stopped (by the browser or by the DevTools protocol) keeps its Worker object in `context.serviceWorkers()`, never emits
// "close", and an evaluation on it stays pending until something starts the worker again. `CDPSession.send`, `Page.evaluate`
// and `Page.close` have no bound either. Observed against Google Chrome 159.0.8154.108 in worker-lifecycle-check.mjs.
//
// What a bound can and cannot do: a Promise.race does not cancel the underlying work. So every bounded operation is
//   - cut loose at its deadline (the caller gets an InfrastructureTimeout naming the operation and the elapsed time);
//   - recorded as an orphan, and its late outcome is swallowed and counted, never delivered;
//   - written to the scenario's scope, so that an orphan that resumes later cannot add evidence to another scenario;
//   - followed, by the owner of the browser connection, by a disposal of that connection (campaign.mjs), so the orphan has no
//     transport left to act through.

export const monotonicMs = () => Number(process.hrtime.bigint() / 1_000_000n);

/** Initial budgets (milliseconds). Human waits have their own budgets (operator.mjs, steps.mjs) and never draw on these. */
export const LIMITS = Object.freeze({
  operation: 15_000, // one automation operation
  navigation: 30_000, // a navigation, a page, a CDP connection
  workerRecovery: 60_000, // restart and recovery of the candidate's service worker
  browserRestart: 90_000, // kill, launch, reconnect and identity check
  scenarioAutomated: 120_000, // automated work of one scenario (the person's time is not counted)
  persist: 15_000, // evidence persistence
  cleanup: 30_000,
});

/** An operation that did not finish in its budget. It is an infrastructure fact, never a result about the product. */
export class InfrastructureTimeout extends Error {
  constructor({ operation, limitMs, elapsedMs, reason }) {
    super(
      `infrastructure timeout: ${operation} did not finish in ${limitMs} ms (elapsed ${elapsedMs} ms)${reason ? `: ${reason}` : ""}`,
    );
    this.name = "InfrastructureTimeout";
    this.kind = "infrastructure";
    this.operation = operation;
    this.limitMs = limitMs;
    this.elapsedMs = elapsedMs;
  }
}

/** The campaign could not establish what it set out to establish (not a timeout): carries bounded diagnostics. */
export class InfrastructureFailure extends Error {
  constructor(message, diagnostics = {}) {
    super(message);
    this.name = "InfrastructureFailure";
    this.kind = "infrastructure";
    this.diagnostics = diagnostics;
  }
}

const isThenable = (value) => value && typeof value.then === "function";

/**
 * The automated time of one scenario. Time spent waiting for a person is excluded: it has its own bound (see `ops.run` with
 * `human`), so a long wait for a gesture can neither exhaust the automated budget nor switch the watchdog off.
 */
export function createBudget({ automatedMs = LIMITS.scenarioAutomated, now = monotonicMs } = {}) {
  let mark = now();
  let spent = 0;
  let humanDepth = 0;
  const tick = () => {
    const at = now();
    if (humanDepth === 0) spent += at - mark;
    mark = at;
  };
  return {
    automatedMs,
    spentMs() {
      tick();
      return spent;
    },
    remainingMs() {
      tick();
      return Math.max(0, automatedMs - spent);
    },
    enterHuman() {
      tick();
      humanDepth += 1;
    },
    exitHuman() {
      tick();
      humanDepth = Math.max(0, humanDepth - 1);
    },
    inHuman: () => humanDepth > 0,
  };
}

/**
 * The bounded executor. `progress` (optional) is told what is running; `budget` (optional) is the scenario's automated time.
 * `late` collects what orphaned operations did after their deadline (diagnostics only).
 */
export function createOps({
  now = monotonicMs,
  budget = null,
  progress = null,
  setTimer = setTimeout,
  clearTimer = clearTimeout,
  onSettled = null, // ({ operation, outcome, durationMs, limitMs, human, reason }): for the evidence journal
} = {}) {
  const orphans = [];
  const late = [];
  const ops = {
    orphans,
    late,
    budget,
    closed: false,
    /** After this, nothing new starts on behalf of the scenario: an orphan cannot carry on acting through it. */
    close() {
      ops.closed = true;
    },
    /** Refuses to start anything once the scenario's automated time is spent. */
    assertBudget(operation) {
      if (ops.closed)
        throw new InfrastructureTimeout({ operation, limitMs: 0, elapsedMs: 0, reason: "the scenario has ended" });
      if (budget && !budget.inHuman() && budget.remainingMs() <= 0)
        throw new InfrastructureTimeout({
          operation,
          limitMs: budget.automatedMs,
          elapsedMs: budget.spentMs(),
          reason: "the automated time of the scenario is spent",
        });
    },
    /**
     * Runs `fn` and gives up on it after `limitMs`. A `human` operation waits for a person: it is not clamped by, and does not
     * draw on, the automated budget; its own limit is the person's window.
     */
    run(operation, limitMs, fn, { human = false, action = null } = {}) {
      // Always a promise: a caller's `.catch` must see a refusal too.
      try {
        ops.assertBudget(operation);
      } catch (error) {
        return Promise.reject(error);
      }
      const clamped = human || !budget || budget.inHuman() ? limitMs : Math.min(limitMs, budget.remainingMs());
      const started = now();
      progress?.begin(operation, { limitMs: clamped, human, action });
      if (human) budget?.enterHuman();
      return new Promise((resolve, reject) => {
        let finished = false;
        const settled = (outcome, reason) => {
          try {
            onSettled?.({ operation, outcome, durationMs: now() - started, limitMs: clamped, human, reason });
          } catch {
            /* the journal must never decide the outcome of an operation */
          }
        };
        const finish = () => {
          finished = true;
          clearTimer(timer);
          progress?.end(operation);
          if (human) budget?.exitHuman();
        };
        const timer = setTimer(() => {
          if (finished) return;
          finish();
          const error = new InfrastructureTimeout({ operation, limitMs: clamped, elapsedMs: now() - started });
          settled("timeout", error.message);
          orphans.push({ operation, limitMs: clamped, elapsedMs: error.elapsedMs });
          reject(error);
        }, clamped);
        Promise.resolve()
          .then(fn)
          .then(
            (value) => {
              if (finished) return late.push({ operation, outcome: "resolved late" });
              finish();
              settled("ok");
              resolve(value);
            },
            (error) => {
              if (finished) return late.push({ operation, outcome: "rejected late" });
              finish();
              settled("error", String(error?.message ?? error).slice(0, 160));
              reject(error);
            },
          );
      });
    },
    /** Bounds a promise that already exists (the operation started before this call). */
    guard(operation, limitMs, promise, options) {
      return ops.run(operation, limitMs, () => promise, options);
    },
  };
  return ops;
}

/** A stand-alone bound for code that has no ops (plain timer, no budget, no progress). */
export const withTimeout = (operation, limitMs, fn) => createOps().run(operation, limitMs, fn);

/** Awaits a cleanup action without ever hanging on it and without ever failing the caller. */
export const quietly = (ops, operation, limitMs, fn) => ops.run(operation, limitMs, fn).catch(() => {});

/**
 * Limits of the operations of a campaign kit, by the path of the call. Anything not listed gets LIMITS.operation. `human`
 * marks a call whose own wait is a person's.
 */
export function limitFor(path, args) {
  const last = path.split(".").at(-1);
  switch (last) {
    case "restartWorker":
      return { ms: 85_000 };
    case "restartBrowser":
      return { ms: LIMITS.browserRestart };
    case "grantOutsideManager":
      return { ms: (args[1] ?? 20_000) + 15_000, human: true, action: "grant" };
    case "waitForText":
      return { ms: (args[2] ?? 10_000) + 5_000 };
    case "open":
    case "openOptions":
    case "popupSend":
    case "probe":
    case "navigate":
    case "removePermissionOutsideManager":
    case "resetExtension":
    case "verifyIdentity":
      return { ms: LIMITS.navigation };
    case "settle":
      return { ms: 5_000 };
    default:
      return { ms: LIMITS.operation };
  }
}

const SKIP = new Set(["raw", "errors"]);

/**
 * Wraps every asynchronous method of a kit (and of the objects it returns) in a bound. Synchronous methods and plain data
 * pass through unchanged, so the shape of the kit does not change.
 */
export function wrapKit(kit, ops, { limits = limitFor } = {}) {
  const wrap = (value, path) => {
    if (typeof value === "function") {
      return (...args) => {
        ops.assertBudget(path);
        const result = value(...args);
        if (!isThenable(result)) return result;
        const { ms, human, action } = limits(path, args);
        return ops.guard(
          path,
          ms,
          result.then((inner) => wrap(inner, path)),
          { human, action },
        );
      };
    }
    if (
      value &&
      typeof value === "object" &&
      !Array.isArray(value) &&
      Object.getPrototypeOf(value) === Object.prototype
    ) {
      const out = {};
      for (const [key, inner] of Object.entries(value))
        out[key] = SKIP.has(key) ? inner : wrap(inner, `${path}.${key}`);
      return out;
    }
    return value;
  };
  return wrap(kit, "kit");
}

// ---- progress -----------------------------------------------------------------------------------------------------------

const NAMES = { chrome: "Chrome", edge: "Edge" };
const seconds = (ms) => Math.max(0, Math.round(ms / 1000));
const minutes = (ms) => {
  const total = seconds(ms);
  return total >= 90 ? `${Math.ceil(total / 60)} min` : `${total} s`;
};

/** What the watchdog and the operator are told while the campaign runs: sanitized by construction (no paths, no browser data). */
export function createProgress({ browser, now = monotonicMs, emit = () => {}, beat = () => {}, labels = [] } = {}) {
  const state = {
    browser,
    scenario: null,
    rows: "",
    phase: "preparando",
    operation: null,
    operationStarted: 0,
    operationLimitMs: 0,
    human: false,
    action: null,
    detail: null,
    since: now(),
  };
  const stack = [];
  const apply = (entry) => {
    state.operation = entry?.operation ?? null;
    state.operationStarted = entry?.started ?? 0;
    state.operationLimitMs = entry?.limitMs ?? 0;
    state.human = entry?.human ?? false;
    state.action = entry?.action ?? null;
  };
  const progress = {
    state,
    /** What the current operation is doing inside (a wait for a transition, say). Cleared when nothing is running. */
    detail(text) {
      state.detail = text;
    },
    scenario(id, rows) {
      state.detail = null;
      state.scenario = id;
      state.rows = rows ?? "";
      state.since = now();
    },
    phase(text) {
      state.phase = text;
    },
    begin(operation, { limitMs, human = false, action = null }) {
      const entry = { operation, started: now(), limitMs, human, action };
      stack.push(entry);
      apply(entry);
    },
    end(operation) {
      const at = stack.map((entry) => entry.operation).lastIndexOf(operation);
      if (at >= 0) stack.splice(at, 1);
      apply(stack.at(-1));
    },
    /** What the supervisor reads: remaining milliseconds, never absolute times (clocks differ across processes). */
    snapshot() {
      const elapsed = state.operation ? now() - state.operationStarted : 0;
      return {
        browser: state.browser,
        scenario: state.scenario,
        rows: state.rows,
        phase: state.phase,
        operation: state.operation,
        detail: state.detail,
        waitingForHuman: state.human,
        action: state.action,
        elapsedMs: elapsed,
        limitMs: state.operation ? state.operationLimitMs : null,
        remainingMs: state.operation ? Math.max(0, state.operationLimitMs - elapsed) : null,
      };
    },
    /** One line, in Portuguese, in the shape the maintainer asked for. */
    render() {
      const snap = progress.snapshot();
      const head = `[${NAMES[snap.browser] ?? snap.browser}]${snap.rows ? `[${snap.rows}]` : ""}`;
      if (snap.waitingForHuman)
        return `${head} Aguardando confirmação do mantenedor. Ação: ${snap.action ?? "responder ao aviso"}. Tempo restante: ${minutes(snap.remainingMs ?? 0)}.`;
      if (!snap.operation) return `${head} ${snap.phase}. Nenhuma operação em andamento.`;
      const step = snap.detail ?? snap.operation;
      const phase =
        labels.find(([pattern]) => pattern.test(`${snap.operation} ${snap.detail ?? ""}`))?.[1] ?? snap.phase;
      const stepText = labels.find(([pattern, , text]) => text && pattern.test(step))?.[2] ?? step;
      return `${head} ${phase}. Etapa: ${stepText}. Tempo: ${seconds(snap.elapsedMs)} s de ${seconds(snap.elapsedMs + (snap.remainingMs ?? 0))} s.`;
    },
    /** The 30-second line and the 5-second heartbeat share the state; stop() ends both. */
    start({ everyMs = 30_000, beatMs = 5_000, setIntervalFn = setInterval, clearIntervalFn = clearInterval } = {}) {
      const line = setIntervalFn(() => emit(progress.render()), everyMs);
      const heart = setIntervalFn(() => beat(progress.snapshot()), beatMs);
      for (const timer of [line, heart]) timer.unref?.();
      beat(progress.snapshot());
      return () => {
        clearIntervalFn(line);
        clearIntervalFn(heart);
      };
    },
  };
  return progress;
}

/** A scope that closes when its scenario ends: whatever an orphaned operation tries to write afterwards is dropped and counted. */
export function createScope() {
  const scope = {
    active: true,
    dropped: 0,
    close() {
      scope.active = false;
    },
    /** Wraps a writer so it only acts while the scope is active. */
    guard(write) {
      return (...args) => {
        if (!scope.active) {
          scope.dropped += 1;
          return undefined;
        }
        return write(...args);
      };
    },
  };
  return scope;
}
