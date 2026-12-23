// SPDX-License-Identifier: GPL-3.0-or-later
// The watchdog of the assisted campaign: the decision, pure and tested, and the process that applies it. Test only.
//
// Why a second process: a Promise.race timeout cannot interrupt a campaign whose event loop is blocked, and cannot cancel an
// operation that never settles. The campaign therefore runs as a CHILD of a supervisor. The child reports a heartbeat every few
// seconds with what it is doing and how much of its bound is left (remaining milliseconds, never absolute times: the clocks of
// two processes are not comparable). The supervisor ends the child when
//   - the heartbeat stopped (a blocked loop, or a process that is gone);
//   - an operation is still running well past its own bound (the bound itself failed to act);
//   - the whole run exceeded its total budget.
// A person's wait is an operation with its own bound, so a long wait for a gesture is neither silence nor an overrun, and the
// watchdog stays on during it.
import { monotonicMs } from "../bounded.mjs";

export const WATCHDOG = Object.freeze({
  heartbeatMs: 5_000,
  silenceMs: 90_000, // no heartbeat for this long (a synchronous process query may hold the loop for seconds)
  graceMs: 20_000, // an operation may overrun its bound by this much before the bound is considered failed
});

export function createWatchdog({
  now = monotonicMs,
  silenceMs = WATCHDOG.silenceMs,
  graceMs = WATCHDOG.graceMs,
  totalBudgetMs,
  startupMs = 60_000,
} = {}) {
  const began = now();
  let last = null; // { at, snapshot }
  return {
    beat(snapshot) {
      last = { at: now(), snapshot };
    },
    /** Why the child must be ended now, or null. */
    verdict() {
      const at = now();
      if (at - began > totalBudgetMs)
        return {
          reason: "the run exceeded its total budget",
          operation: last?.snapshot?.operation ?? null,
          elapsedMs: at - began,
        };
      if (!last)
        return at - began > startupMs
          ? { reason: "the campaign never reported a heartbeat", operation: null, elapsedMs: at - began }
          : null;
      const silent = at - last.at;
      if (silent > silenceMs)
        return {
          reason: `no heartbeat for ${Math.round(silent / 1000)} s (blocked event loop or lost process)`,
          operation: last.snapshot.operation,
          scenario: last.snapshot.scenario,
          elapsedMs: (last.snapshot.elapsedMs ?? 0) + silent,
        };
      // The beats go on, but the same operation is still there long after its bound: the bound did not act.
      const { limitMs, operation, elapsedMs } = last.snapshot;
      if (operation && limitMs !== null && (elapsedMs ?? 0) + silent > limitMs + graceMs)
        return {
          reason: "an operation is still running past its own bound",
          operation,
          scenario: last.snapshot.scenario,
          elapsedMs: (elapsedMs ?? 0) + silent,
        };
      return null;
    },
    last: () => last,
  };
}

/**
 * Watches a child process started with an IPC channel until it ends, and ends it when the watchdog says so. The child sends
 * { type: "heartbeat", snapshot }, { type: "progress", line } and, when it ends by its own decision, { type: "finished" }.
 * Resolves { code, finished, verdict }: `verdict` is the reason the supervisor ended the child (null when it ended by itself).
 */
export function superviseChild(
  child,
  watchdog,
  {
    pollMs = 2_000,
    killAfterMs = 5_000,
    onLine = () => {},
    probe = null,
    probeEveryMs = 30_000,
    probeFailures = 2,
    now = monotonicMs,
  } = {},
) {
  let finished = false;
  let verdict = null;
  let failedProbes = 0;
  let probedAt = now();
  child.on("error", () => {}); // a failed start surfaces as an exit without "finished": recorded by the caller
  child.on("message", (message) => {
    if (message?.type === "heartbeat") watchdog.beat(message.snapshot);
    else if (message?.type === "progress") onLine(message.line);
    else if (message?.type === "finished") finished = true;
    // The campaign could not make an event durable. It tells the supervisor, which does not depend on that journal.
    else if (message?.type === "storage-failure")
      verdict ??= {
        reason: `the evidence journal cannot be written (${String(message.code ?? "error").slice(0, 40)})`,
        operation: message.kind ?? null,
        scenario: null,
        elapsedMs: null,
        storage: true,
      };
  });
  return new Promise((resolve) => {
    const timer = setInterval(() => {
      // The supervisor's own look at the evidence storage, for a campaign that cannot say that it failed (blocked, or dead).
      if (probe && !verdict && now() - probedAt >= probeEveryMs) {
        probedAt = now();
        let ok = false;
        try {
          ok = probe() === true;
        } catch {
          ok = false;
        }
        failedProbes = ok ? 0 : failedProbes + 1;
        if (failedProbes >= probeFailures)
          verdict = {
            reason: "the evidence storage cannot be written (probe failed)",
            operation: null,
            scenario: null,
            elapsedMs: null,
            storage: true,
          };
      }
      verdict ??= watchdog.verdict();
      if (verdict && child.exitCode === null && child.signalCode === null) {
        child.kill();
        setTimeout(
          () => child.exitCode === null && child.signalCode === null && child.kill("SIGKILL"),
          killAfterMs,
        ).unref();
      }
    }, pollMs);
    child.once("exit", (code) => {
      clearInterval(timer);
      resolve({ code, finished, verdict });
    });
  });
}
