// SPDX-License-Identifier: GPL-3.0-or-later
// Executes the P3-D3 scenarios of d3-scenarios.mjs for one artifact and accounts for every one of them. Everything that
// touches the world arrives through `ctx` (profiles, the host registration, the file system), so the control flow and
// the accounting are tested without a browser.
//
// Accounting rules (a scenario that did not run is never a success):
//   - every auto scenario is executed and recorded as passed or failed;
//   - the granted tier runs only when the probe OBSERVED that the browser granted the access; otherwise each granted
//     scenario is listed as unavailable (with the reason) and is NOT in the passed count;
//   - an exception inside a scenario is a failed scenario, with a bounded message;
//   - the human tier is listed, never executed.
import { InfrastructureTimeout, LIMITS } from "./bounded.mjs";
import { deferredEntry, deferredScenarios, executedScenarios, GRANT_MODE } from "./d3-deferred.mjs";
import { D3_AUTO, D3_GRANTED, HUMAN, SUITES } from "./d3-scenarios.mjs";

const SCENARIO_DEADLINE_MS = 90_000;
// All of one target's D3 scenarios together: the supervisor's deadline for the whole run is fixed and shorter than a hang.
const TARGET_BUDGET_MS = 480_000;

/** The classes of a failure, strongest first. A class is a diagnosis of a failed scenario; it never turns one into a pass. */
export const FAILURE_CLASSES = Object.freeze([
  "security-violation", // observed: access or reach wider than what was approved
  "missing-human", // the person did not act in time
  "infrastructure", // the campaign itself failed (navigation, browser, tool): the checks after it did not run
  "product-assertion",
]);

export function createChecker({ onSub } = {}) {
  const failures = [];
  const classes = new Set();
  const subchecks = [];
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const cut = (value) => JSON.stringify(value ?? null).slice(0, 160);
  const fail = (text, kind = "product-assertion") => {
    failures.push(text);
    classes.add(kind);
  };
  const differs = (actual, expected, message) => `${message}: got ${cut(actual)}, expected ${cut(expected)}`;
  /** Something in `actual` that `allowed` does not cover (multiset): wider than approved, not merely different. */
  const beyond = (actual, allowed) => {
    const left = [...allowed];
    return actual.some((item) => {
      const at = left.indexOf(item);
      if (at < 0) return true;
      left.splice(at, 1);
      return false;
    });
  };
  const t = {
    failures,
    subchecks,
    fail,
    eq(actual, expected, message) {
      if (!same(actual, expected)) fail(differs(actual, expected, message));
    },
    ok(condition, message) {
      if (!condition) fail(message);
    },
    match(text, pattern, message) {
      if (!pattern.test(String(text ?? ""))) fail(`${message}: ${cut(text)} does not match ${pattern}`);
    },
    /** `held` must be false. */
    noAccess(held, message) {
      if (held !== false) fail(differs(held, false, message), held === true ? "security-violation" : undefined);
    },
    /** The list reached must be exactly `allowed`; anything beyond it is a violation, anything missing a failed assertion. */
    reach(actual, allowed, message) {
      if (same(actual, allowed)) return;
      const wider = Array.isArray(actual) && beyond(actual, allowed);
      fail(differs(actual, allowed, message), wider ? "security-violation" : undefined);
    },
    missingHuman(message) {
      fail(message, "missing-human");
    },
    /** Declares the material parts of a scenario: one that never ran stays "not-run", which is not a pass. */
    plan(names) {
      subchecks.push(...names.map((name) => ({ name, status: "not-run" })));
    },
    async sub(name, body) {
      const entry = subchecks.find((item) => item.name === name) ?? subchecks[subchecks.push({ name }) - 1];
      const before = failures.length;
      try {
        await body();
        entry.status = failures.length === before ? "passed" : "failed";
      } catch (error) {
        entry.status = "failed";
        throw error;
      } finally {
        onSub?.({ ...entry });
      }
    },
    classification: () => FAILURE_CLASSES.find((kind) => classes.has(kind)) ?? null,
  };
  return t;
}

const group = (scenario) => `d3-${scenario.suite}`;

/** The counts that the evidence and the supervisor expect, by suite, for ONE target. */
export function plannedFor(grant) {
  const planned = { auto: D3_AUTO.length, granted: grant === "granted" ? D3_GRANTED.length : 0 };
  planned.total = planned.auto + planned.granted;
  return planned;
}

/**
 * ctx: { target, label, deps, open(name), reopen(opened), registerHost(opened), clearHost(opened), record(entry,
 * failures, extra), stopped(): boolean, evidence } where `evidence` receives { grant, observations, unavailable }.
 */
export async function runD3(ctx) {
  const { deps, evidence } = ctx;
  const mode = ctx.mode ?? GRANT_MODE;
  const fullAuto = ctx.catalog?.auto ?? D3_AUTO;
  const granted = ctx.catalog?.granted ?? D3_GRANTED;
  // The limited mode never attempts level B: those scenarios are listed up front (see d3-deferred.mjs), not executed.
  const auto = mode === "limited" ? executedScenarios(fullAuto) : fullAuto;
  const deadlineMs = ctx.deadlineMs ?? SCENARIO_DEADLINE_MS;
  const budgetMs = ctx.budgetMs ?? TARGET_BUDGET_MS;
  const now = ctx.now ?? Date.now;
  const began = now();
  evidence.observations = {};
  evidence.unavailable = [];
  evidence.grant = ctx.initialGrant ?? "unknown";
  if (mode === "limited") {
    evidence.grant = "not-attempted";
    evidence.deferred = deferredScenarios(fullAuto, granted).map((scenario) => deferredEntry(ctx.target, scenario));
  }

  const exhausted = () => now() - began > budgetMs;
  /** Records a scenario that has no time left as failed (it did not run), without opening a browser for it. */
  function recordNoTime(scenario) {
    ctx.record(
      {
        id: `${ctx.target}: ${scenario.id}`,
        group: group(scenario),
        suite: scenario.suite,
        tier: scenario.tier,
        target: ctx.target,
        label: ctx.label,
      },
      ["the time budget of the D3 scenarios of this target is exhausted: the scenario did not run"],
      {},
    );
  }
  /** Opens a profile for one scenario, or records it as not run when the budget is already spent. */
  async function profileFor(name, scenario) {
    if (exhausted()) return null;
    return ctx.open(name);
  }

  async function runOne(scenario, opened) {
    // `run` (optional, see the campaign): the bounded executor, the automated budget and the evidence scope of this scenario.
    const run = ctx.beginScenario?.(scenario) ?? null;
    const t = createChecker({ onSub: (entry) => run?.event("subcheck", entry) });
    const observed = {};
    let kit = null;
    let timer;
    let watch;
    try {
      // A scenario that hit its deadline left an unfinished body in this browser: the browser is restarted first.
      if (opened.dead) {
        // Reconnect first when the connection is all that is suspect; a restart only when that is not enough.
        await (ctx.recover ?? ctx.reopen)(opened);
        opened.dead = false;
      }
      // Out of time for this target: the scenario is RECORDED as failed (not run), never dropped and never a success.
      if (now() - began > budgetMs) throw new Error("the time budget of the D3 scenarios of this target is exhausted");
      await deps.fs.resetState(opened.space, scenario.processes ?? [], scenario.id, {
        dual: scenario.world?.dual === true,
        trust: scenario.world?.trust ?? {},
      });
      if (scenario.registration === "none") await ctx.clearHost(opened);
      else await ctx.registerHost(opened);
      const build = async () => {
        const base = await opened.session.kit();
        return {
          ...(run ? run.wrap(base) : base),
          ...ctx.kitExtras?.(scenario, run),
          host: { trace: () => deps.fs.readTrace(opened.space, scenario.id) },
          observe: (key, value) => {
            observed[key] = value;
          },
          // A person's wait (a gesture, a native prompt): its own bound, never the automated budget.
          human: (label, ms, fn, action) => (run ? run.human(label, ms, fn, action) : fn()),
          event: (kind, data) => run?.event(kind, data),
        };
      };
      kit = await build();
      kit.restartBrowser = async (options) => {
        const restart = async () => {
          await kit.page?.close().catch(() => {});
          await ctx.reopen(opened, options);
          const fresh = await build();
          Object.assign(kit, fresh, { restartBrowser: kit.restartBrowser });
          // The browser is a new process: the candidate must answer as itself before the scenario continues.
          await kit.verifyIdentity?.();
          kit.page = await kit.openOptions();
        };
        await (run ? run.ops.run("restartBrowser", LIMITS.browserRestart, restart) : restart());
      };
      kit.page = await kit.openOptions();
      const body = scenario.run(kit, t);
      await Promise.race([
        body,
        new Promise((_resolve, reject) => {
          if (run) {
            // Only the automated time counts: a person's wait is bounded by its own operation, not by this poll.
            const poll = () => {
              if (run.budget.spentMs() > run.budget.automatedMs)
                return reject(new Error("scenario exceeded its deadline (automated time)"));
              watch = deps.clock.setTimeout(poll, 1000);
            };
            watch = deps.clock.setTimeout(poll, 1000);
          } else timer = deps.clock.setTimeout(() => reject(new Error("scenario exceeded its deadline")), deadlineMs);
        }),
      ]);
    } catch (error) {
      t.fail(
        `scenario error: ${String(error?.message ?? error).slice(0, 200)}`,
        error?.kind === "missing-human" ? "missing-human" : "infrastructure",
      );
      // An operation that never answered leaves work in flight on this connection: the next scenario starts on a fresh one.
      if (error instanceof InfrastructureTimeout) {
        opened.dead = true;
        await opened.session.close().catch(() => {});
      }
      if (/exceeded its deadline/.test(String(error?.message))) {
        // The orphaned body must not touch the next scenario: close this browser now, reopen it before the next one.
        opened.dead = true;
        await opened.session.close().catch(() => {});
      }
    } finally {
      deps.clock.clearTimeout(timer);
      deps.clock.clearTimeout(watch);
      // Closing a page must never hold the campaign: it is bounded, and a failure to close is not a result.
      try {
        await (run ? run.closeQuietly(() => kit?.page?.close()) : kit?.page?.close());
      } catch {
        /* a page that does not close is not a result: the connection is replaced when it matters */
      }
      run?.end();
    }
    ctx.record(
      {
        id: `${ctx.target}: ${scenario.id}`,
        group: group(scenario),
        suite: scenario.suite,
        tier: scenario.tier,
        target: ctx.target,
        label: ctx.label,
      },
      [...t.failures],
      {
        observations: Object.keys(observed).length > 0 ? observed : undefined,
        ...(t.failures.length > 0 ? { classification: t.classification() } : {}),
        ...(t.subchecks.length > 0 ? { subchecks: t.subchecks } : {}),
      },
    );
    if (Object.keys(observed).length > 0) evidence.observations[scenario.id] = observed;
    return { failures: t.failures, observed };
  }

  // 0. The refusal of the native prompt (assisted campaign only), before anything in the profile was granted access.
  for (const scenario of mode === "limited" ? [] : auto.filter((s) => s.preGrant)) {
    if (ctx.stopped()) break;
    const opened = await profileFor(`${ctx.target} d3 refusal profile`);
    if (opened === null) {
      recordNoTime(scenario);
      continue;
    }
    await runOne(scenario, opened);
    await opened.session.close();
  }

  // 1. The stateless auto scenarios share one profile: none of them can grant anything.
  const shared = auto.filter((scenario) => !scenario.preGrant && !scenario.probe && !scenario.dedicated);
  if (!ctx.stopped() && shared.length > 0) {
    const opened = await profileFor(`${ctx.target} d3 profile`);
    if (opened === null) for (const scenario of shared) recordNoTime(scenario);
    for (const scenario of opened === null ? [] : shared) {
      if (ctx.stopped()) break;
      await runOne(scenario, opened);
    }
    await opened?.session.close();
  }

  // 2. The probe, alone: if the browser grants access it leaves a grant behind, so no other scenario shares its profile.
  for (const scenario of mode === "limited" ? [] : auto.filter((s) => s.probe)) {
    if (ctx.stopped()) break;
    const opened = await profileFor(`${ctx.target} d3 probe profile`);
    if (opened === null) {
      recordNoTime(scenario);
      evidence.grant = "none";
      continue;
    }
    const { observed, failures } = await runOne(scenario, opened);
    await opened.session.close();
    evidence.grant = observed.permissionRequest ?? "none";
    if (failures.length > 0 && evidence.grant === "granted") evidence.grant = "inconsistent";
  }

  // 3. The granted tier: one fresh profile each, only when the access was really granted. A diagnostic run that did not
  // include the probe says so ("not-probed"); every granted scenario still asserts its own grant, so nothing passes unobserved.
  if (ctx.diagnostic && evidence.grant === "unknown") evidence.grant = "not-probed";
  for (const scenario of mode === "limited" ? [] : granted) {
    if (ctx.stopped()) break;
    if (evidence.grant !== "granted" && !(ctx.diagnostic && evidence.grant === "not-probed")) {
      evidence.unavailable.push({
        id: `${ctx.target}: ${scenario.id}`,
        suite: scenario.suite,
        reason: `the granted tier needs the browser to have granted the automated access request (observed: ${evidence.grant})`,
      });
      continue;
    }
    const opened = await profileFor(`${ctx.target} d3 ${scenario.suite} profile`);
    if (opened === null) {
      recordNoTime(scenario);
      continue;
    }
    await runOne(scenario, opened);
    await opened.session.close();
  }

  // 4. The scenarios that leave an unresolved native call run last, each alone.
  for (const scenario of auto.filter((s) => s.dedicated)) {
    if (ctx.stopped()) break;
    const opened = await profileFor(`${ctx.target} d3 ${scenario.id} profile`);
    if (opened === null) {
      recordNoTime(scenario);
      continue;
    }
    await runOne(scenario, opened);
    await opened.session.close();
  }
}

/** The part of the evidence that lists what this campaign cannot establish. */
export function humanRequired(list = HUMAN) {
  return list.map((property) => ({ property, status: "not executed: needs a person in a branded browser" }));
}

/** Counts by suite from the recorded scenarios, so the report can show D1 and each D3 suite separately. */
export function suiteCounts(scenarios) {
  const out = { d1: { passed: 0, failed: 0 } };
  for (const suite of SUITES) out[`d3-${suite}`] = { passed: 0, failed: 0 };
  for (const scenario of scenarios) {
    const key = scenario.group?.startsWith("d3-") ? scenario.group : "d1";
    if (!out[key]) continue;
    out[key][scenario.status === "passed" ? "passed" : "failed"] += 1;
  }
  return out;
}
