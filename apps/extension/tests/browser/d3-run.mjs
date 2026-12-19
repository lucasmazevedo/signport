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
import { deferredEntry, deferredScenarios, executedScenarios, GRANT_MODE } from "./d3-deferred.mjs";
import { D3_AUTO, D3_GRANTED, HUMAN, SUITES } from "./d3-scenarios.mjs";

const SCENARIO_DEADLINE_MS = 90_000;
// All of one target's D3 scenarios together: the supervisor's deadline for the whole run is fixed and shorter than a hang.
const TARGET_BUDGET_MS = 480_000;

export function createChecker() {
  const failures = [];
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const cut = (value) => JSON.stringify(value ?? null).slice(0, 160);
  return {
    failures,
    eq(actual, expected, message) {
      if (!same(actual, expected)) failures.push(`${message}: got ${cut(actual)}, expected ${cut(expected)}`);
    },
    ok(condition, message) {
      if (!condition) failures.push(message);
    },
    match(text, pattern, message) {
      if (!pattern.test(String(text ?? ""))) failures.push(`${message}: ${cut(text)} does not match ${pattern}`);
    },
  };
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
  evidence.grant = "unknown";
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
    const t = createChecker();
    const observed = {};
    let kit = null;
    let timer;
    try {
      // A scenario that hit its deadline left an unfinished body in this browser: the browser is restarted first.
      if (opened.dead) {
        await ctx.reopen(opened);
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
      const build = async () => ({
        ...(await opened.session.kit()),
        host: { trace: () => deps.fs.readTrace(opened.space, scenario.id) },
        observe: (key, value) => {
          observed[key] = value;
        },
      });
      kit = await build();
      kit.restartBrowser = async () => {
        await kit.page?.close().catch(() => {});
        await ctx.reopen(opened);
        const fresh = await build();
        Object.assign(kit, fresh, { restartBrowser: kit.restartBrowser });
        kit.page = await kit.openOptions();
      };
      kit.page = await kit.openOptions();
      const body = scenario.run(kit, t);
      await Promise.race([
        body,
        new Promise((_resolve, reject) => {
          timer = deps.clock.setTimeout(() => reject(new Error("scenario exceeded its deadline")), deadlineMs);
        }),
      ]);
    } catch (error) {
      t.failures.push(`scenario error: ${String(error?.message ?? error).slice(0, 200)}`);
      if (/exceeded its deadline/.test(String(error?.message))) {
        // The orphaned body must not touch the next scenario: close this browser now, reopen it before the next one.
        opened.dead = true;
        await opened.session.close().catch(() => {});
      }
    } finally {
      deps.clock.clearTimeout(timer);
      await kit?.page?.close().catch(() => {});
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
      { observations: Object.keys(observed).length > 0 ? observed : undefined },
    );
    if (Object.keys(observed).length > 0) evidence.observations[scenario.id] = observed;
    return { failures: t.failures, observed };
  }

  // 1. The stateless auto scenarios share one profile: none of them can grant anything.
  const shared = auto.filter((scenario) => !scenario.probe && !scenario.dedicated);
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

  // 3. The granted tier: one fresh profile each, only when the access was really granted.
  for (const scenario of mode === "limited" ? [] : granted) {
    if (ctx.stopped()) break;
    if (evidence.grant !== "granted") {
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
