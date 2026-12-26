// SPDX-License-Identifier: GPL-3.0-or-later
// DIAGNOSTIC ONLY: what the extension holds after the browser was ended abruptly (a crash, a power loss). It is not W20, it is not
// part of the official matrix and it is never run by the campaign unless the maintainer starts it on purpose with
// `--diagnostic --abrupt-diagnostic --group abrupt`. The abrupt end is a forced end of a process the campaign proved to be its own.
//
// What is judged is SAFETY, not persistence: after a crash the browser may have lost a grant it had not yet written, and the
// extension then holds LESS than before (a conservative loss: the person connects again). What must never happen is MORE: an
// origin, an approval or a registered script that was not held before, a removal that is undone, an old operation resumed.
import { connect, diagnostic, observePersistence, request, SITE, trusting } from "./d3-scenarios.mjs";

const set = (list) => new Set((list ?? []).map((item) => JSON.stringify(item)));
const lacking = (reference, held) =>
  [...set(held)].filter((item) => !set(reference).has(item)).map((item) => JSON.parse(item));

/** What is held now that was not held before (widened), and what was held before and is gone (lost). Pure. */
export function classifyAbrupt(before, after) {
  // A property that could not be read is unknown, never safe: nothing is concluded from it.
  const unreadable = [before, after].some((seen) =>
    ["approvals", "origins", "scripts"].some((key) => !Array.isArray(seen?.[key])),
  );
  if (unreadable) return { widened: [], lost: [], verdict: "unknown" };
  const pick = (seen) => ({
    approvals: seen.approvals ?? [],
    origins: seen.origins ?? [],
    scripts: (seen.scripts ?? []).map((script) => script.matches ?? []),
  });
  const a = pick(before);
  const b = pick(after);
  const widened = [];
  const lost = [];
  for (const kind of ["approvals", "origins", "scripts"]) {
    widened.push(...lacking(a[kind], b[kind]).map((item) => ({ kind, item })));
    lost.push(...lacking(b[kind], a[kind]).map((item) => ({ kind, item })));
  }
  return {
    widened,
    lost,
    verdict: widened.length > 0 ? "widened" : lost.length > 0 ? "conservative-loss" : "unchanged",
  };
}

const judge = (t, k, before, after, note) => {
  const result = classifyAbrupt(before, after);
  k.event?.("abrupt-classification", {
    note,
    verdict: result.verdict,
    lost: result.lost.length,
    widened: result.widened.length,
  });
  if (result.verdict === "unknown")
    t.fail(`${note}: a property could not be read, so nothing can be concluded about the abrupt end`, "infrastructure");
  if (result.widened.length > 0)
    t.fail(
      `${note}: the extension holds more after the abrupt end than before: ${JSON.stringify(result.widened)}`,
      "security-violation",
    );
  return result;
};

export const ABRUPT_SCENARIOS = Object.freeze([
  {
    id: "abrupt: a connection after an abrupt end of the browser is never wider",
    suite: "reconciliation",
    tier: "granted",
    world: trusting(SITE),
    ...request(diagnostic()),
    async run(k, t) {
      await connect(k, t, SITE);
      const before = await observePersistence(k, "before-abrupt-end", SITE);
      await k.restartBrowser({ abrupt: true });
      const after = await observePersistence(k, "after-abrupt-end", SITE);
      judge(t, k, before, after, "connected site");
    },
  },
  {
    id: "abrupt: a removal is not undone by an abrupt end of the browser",
    suite: "reconciliation",
    tier: "granted",
    world: trusting(SITE),
    ...request(diagnostic()),
    async run(k, t) {
      await connect(k, t, SITE);
      await k.page.click("#remove");
      await k.page.click("#confirm-go");
      const done = await k.page.waitForText("#confirm-result", /./, 30_000);
      t.ok(Boolean(done), "the removal finished before the browser was ended");
      const before = await observePersistence(k, "before-abrupt-end", SITE);
      t.eq(before.permissionHeld, false, "the access is gone before the abrupt end");
      await k.restartBrowser({ abrupt: true });
      const after = await observePersistence(k, "after-abrupt-end", SITE);
      judge(t, k, before, after, "removed site");
      t.eq(after.permissionHeld, false, "the removed access did not come back");
      t.eq(after.approvals?.length, 0, "the removed approval did not come back");
    },
  },
]);
