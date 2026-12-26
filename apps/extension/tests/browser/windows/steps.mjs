// SPDX-License-Identifier: GPL-3.0-or-later
// The scenarios of the assisted campaign that are not in the automated catalog because they need a person's gesture in the
// browser's own UI. They run through the same executor as the catalog (a clean extension for each, the same recording, a
// deadline), and each states what the person must do before it waits. Everything is MEASURED from the extension afterwards.

import { monotonicMs } from "../bounded.mjs";
import {
  action,
  allow,
  connect,
  diagnostic,
  OperatorTimeout,
  request,
  SITE,
  TEXT,
  trusting,
  verify,
} from "../d3-scenarios.mjs";
import { STEP } from "./matrix.mjs";

export const WAIT_MS = 300_000;
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** What the operator (and the Claude Code driving this) must read. One line, flushed. */
export const say = (message) => process.stdout.write(`ACTION REQUIRED: ${message}\n`);

/** The person's wait for a gesture in the browser's own UI: bounded by its own window, outside the automated budget. */
async function until(k, check, what, timeoutMs = WAIT_MS) {
  const loop = async () => {
    const until = monotonicMs() + timeoutMs;
    while (monotonicMs() < until) {
      if (await check()) return true;
      await pause(1000);
    }
    throw new OperatorTimeout(`timed out waiting for: ${what}`);
  };
  return k.human ? k.human(`gesture: ${what}`, timeoutMs + 5_000, loop, "gesture") : loop();
}

const shot = (k, name) => {
  const dir = process.env.SIGNPORT_D3_EVIDENCE;
  return dir ? k.page.screenshot(`${dir}/${name}.png`) : Promise.resolve();
};

const base = { tier: "granted", world: trusting(SITE), ...request(diagnostic(), action(), action(), action()) };

export const STEP_SCENARIOS = Object.freeze([
  {
    ...base,
    id: STEP.refusal,
    suite: "permissions",
    // Before any grant of this profile: run first (d3-run.mjs), only on a profile never asked (refusalPrecondition).
    tier: "auto",
    preGrant: true,
    async run(k, t) {
      await verify(k, SITE);
      const given = await allow(k, { origin: SITE, expect: "DENY" });
      await shot(k, "refusal");
      if (given.outcome === "none") t.missingHuman("no answer to the native prompt: a timeout is not a refusal");
      t.eq(given.outcome, "refused", "a refused request is reported as refused by the browser");
      t.match(given.text, TEXT.refusedByBrowser, "the page says the browser did not grant access");
      t.noAccess(await k.worker.contains(SITE), "a refused request leaves no access");
      t.eq((await k.worker.approvals()).length, 0, "a refused request leaves no approval");
      t.eq((await k.worker.scripts()).length, 0, "a refused request leaves no script");
    },
  },
  {
    ...base,
    id: STEP.settingsRevoke,
    suite: "reconciliation",
    async run(k, t) {
      await connect(k, t, SITE);
      k.operator?.gesture(
        "agora REMOVA o acesso da extensão ao site nas configurações do navegador (página de extensões, detalhes, acesso a sites).",
      );
      await until(k, async () => !(await k.worker.contains(SITE)), "the access to be removed in the browser settings");
      await k.settle();
      await k.page.close();
      k.page = await k.openOptions();
      await shot(k, "settings-revoke");
      t.eq(
        (await k.worker.approvals()).length,
        0,
        "the approval is deleted when the access is removed in the browser settings",
      );
      t.eq((await k.worker.scripts()).length, 0, "the registered script is removed with it");
      t.eq((await k.page.sites()).length, 0, "the options page lists nothing connected");
    },
  },
  {
    ...base,
    id: STEP.settingsRegrant,
    suite: "reconciliation",
    async run(k, t) {
      await connect(k, t, SITE);
      k.operator?.gesture("REMOVA o acesso ao site nas configurações do navegador.");
      await until(k, async () => !(await k.worker.contains(SITE)), "the access to be removed in the browser settings");
      await k.settle();
      await k.page.close();
      k.page = await k.openOptions();
      t.eq((await k.worker.approvals()).length, 0, "the approval is gone after the removal");
      k.operator?.gesture("agora CONCEDA de novo o acesso ao site nas configurações do navegador (não pela extensão).");
      await until(
        k,
        async () => await k.worker.contains(SITE),
        "the access to be granted again in the browser settings",
      );
      await k.settle();
      await k.page.close();
      k.page = await k.openOptions();
      await shot(k, "settings-regrant");
      t.eq(await k.worker.contains(SITE), true, "the browser holds the access again");
      t.eq((await k.worker.approvals()).length, 0, "an external re-grant does not revive the earlier approval");
      t.eq((await k.worker.scripts()).length, 0, "no script is registered by an external re-grant");
      t.eq((await k.page.sites()).length, 0, "the options page lists nothing connected");
    },
  },
  {
    ...base,
    id: STEP.reload,
    suite: "reconciliation",
    async run(k, t) {
      await connect(k, t, SITE);
      await k.sessionMarker.set();
      k.operator?.gesture("agora clique em RECARREGAR no cartão da extensão, na página de extensões.");
      await until(k, async () => !(await k.sessionMarker.present()), "the extension to be reloaded");
      await k.settle();
      await k.page.close();
      k.page = await k.openOptions();
      await shot(k, "reload");
      t.eq(await k.worker.contains(SITE), true, "the access survives the reload");
      t.eq((await k.worker.approvals()).length, 1, "the approval survives the reload");
      t.eq((await k.worker.scripts()).length, 1, "the script is registered after the reload");
      t.eq((await k.page.sites()).length, 1, "the options page still lists the connected site");
    },
  },
]);
