#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
// Checks, in a real browser, how Playwright and the browser behave around an extension service worker, and that the campaign's
// worker access (d3-worker.mjs) copes with it. Test only. It loads no extension, grants no permission and uses no network: the
// "candidate" is one of the browser's OWN component extensions (a stock Chrome has several), so the worker is a genuine extension
// service worker, started and stopped by the real browser. What this proves: worker identity, the stop/start observation, the
// fresh execution context, the bounded behaviour of a stopped handle. What it does NOT prove: anything about SignPort's own
// extension, its permissions or its options page (the wake of the candidate is the options page, which a component extension
// does not have: here the registration is started through the DevTools protocol instead).
// Usage: node worker-lifecycle-check.mjs --browser <executable> [--headless]. Disposable profile, no flag beyond the campaign's.
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { createOps, InfrastructureFailure, InfrastructureTimeout } from "./bounded.mjs";
import { candidateMatcher, createWorkerAccess } from "./d3-worker.mjs";

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const idOf = (url) => new URL(url).host;

/** Every check as { name, ok, detail }. `context` is the default browser context of a real, stock browser. */
export async function checkWorkerLifecycle(context) {
  const checks = [];
  const check = (name, ok, detail) => checks.push({ name, ok: Boolean(ok), detail });
  const ops = createOps();
  const readState = async () => ({ origins: [], approvals: 0, scripts: 0, name: chrome.runtime.getManifest().name });

  const extensionWorkers = context.serviceWorkers().filter((worker) => worker.url().startsWith("chrome-extension://"));
  check(
    "the browser lists its own extension workers (no 'first worker' is the candidate)",
    extensionWorkers.length >= 2,
    `${extensionWorkers.length} extension workers`,
  );
  // The candidate: the LAST extension worker that answers, so that "the first worker" would have been another extension.
  let candidate = null;
  for (const worker of [...extensionWorkers].reverse()) {
    const answer = await ops.run("probe", 3000, () => worker.evaluate(() => chrome.runtime.id)).catch(() => null);
    if (answer && answer === idOf(worker.url())) {
      candidate = { id: answer, url: worker.url(), path: new URL(worker.url()).pathname.slice(1) };
      break;
    }
  }
  check("a component extension's worker answers with its runtime id", candidate, candidate?.url ?? "none answered");
  if (!candidate) return checks;
  const first = extensionWorkers[0];
  check("the first listed worker is not the candidate", idOf(first.url()) !== candidate.id, idOf(first.url()));

  // A wake that does what a person's page cannot do for a component extension: ask the browser to start its registration.
  const hostPage = await context.newPage();
  const cdp = await context.newCDPSession(hostPage);
  await cdp.send("ServiceWorker.enable");
  const wake = () =>
    cdp.send("ServiceWorker.startWorker", { scopeURL: `chrome-extension://${candidate.id}/` }).catch(() => {});

  const access = createWorkerAccess({
    context,
    extensionId: candidate.id,
    scriptPath: candidate.path,
    wake,
    readState,
    run: (name, ms, fn) => ops.run(name, ms, fn),
  });
  check(
    "only the candidate's worker matches its identity",
    access.matching().every((w) => idOf(w.url()) === candidate.id),
    "",
  );
  await access.verifyIdentity();

  // Never another extension's worker: an identity with no worker fails with diagnostics instead of borrowing a neighbour's.
  const stranger = createWorkerAccess({
    context,
    extensionId: "p".repeat(32),
    wake: async () => {},
    run: (n, ms, fn) => ops.run(n, ms, fn),
  });
  const refused = await stranger.ensure(600).then(
    () => null,
    (error) => error,
  );
  check(
    "a worker of another extension is never returned",
    refused instanceof InfrastructureFailure && refused.diagnostics.workers.length >= 2,
    String(refused?.message ?? "a worker was returned"),
  );

  // The lifecycle of the candidate's worker, observed through the browser's own report.
  const probe = { cdp: await context.newCDPSession(hostPage), close: async () => {} };
  const life = await access.lifecycle({ openProbe: async () => probe }).then(
    (value) => value,
    (error) => ({
      verified: false,
      error: String(error?.message ?? error).slice(0, 300),
      diagnostics: error?.diagnostics,
    }),
  );
  check(
    "the lifecycle of the candidate's worker was established",
    life.verified === true,
    life.error ?? life.transitions?.join(" > "),
  );
  check(
    "the stop was observed before the start",
    life.transitions?.includes("stopped") && life.transitions.at(-1) === "running",
    life.transitions?.join(" > "),
  );
  check("a new execution context answered", life.epochChanged === true, String(life.epochChanged));

  // A stopped worker keeps its Playwright handle, and an evaluation on it does not return by itself: the bound must.
  const versions = [];
  cdp.on("ServiceWorker.workerVersionUpdated", (event) => {
    for (const v of event.versions) if (candidateMatcher({ extensionId: candidate.id })(v.scriptURL)) versions.push(v);
  });
  await cdp.send("ServiceWorker.disable");
  await cdp.send("ServiceWorker.enable");
  await sleep(300);
  const running = versions.find((v) => v.runningStatus === "running");
  if (running) {
    await cdp.send("ServiceWorker.stopWorker", { versionId: running.versionId });
    for (let waited = 0; !versions.some((v) => v.runningStatus === "stopped") && waited < 5000; waited += 100)
      await sleep(100);
    const handle = access.matching().at(-1);
    check("a stopped worker keeps its handle in the browser's list", Boolean(handle), String(access.matching().length));
    const outcome = await ops
      .run("stale evaluate", 1500, () => handle.evaluate(() => 1))
      .then(
        () => "answered",
        (error) =>
          error instanceof InfrastructureTimeout
            ? "bounded: timed out as an infrastructure timeout"
            : String(error.message).slice(0, 80),
      );
    check(
      "an evaluation on a stopped worker is cut off by its bound (it would otherwise stay pending)",
      /^bounded/.test(outcome),
      outcome,
    );
    await wake();
    const answer = await ops
      .run("evaluate after wake", 20_000, () => handle.evaluate(() => chrome.runtime.id))
      .catch((error) => String(error.message));
    check("after the start, the same handle answers again, in a new context", answer === candidate.id, String(answer));
  } else
    check(
      "a running version of the candidate was reported",
      false,
      JSON.stringify(versions.map((v) => v.runningStatus)),
    );
  await hostPage.close().catch(() => {});
  return checks;
}

async function main() {
  const at = process.argv.indexOf("--browser");
  const exe = at > 0 ? process.argv[at + 1] : undefined;
  if (!exe || !existsSync(exe)) throw new Error("--browser <path of an installed Chromium-based browser>");
  const profile = mkdtempSync(join(tmpdir(), "signport-worker-"));
  const child = spawn(
    exe,
    [
      `--user-data-dir=${profile}`,
      "--remote-debugging-port=0",
      "--no-first-run",
      "--no-default-browser-check",
      ...(process.argv.includes("--headless") ? ["--headless=new"] : []),
      "about:blank",
    ],
    { stdio: "ignore" },
  );
  let browser = null;
  try {
    const active = join(profile, "DevToolsActivePort");
    for (let waited = 0; !(existsSync(active) && readFileSync(active, "utf8").includes("\n")); waited += 200) {
      if (waited >= 30_000) throw new Error("the browser did not open its debugging port");
      await sleep(200);
    }
    browser = await chromium.connectOverCDP(`http://127.0.0.1:${readFileSync(active, "utf8").split("\n")[0]}`);
    await sleep(1500); // the component extensions start their workers shortly after the browser
    const checks = await checkWorkerLifecycle(browser.contexts()[0]);
    const ok = checks.every((item) => item.ok);
    process.stdout.write(
      `${JSON.stringify({ evidence: "extension service worker lifecycle in a stock browser: no SignPort extension, no permission", browser: browser.version(), ok, checks }, null, 2)}\n`,
    );
    return ok ? 0 : 1;
  } finally {
    await browser?.close().catch(() => {});
    child.kill();
    await sleep(1000);
    rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 });
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  main().then(
    (code) => process.exit(code),
    (error) => {
      process.stderr.write(`${error.stack}\n`);
      process.exit(1);
    },
  );
