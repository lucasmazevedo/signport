#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
// Checks, in a real stock browser with a disposable profile, how the browser ends and what survives, using the campaign's own
// close (windows/browser-control.mjs). Test only: no extension, no permission, no network, no flag beyond the campaign's own.
// What it shows: (1) a CDP disconnection does not end the browser; (2) Browser.close does, and the campaign's proof (no process of
// the profile, profile released) holds; (3) data the browser keeps in memory and commits later (a persistent cookie) survives a
// normal close and is lost by a forced kill shortly after it was written. It does NOT show anything about SignPort's extension or
// its permissions: it shows the class of behaviour that the Windows incident's forced end could belong to.
// Usage: node browser-close-check.mjs --browser <executable> [--headless]
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { monotonicMs } from "./bounded.mjs";
import { closeGracefully, listProcesses, matchProfileProcesses, profileLocked } from "./windows/browser-control.mjs";

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const run = (command, args) => spawnSync(command, args, { encoding: "utf8" });
const COOKIE = {
  name: "d3-check",
  value: "kept",
  expires: Math.floor(Date.now() / 1000) + 3600,
};

async function launch(exe, profile, headless) {
  const port = 9400 + Math.floor(Math.random() * 400);
  const child = spawn(
    exe,
    [
      `--user-data-dir=${profile}`,
      `--remote-debugging-port=${port}`,
      "--no-first-run",
      "--no-default-browser-check",
      ...(headless ? ["--headless=new"] : []),
      "about:blank",
    ],
    { stdio: "ignore", detached: true },
  );
  child.unref();
  for (let waited = 0; ; waited += 200) {
    if (waited >= 30_000) throw new Error("the browser did not open its debugging port");
    if (
      await fetch(`http://127.0.0.1:${port}/json/version`).then(
        (r) => r.ok,
        () => false,
      )
    )
      break;
    await sleep(200);
  }
  return { pid: child.pid, port, browser: await chromium.connectOverCDP(`http://127.0.0.1:${port}`) };
}

const processes = (profile) => matchProfileProcesses(listProcesses(run) ?? [], profile).length;
const cookies = async (session) => {
  const context = session.browser.contexts()[0];
  return (await context.cookies("http://127.0.0.1/")).filter((c) => c.name === COOKIE.name).length;
};

export async function check(exe, headless) {
  const checks = [];
  const note = (name, ok, detail) => checks.push({ name, ok: Boolean(ok), detail });
  const profile = mkdtempSync(join(tmpdir(), "signport-close-"));
  try {
    // 0. the endpoint on the port is the process that was started (the ownership check of the campaign's close)
    let session = await launch(exe, profile, headless);
    const info = await (await session.browser.newBrowserCDPSession()).send("SystemInfo.getProcessInfo");
    const main = info.processInfo.find((entry) => entry.type === "browser");
    note(
      "the debugging endpoint reports the pid of the process that was started",
      main?.id === session.pid,
      `browser pid ${main?.id === session.pid ? "matches" : "differs"}`,
    );

    // 1. disconnecting is not closing
    await session.browser.close(); // for a CDP connection: only the WebSocket
    await sleep(1500);
    note("a CDP disconnection leaves the browser running", processes(profile) > 0, `${processes(profile)} processes`);

    // 2. a normal close, with the campaign's own proof (on the browser that is still running: same profile, new connection)
    session.browser = await chromium.connectOverCDP(`http://127.0.0.1:${session.port}`);
    await session.browser.contexts()[0].addCookies([{ ...COOKIE, url: "http://127.0.0.1/" }]);
    const events = [];
    const began = monotonicMs();
    const closed = await closeGracefully({
      owns: () => processes(profile) > 0,
      now: monotonicMs,
      sleep,
      emit: (kind) => events.push(kind),
      requestClose: async () => {
        const cdp = await session.browser.newBrowserCDPSession();
        await cdp.send("Browser.close").catch((e) => {
          if (!/closed|disconnected|detached/i.test(String(e?.message))) throw e;
        });
      },
      processes: () => processes(profile),
      locked: () => profileLocked(profile),
    });
    note(
      "Browser.close ends every process of the profile and releases it",
      closed.mechanism === "Browser.close" && processes(profile) === 0 && !profileLocked(profile),
      `${monotonicMs() - began} ms; ${events.join(",")}`,
    );

    // 3. what a normal close keeps: the cookie written just before it
    session = await launch(exe, profile, headless);
    note(
      "the cookie written just before a normal close survived it",
      (await cookies(session)) === 1,
      "same profile, new process",
    );

    // 4. what a forced end shortly after a write can lose (a fresh profile, the cookie written, then an immediate forced end)
    await session.browser.contexts()[0].clearCookies();
    await session.browser
      .contexts()[0]
      .addCookies([{ ...COOKIE, name: COOKIE.name, value: "forced", url: "http://127.0.0.1/" }]);
    await sleep(1500);
    for (const entry of listProcesses(run) ?? [])
      if (matchProfileProcesses([entry], profile).length > 0) process.kill(entry.pid, "SIGKILL");
    for (let waited = 0; processes(profile) > 0 && waited < 15_000; waited += 250) await sleep(250);
    rmSync(join(profile, "SingletonLock"), { force: true });
    session = await launch(exe, profile, headless);
    const survived = await cookies(session);
    note("(observation) the cookie written 1.5 s before a forced end", true, survived === 1 ? "survived" : "was lost");
    const cdp = await session.browser.newBrowserCDPSession();
    await cdp.send("Browser.close").catch(() => {});
    for (let waited = 0; processes(profile) > 0 && waited < 20_000; waited += 250) await sleep(250);
    note("the last browser ended normally and left no process", processes(profile) === 0, "");
  } finally {
    for (const entry of listProcesses(run) ?? [])
      if (matchProfileProcesses([entry], profile).length > 0) process.kill(entry.pid, "SIGKILL");
    await sleep(500);
    rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 });
  }
  return checks;
}

async function main() {
  const at = process.argv.indexOf("--browser");
  const exe = at > 0 ? process.argv[at + 1] : undefined;
  if (!exe || !existsSync(exe)) throw new Error("--browser <path of an installed Chromium-based browser>");
  const checks = await check(exe, process.argv.includes("--headless"));
  const ok = checks.every((item) => item.ok);
  process.stdout.write(
    `${JSON.stringify({ evidence: "ending a stock browser: normal close vs forced end; no SignPort extension, no permission", ok, checks }, null, 2)}\n`,
  );
  return ok ? 0 : 1;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  main().then(
    (code) => process.exit(code),
    (error) => {
      process.stderr.write(`${error.stack}\n`);
      process.exit(1);
    },
  );
