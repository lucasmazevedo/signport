#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
// Checks the ROUTING infrastructure of the synthetic web in a real browser: no extension, no permission, no Desktop, no network.
// It says nothing about what an extension may reach. Usage: node routing-check.mjs --browser <executable> [--headless]
// The browser gets a disposable profile and the options of the assisted campaign only (plus --headless=new when asked).
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { openSynthetic } from "./d3-intercept.mjs";

const SITE = "https://a.example.invalid";
const OTHER = "https://b.example.invalid";

const frameUrls = (node) => [node.frame.url, ...(node.childFrames ?? []).flatMap(frameUrls)];

/** Every check as { name, ok, detail }. `context` is a browser context of a real browser. */
export async function checkRouting(context) {
  const checks = [];
  const check = (name, ok, detail) => checks.push({ name, ok: Boolean(ok), detail });
  const visit = async (name, url, verify) => {
    const web = await openSynthetic(context);
    try {
      await web.goto(url);
      await verify(web);
    } catch (error) {
      check(name, false, String(error?.message ?? error).slice(0, 300));
    } finally {
      await web.page.close().catch(() => {});
    }
  };
  for (const url of [`${SITE}/`, `${SITE}:443/`, `${SITE}:8443/`, "https://sub.a.example.invalid/", `${OTHER}/`])
    await visit(`navigation ${url}`, url, async (web) => {
      const origin = new URL(web.page.url()).origin;
      check(`navigation ${url}`, origin === new URL(url).origin && web.seen.hops[0]?.status === 200, origin);
    });
  await visit("frames", `${SITE}/frames`, async (web) => {
    const urls = frameUrls((await web.cdp.send("Page.getFrameTree")).frameTree);
    check("same-origin iframe", urls.includes(`${SITE}/inner`), urls.join(" "));
    check("cross-origin iframe", urls.includes(`${OTHER}/inner`), urls.join(" "));
    check(
      "every frame document was intercepted",
      [`${SITE}/frames`, `${SITE}/inner`, `${OTHER}/inner`].every((url) =>
        web.seen.hops.some((hop) => hop.url === url && hop.action === "fulfilled"),
      ),
      JSON.stringify(web.seen.hops),
    );
  });
  await visit("redirect", `${SITE}/redirect`, async (web) => {
    const [first, second] = web.seen.hops;
    check("redirect: first request intercepted", first?.url === `${SITE}/redirect` && first.status === 302, first?.url);
    check(
      "redirect: the browser followed an HTTP 302",
      web.seen.redirects.some((r) => r.status === 302 && r.from === `${SITE}/redirect` && r.to === `${OTHER}/`),
      JSON.stringify(web.seen.redirects),
    );
    check("redirect: destination intercepted", second?.url === `${OTHER}/` && second.status === 200, second?.url);
    check("redirect: final origin", new URL(web.page.url()).origin === OTHER, web.page.url());
  });
  await visit("missing route", `${SITE}/`, async (web) => {
    let message = "the navigation did not fail";
    await web.goto("https://unrouted.example.test/").catch((error) => {
      message = error.message;
    });
    check(
      "missing route is blocked and named",
      /no synthetic route for https:\/\/unrouted\.example\.test/.test(message),
      message.slice(0, 200),
    );
  });
  return checks;
}

async function main() {
  const at = process.argv.indexOf("--browser");
  const exe = at > 0 ? process.argv[at + 1] : undefined;
  if (!exe || !existsSync(exe)) throw new Error("--browser <path of an installed Chromium-based browser>");
  const profile = mkdtempSync(join(tmpdir(), "signport-routing-"));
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
      await new Promise((done) => setTimeout(done, 200));
    }
    browser = await chromium.connectOverCDP(`http://127.0.0.1:${readFileSync(active, "utf8").split("\n")[0]}`);
    const checks = await checkRouting(browser.contexts()[0]);
    const ok = checks.every((item) => item.ok);
    process.stdout.write(
      `${JSON.stringify({ evidence: "routing infrastructure only: no extension, no permission", browser: browser.version(), ok, checks: checks.map((c) => (c.ok ? { name: c.name, ok: true } : c)) }, null, 2)}\n`,
    );
    return ok ? 0 : 1;
  } finally {
    await browser?.close().catch(() => {});
    child.kill();
    await new Promise((done) => setTimeout(done, 1000));
    rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 });
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  main().then(
    (code) => process.exit(code),
    (error) => {
      process.stderr.write(`${error.message}\n`);
      process.exit(1);
    },
  );
