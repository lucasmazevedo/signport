// SPDX-License-Identifier: GPL-3.0-or-later
// The Playwright side of the runner. The launch options and the ownership of the created context are covered by
// unit tests with a fake `chromium`; the behaviour of a real browser is UNVERIFIED until the separately authorized
// browser run.
//
// Launch arguments are exactly these. playwright-core adds --no-sandbox unless chromiumSandbox is true, and it is.
// playwright-core 1.64.1 installs its own SIGINT, SIGTERM and SIGHUP handlers by default (handleSIGINT,
// handleSIGTERM and handleSIGHUP default to true) and its SIGINT handler ends the process with code 130 as soon
// as the browsers are closed, which would cut the runner's cleanup and evidence short. They are switched off: the
// runner owns the signals. Playwright's `exit` handler, which kills a browser left running, is not optional and
// stays as a safety net.

import { createKit } from "./d3-driver.mjs";

const IDS = ["status", "application", "protocol", "platform", "algorithms", "providers", "error", "source"];
const WORKER_TIMEOUT_MS = 25_000;
const CLOSE_TIMEOUT_MS = 5000;

/** The options handed to chromium.launchPersistentContext, as a pure function so a test can inspect them. */
export function launchOptions({ executablePath, extensionDir, headless, env }) {
  return {
    executablePath,
    headless,
    chromiumSandbox: true,
    handleSIGINT: false,
    handleSIGTERM: false,
    handleSIGHUP: false,
    env,
    ignoreDefaultArgs: ["--disable-extensions"],
    args: [`--disable-extensions-except=${extensionDir}`, `--load-extension=${extensionDir}`],
  };
}

/** "Chrome/156.0.8078.4" and "156.0.8078.4" both give "156.0.8078.4". */
export function normalizeVersion(text) {
  return String(text).replace(/^[A-Za-z ]+\//, "");
}

async function closeBounded(context, timeoutMs) {
  let timer;
  try {
    await Promise.race([
      context.close(),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("closing the browser timed out")), timeoutMs);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * `load` returns { chromium }; tests pass a fake. Once the context exists it is owned here: if it cannot be turned
 * into a usable session (no service worker, no version) it is closed before the error is rethrown, so the runner
 * never has to guess whether a browser is still running on the profile it is about to remove.
 */
export function createDriver({
  load = () => import("playwright-core"),
  workerTimeoutMs = WORKER_TIMEOUT_MS,
  closeTimeoutMs = CLOSE_TIMEOUT_MS,
} = {}) {
  return {
    name: "playwright-core",
    describeLaunch: () => ({
      chromiumSandbox: true,
      handleSIGINT: false,
      handleSIGTERM: false,
      handleSIGHUP: false,
      ignoreDefaultArgs: ["--disable-extensions"],
      args: ["--disable-extensions-except=<artifact>", "--load-extension=<artifact>"],
      environmentKeys: ["HOME", "PATH", "TMPDIR"],
    }),

    async launch({ executablePath, profileDir, extensionDir, headless, env }) {
      const { chromium } = await load();
      const context = await chromium.launchPersistentContext(
        profileDir,
        launchOptions({ executablePath, extensionDir, headless, env }),
      );
      let closed = false;
      const close = async () => {
        if (closed) return;
        closed = true;
        await closeBounded(context, closeTimeoutMs);
      };
      try {
        const workerErrors = [];
        const worker =
          context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker", { timeout: workerTimeoutMs }));
        worker.on("console", (message) => message.type() === "error" && workerErrors.push(message.text()));
        // For a persistent context playwright-core 1.64.1 still hands back the Browser that owns it.
        const browser = context.browser();
        if (!browser) throw new Error("the launched context has no Browser object, so no version can be read");
        const version = normalizeVersion(browser.version());
        let kit = null;
        return {
          version: async () => version,
          // P3-D3: the view of the browser that the options-page scenarios use (see d3-driver.mjs). Built on demand.
          kit: async () => {
            kit ??= await createKit({ context, extensionId: new URL(worker.url()).host });
            return kit;
          },
          origin: async () => `chrome-extension://${new URL(worker.url()).host}`,
          async runPopup({ timeoutMs }) {
            const page = await context.newPage();
            const errors = workerErrors.splice(0);
            page.on("console", (message) => message.type() === "error" && errors.push(message.text()));
            page.on("pageerror", (error) => errors.push(error.message));
            try {
              await page.goto(`chrome-extension://${new URL(worker.url()).host}/popup.html`);
              await page.waitForSelector("body[data-done]", { timeout: timeoutMs });
              const texts = {};
              for (const id of IDS) texts[id] = ((await page.textContent(`#${id}`)) ?? "").trim();
              return { texts, errors };
            } finally {
              await page.close();
            }
          },
          close,
        };
      } catch (error) {
        await close().catch(() => {});
        throw error;
      }
    },
  };
}

export const driver = createDriver();
