// SPDX-License-Identifier: GPL-3.0-or-later
// The Playwright side of the runner. Not exercised by the unit tests (it needs a browser) and not run in this
// stage: every behaviour here is UNVERIFIED until the separately authorized browser run.
//
// Launch arguments are exactly these. playwright-core adds --no-sandbox unless chromiumSandbox is true, and it is.

const IDS = ["status", "application", "protocol", "platform", "algorithms", "providers", "error"];

export const driver = {
  name: "playwright-core",
  describeLaunch: () => ({
    chromiumSandbox: true,
    ignoreDefaultArgs: ["--disable-extensions"],
    args: ["--disable-extensions-except=<artifact>", "--load-extension=<artifact>"],
    environmentKeys: ["HOME", "PATH", "TMPDIR"],
  }),

  async launch({ executablePath, profileDir, extensionDir, headless, env }) {
    const { chromium } = await import("playwright-core");
    const context = await chromium.launchPersistentContext(profileDir, {
      executablePath,
      headless,
      chromiumSandbox: true,
      env,
      ignoreDefaultArgs: ["--disable-extensions"],
      args: [`--disable-extensions-except=${extensionDir}`, `--load-extension=${extensionDir}`],
    });
    let closed = false;
    const workerErrors = [];
    const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker", { timeout: 25_000 }));
    worker.on("console", (message) => message.type() === "error" && workerErrors.push(message.text()));
    return {
      // A persistent context has no Browser object (context.browser() is null): ask the browser over CDP.
      async version() {
        const page = context.pages()[0] ?? (await context.newPage());
        const cdp = await context.newCDPSession(page);
        const { product } = await cdp.send("Browser.getVersion");
        await cdp.detach();
        return product.replace(/^[A-Za-z]+\//, "");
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
      async close() {
        if (closed) return;
        closed = true;
        await context.close();
      },
    };
  },
};
