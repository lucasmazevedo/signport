// SPDX-License-Identifier: GPL-3.0-or-later
// The browser driver with a fake `chromium`: the launch options that are handed over and the ownership of the
// created context. Nothing here starts a browser; how a real browser behaves is not shown by these tests.
import { describe, expect, it } from "vitest";
import { createDriver, launchOptions, normalizeVersion } from "../browser/driver.mjs";

const LAUNCH = {
  executablePath: "/tree/chrome",
  profileDir: "/tmp/p",
  extensionDir: "/out/ext",
  headless: true,
  env: { HOME: "/tmp/h" },
};

function fake({ version = "156.0.8078.4", browser, worker = "ok", closeHangs = false } = {}) {
  const calls = { launches: [], closes: 0 };
  const serviceWorker = { on() {}, url: () => `chrome-extension://${"a".repeat(32)}/background.js` };
  const context = {
    browser: () => (browser === null ? null : { version: () => version }),
    serviceWorkers: () => (worker === "ok" ? [serviceWorker] : []),
    waitForEvent: async () => {
      if (worker === "timeout") throw new Error("timeout waiting for the service worker");
      return serviceWorker;
    },
    close: () => {
      calls.closes += 1;
      return closeHangs ? new Promise(() => {}) : Promise.resolve();
    },
  };
  const chromium = {
    launchPersistentContext: async (profile, options) => {
      calls.launches.push({ profile, options });
      return context;
    },
  };
  return { driver: createDriver({ load: async () => ({ chromium }), workerTimeoutMs: 5, closeTimeoutMs: 20 }), calls };
}

describe("launch options", () => {
  it("keeps the sandbox, hands the signals to the runner and loads only the artifact", () => {
    const options = launchOptions(LAUNCH);
    expect(options).toMatchObject({
      executablePath: "/tree/chrome",
      headless: true,
      chromiumSandbox: true,
      handleSIGINT: false,
      handleSIGTERM: false,
      handleSIGHUP: false,
      ignoreDefaultArgs: ["--disable-extensions"],
      args: ["--disable-extensions-except=/out/ext", "--load-extension=/out/ext"],
    });
    expect(JSON.stringify(options)).not.toContain("no-sandbox");
  });
  it("passes exactly those options to playwright for the persistent context", async () => {
    const { driver, calls } = fake();
    await driver.launch(LAUNCH);
    expect(calls.launches).toEqual([{ profile: "/tmp/p", options: launchOptions(LAUNCH) }]);
  });
  it("describes the same launch to the evidence", () => {
    const described = createDriver().describeLaunch();
    expect(described).toMatchObject({
      chromiumSandbox: true,
      handleSIGINT: false,
      handleSIGTERM: false,
      handleSIGHUP: false,
    });
    expect(JSON.stringify(described)).not.toContain("no-sandbox");
  });
});

describe("the browser version", () => {
  it("comes from the Browser object of the launched context", async () => {
    const { driver } = fake({ version: "156.0.8078.4" });
    expect(await (await driver.launch(LAUNCH)).version()).toBe("156.0.8078.4");
  });
  it.each([
    ["Chrome/156.0.8078.4", "156.0.8078.4"],
    ["HeadlessChrome/156.0.8078.4", "156.0.8078.4"],
    ["156.0.8078.4", "156.0.8078.4"],
  ])("normalizes %s", (given, expected) => expect(normalizeVersion(given)).toBe(expected));
  it("fails, and closes the context, when there is no Browser object", async () => {
    const { driver, calls } = fake({ browser: null });
    await expect(driver.launch(LAUNCH)).rejects.toThrow(/no Browser object/);
    expect(calls.closes).toBe(1);
  });
});

describe("a context that cannot become a session is closed", () => {
  it("closes it when the service worker never appears", async () => {
    const { driver, calls } = fake({ worker: "timeout" });
    await expect(driver.launch(LAUNCH)).rejects.toThrow(/service worker/);
    expect(calls.closes).toBe(1);
  });
  it("does not leave a hanging close unbounded", async () => {
    const { driver, calls } = fake({ worker: "timeout", closeHangs: true });
    await expect(driver.launch(LAUNCH)).rejects.toThrow(/service worker/);
    expect(calls.closes).toBe(1);
  });
  it("closes once, whatever the number of close calls, and a close that hangs is bounded", async () => {
    const { driver, calls } = fake();
    const session = await driver.launch(LAUNCH);
    await session.close();
    await session.close();
    expect(calls.closes).toBe(1);
    const hung = fake({ closeHangs: true });
    const second = await hung.driver.launch(LAUNCH);
    await expect(second.close()).rejects.toThrow(/timed out/);
  });
  it("lets a failed launch (no context) propagate without a close", async () => {
    const driver = createDriver({
      load: async () => ({
        chromium: {
          launchPersistentContext: async () => {
            throw new Error("no display");
          },
        },
      }),
    });
    await expect(driver.launch(LAUNCH)).rejects.toThrow(/no display/);
  });
});
