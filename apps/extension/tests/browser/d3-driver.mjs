// SPDX-License-Identifier: GPL-3.0-or-later
// The browser side of the P3-D3 scenarios (Playwright + the DevTools protocol of the launched browser). Test only.
// What it does, and what it deliberately does not:
//   - it opens the REAL options page of the artifact and drives it with input events, like a person would;
//   - it answers the https pages of a synthetic host name INSIDE the browser by request interception (d3-intercept.mjs):
//     nothing leaves the machine, no certificate is trusted, no TLS check is turned off, and no browser flag is added;
//   - it reads, from the service worker, what the browser says about permissions, registered scripts and storage, and
//     observes from outside which frames the extension can script and where the bridge script was injected;
//   - it does NOT click the native permission prompt (a stock browser may not let automation do that); whatever the
//     browser does with the request is observed, and the granted tier of the scenarios runs only when it granted.
// UNVERIFIED against a real browser until the separately authorized run: every assumption below is about the
// DevTools protocol and the extension APIs of the approved Chrome for Testing, and a wrong one fails a scenario
// with a bounded message, never a silent pass.

import { LIMITS, monotonicMs, withTimeout } from "./bounded.mjs";
import { openSynthetic } from "./d3-intercept.mjs";
import { createWorkerAccess } from "./d3-worker.mjs";

const POLL_MS = 100;
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** The match pattern the extension asks for: the exact origin with an explicit port (443 for the default). */
export function patternOf(origin) {
  const url = new URL(origin);
  return `${url.protocol}//${url.hostname}:${url.port || "443"}/*`;
}

function frameList(node) {
  const here = [{ id: node.frame.id, url: node.frame.url }];
  return here.concat((node.childFrames ?? []).flatMap(frameList));
}

/**
 * `extensionId` is the verified identity of the candidate; `scriptPath` (the manifest's service worker) and `expect` ({ name,
 * version } of its manifest) tighten the check of every worker handle. `run(operation, ms, fn)` bounds an operation (see
 * bounded.mjs); without one a plain timer is used.
 */
export async function createKit({ context, extensionId, scriptPath, expect, run = withTimeout, onStep }) {
  const extensionOrigin = `chrome-extension://${extensionId}`;
  const quiet = (operation, fn) => run(operation, LIMITS.operation, fn).catch(() => {});
  const wake = async () => {
    const page = await run("wake.newPage", LIMITS.navigation, () => context.newPage());
    try {
      await run("wake.goto", LIMITS.navigation, () => page.goto(`${extensionOrigin}/options.html`));
      await run("wake.ready", LIMITS.operation, () => page.waitForSelector("body[data-done]", { timeout: 12_000 }));
    } finally {
      await quiet("wake.close", () => page.close());
    }
  };
  const access = createWorkerAccess({ context, extensionId, scriptPath, expect, wake, run, onStep });
  const inWorker = (fn, arg) => access.evaluate(fn, arg);

  function optionsPage(page) {
    const errors = [];
    page.on("console", (message) => message.type() === "error" && errors.push(message.text().slice(0, 160)));
    page.on("pageerror", (error) => errors.push(String(error.message).slice(0, 160)));
    const text = async (selector) =>
      ((await page.textContent(selector, { timeout: 2_000 }).catch(() => "")) ?? "").trim();
    return {
      errors,
      fill: (selector, value) => page.fill(selector, value),
      click: (selector) => page.click(selector),
      dblclick: (selector) => page.dblclick(selector),
      text,
      visible: (selector) => page.locator(selector).isVisible(),
      async waitForText(selector, pattern, timeoutMs = 10_000) {
        // Real elapsed time: a read that takes long must not stretch the person's window past its outer bound.
        const until = monotonicMs() + timeoutMs;
        while (monotonicMs() <= until) {
          const seen = await text(selector);
          if (pattern.test(seen)) return seen;
          await pause(POLL_MS);
        }
        return null;
      },
      sites: () =>
        page.$$eval("#sites li.site", (items) =>
          items.map((item) => ({
            origin: item.querySelector(".origin")?.textContent ?? "",
            state: item.children[1]?.textContent ?? "",
          })),
        ),
      send: (message) =>
        page.evaluate((m) => chrome.runtime.sendMessage(m), message).catch((e) => ({ error: String(e) })),
      screenshot: (path) => page.screenshot({ path }).catch(() => {}),
      close: () => page.close(),
      raw: page,
    };
  }

  const openOptions = async () => {
    const page = await run("options.newPage", LIMITS.navigation, () => context.newPage());
    try {
      await run("options.goto", LIMITS.navigation, () => page.goto(`${extensionOrigin}/options.html`));
      await run("options.ready", LIMITS.navigation, () => page.waitForSelector("body[data-done]", { timeout: 25_000 }));
    } catch (error) {
      await quiet("options.close", () => page.close());
      throw error;
    }
    return optionsPage(page);
  };

  const web = {
    async open(url) {
      const idsBefore = await inWorker(async () => (await chrome.tabs.query({})).map((tab) => tab.id));
      const { page, cdp, seen, goto } = await openSynthetic(context);
      const worlds = [];
      cdp.on("Runtime.executionContextCreated", ({ context: created }) => worlds.push(created));
      await cdp.send("Runtime.enable");
      await cdp.send("Page.enable");
      await goto(url);
      await page.bringToFront();
      return {
        /** Another navigation of the same tab: the worlds of the earlier document are not this one's. */
        async navigate(next) {
          worlds.length = 0;
          await goto(next);
        },
        async probe() {
          const tree = frameList((await cdp.send("Page.getFrameTree")).frameTree);
          const urlOf = (id) => tree.find((frame) => frame.id === id)?.url ?? "";
          const injected = worlds
            .filter(
              (world) => world.auxData?.type === "isolated" && String(world.origin ?? "").startsWith(extensionOrigin),
            )
            .map((world) => urlOf(world.auxData.frameId))
            .filter(Boolean);
          // The tab is the ONE tab that did not exist before this page was opened: never "the active one".
          const scriptable = await inWorker(async (before) => {
            const fresh = (await chrome.tabs.query({})).map((tab) => tab.id).filter((id) => !before.includes(id));
            if (fresh.length !== 1) return { error: `expected one new tab, found ${fresh.length}` };
            try {
              const results = await chrome.scripting.executeScript({
                target: { tabId: fresh[0], allFrames: true },
                func: () => location.href,
              });
              return { frames: results.map((result) => result.result), tabId: fresh[0] };
            } catch (error) {
              return { frames: [], tabId: fresh[0], refused: String(error?.message ?? error).slice(0, 160) };
            }
          }, idsBefore);
          if (scriptable.error) throw new Error(scriptable.error);
          return {
            scriptable: scriptable.frames,
            refused: scriptable.refused,
            tabId: scriptable.tabId,
            injected,
            finalOrigin: new URL(page.url()).origin,
            pageRuntime: await page.evaluate(() => typeof globalThis.chrome?.runtime?.sendMessage),
            hops: [...seen.hops],
            redirects: [...seen.redirects],
            frames: frameList((await cdp.send("Page.getFrameTree")).frameTree).map((frame) => frame.url),
          };
        },
        close: async () => {
          await cdp.detach().catch(() => {});
          await page.close();
        },
      };
    },
  };

  return {
    extensionId,
    openOptions,
    web,
    worker: {
      manifest: () => inWorker(() => chrome.runtime.getManifest()),
      id: () => inWorker(() => chrome.runtime.id),
      permissions: () => inWorker(() => chrome.permissions.getAll()),
      contains: (origin) =>
        inWorker((pattern) => chrome.permissions.contains({ origins: [pattern] }), patternOf(origin)),
      containsPattern: (pattern) => inWorker((p) => chrome.permissions.contains({ origins: [p] }), pattern),
      scripts: () => inWorker(() => chrome.scripting.getRegisteredContentScripts()),
      approvals: async () => {
        const stored = (await inWorker(() => chrome.storage.local.get("approvals"))).approvals;
        return Array.isArray(stored) ? stored : Object.values(stored ?? {});
      },
    },
    /** Gives the next scenario a clean extension in the SAME browser: no granted pattern, no approval, no registered script. */
    resetExtension: () =>
      inWorker(async () => {
        const held = await chrome.permissions.getAll();
        for (const origin of held.origins ?? [])
          await chrome.permissions.remove({ origins: [origin] }).catch(() => false);
        await chrome.storage.local.clear();
        await chrome.storage.session.clear().catch(() => {});
        await chrome.scripting.unregisterContentScripts().catch(() => {});
        // What is left, so the caller can refuse to start a scenario on a dirty extension.
        const after = await chrome.permissions.getAll();
        const stored = (await chrome.storage.local.get("approvals")).approvals;
        return {
          origins: after.origins ?? [],
          approvals: Array.isArray(stored) ? stored : Object.values(stored ?? {}),
          scripts: await chrome.scripting.getRegisteredContentScripts(),
        };
      }),
    /** The service worker's own session storage: it is wiped when the extension is reloaded, which makes a reload observable. */
    sessionMarker: {
      set: () => inWorker(() => chrome.storage.session.set({ d3marker: 1 })),
      present: async () => Boolean((await inWorker(() => chrome.storage.session.get("d3marker"))).d3marker),
    },
    async popupSend(message) {
      const page = await run("popup.newPage", LIMITS.navigation, () => context.newPage());
      try {
        await run("popup.goto", LIMITS.navigation, () => page.goto(`${extensionOrigin}/popup.html`));
        const hasRuntime = await run("popup.runtime", LIMITS.operation, () =>
          page.evaluate(() => typeof chrome?.runtime?.sendMessage === "function"),
        );
        if (!hasRuntime) return { loaded: false };
        const answer = await run("popup.send", LIMITS.operation, () =>
          page.evaluate((m) => chrome.runtime.sendMessage(m), message).catch((e) => ({ error: String(e) })),
        );
        return { loaded: true, answer };
      } finally {
        await quiet("popup.close", () => page.close());
      }
    },
    settle: () => pause(1500),
    async removePermissionOutsideManager(origin) {
      const page = await openOptions();
      try {
        // The browser API itself, from the options page, not the extension's own revoke path.
        return await run("permissions.remove", LIMITS.operation, () =>
          page.raw.evaluate((pattern) => chrome.permissions.remove({ origins: [pattern] }), patternOf(origin)),
        );
      } finally {
        await quiet("options.close", () => page.close());
      }
    },
    async grantOutsideManager(origin, waitMs = 20_000) {
      const page = await openOptions();
      let cdp = null;
      try {
        cdp = await run("grant.cdp", LIMITS.operation, () => context.newCDPSession(page.raw));
        // The native prompt is a person's: this wait is theirs, and it is the only one in this function that is.
        return await run("grant.request", waitMs + 5_000, () =>
          Promise.race([
            cdp
              .send("Runtime.evaluate", {
                expression: `chrome.permissions.request({ origins: [${JSON.stringify(patternOf(origin))}] })`,
                awaitPromise: true,
                userGesture: true,
                returnByValue: true,
              })
              .then((reply) => reply.result?.value ?? `error: ${reply.exceptionDetails?.text ?? "no value"}`),
            pause(waitMs).then(() => "no answer"),
          ]),
        );
      } finally {
        if (cdp) await quiet("grant.detach", () => cdp.detach());
        await quiet("options.close", () => page.close());
      }
    },
    /** Restarts the candidate's service worker and establishes the lifecycle (see d3-worker.mjs). */
    restartWorker: () =>
      access.lifecycle({
        openProbe: async () => {
          const page = await openOptions();
          try {
            const cdp = await run("lifecycle.cdp", LIMITS.operation, () => context.newCDPSession(page.raw));
            return { cdp, close: () => page.close() };
          } catch (error) {
            await quiet("options.close", () => page.close());
            throw error;
          }
        },
      }),
    /** The runtime identity of the candidate's worker, checked again (after a browser restart, before continuing). */
    verifyIdentity: () => access.verifyIdentity(),
  };
}
