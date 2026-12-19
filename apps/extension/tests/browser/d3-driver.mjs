// SPDX-License-Identifier: GPL-3.0-or-later
// The browser side of the P3-D3 scenarios (Playwright + the DevTools protocol of the launched browser). Test only.
// What it does, and what it deliberately does not:
//   - it opens the REAL options page of the artifact and drives it with input events, like a person would;
//   - it answers the https pages of a synthetic host name INSIDE the browser by request interception: nothing leaves
//     the machine, no certificate is trusted, no TLS check is turned off, and no browser flag is added;
//   - it reads, from the service worker, what the browser says about permissions, registered scripts and storage, and
//     observes from outside which frames the extension can script and where the inert script was injected;
//   - it does NOT click the native permission prompt (a stock browser may not let automation do that); whatever the
//     browser does with the request is observed, and the granted tier of the scenarios runs only when it granted.
// UNVERIFIED against a real browser until the separately authorized run: every assumption below is about the
// DevTools protocol and the extension APIs of the approved Chrome for Testing, and a wrong one fails a scenario
// with a bounded message, never a silent pass.

const SYNTHETIC = /^https:\/\/([a-z0-9-]+\.)*example\.invalid(:\d+)?\//;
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

/** What a synthetic page answers: a plain page, a page with two subframes, and a redirect to another origin. */
export function synthetic(url) {
  const { pathname } = new URL(url);
  if (pathname === "/redirect") return { status: 302, headers: { location: "https://b.example.invalid/" }, body: "" };
  const body =
    pathname === "/frames"
      ? '<!doctype html><title>frames</title><iframe src="/inner"></iframe><iframe src="https://b.example.invalid/inner"></iframe>'
      : "<!doctype html><title>synthetic</title><p>synthetic</p>";
  return { status: 200, headers: { "content-type": "text/html; charset=utf-8" }, body };
}

export async function createKit({ context, extensionId }) {
  const extensionOrigin = `chrome-extension://${extensionId}`;
  await context.route(SYNTHETIC, (route) => route.fulfill(synthetic(route.request().url())));

  const wake = async () => {
    const page = await context.newPage();
    try {
      await page.goto(`${extensionOrigin}/options.html`);
      await page.waitForSelector("body[data-done]", { timeout: 15_000 });
    } finally {
      await page.close();
    }
  };
  const worker = async () => {
    const found = context.serviceWorkers()[0];
    if (found) return found;
    const arrival = context.waitForEvent("serviceworker", { timeout: 15_000 });
    await wake();
    return arrival;
  };
  const inWorker = async (fn, arg) => (await worker()).evaluate(fn, arg);

  function optionsPage(page) {
    const errors = [];
    page.on("console", (message) => message.type() === "error" && errors.push(message.text().slice(0, 160)));
    page.on("pageerror", (error) => errors.push(String(error.message).slice(0, 160)));
    const text = async (selector) => ((await page.textContent(selector).catch(() => "")) ?? "").trim();
    return {
      errors,
      fill: (selector, value) => page.fill(selector, value),
      click: (selector) => page.click(selector),
      dblclick: (selector) => page.dblclick(selector),
      text,
      visible: (selector) => page.locator(selector).isVisible(),
      async waitForText(selector, pattern, timeoutMs = 10_000) {
        for (let waited = 0; waited <= timeoutMs; waited += POLL_MS) {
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
      close: () => page.close(),
      raw: page,
    };
  }

  const openOptions = async () => {
    const page = await context.newPage();
    await page.goto(`${extensionOrigin}/options.html`);
    await page.waitForSelector("body[data-done]", { timeout: 25_000 });
    return optionsPage(page);
  };

  const web = {
    async open(url) {
      const idsBefore = await inWorker(async () => (await chrome.tabs.query({})).map((tab) => tab.id));
      const page = await context.newPage();
      const cdp = await context.newCDPSession(page);
      const worlds = [];
      cdp.on("Runtime.executionContextCreated", ({ context: created }) => worlds.push(created));
      await cdp.send("Runtime.enable");
      await cdp.send("Page.enable");
      await page.goto(url, { waitUntil: "load" });
      await page.bringToFront();
      return {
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
    openOptions,
    web,
    worker: {
      manifest: () => inWorker(() => chrome.runtime.getManifest()),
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
      const page = await context.newPage();
      try {
        await page.goto(`${extensionOrigin}/popup.html`);
        const hasRuntime = await page.evaluate(() => typeof chrome?.runtime?.sendMessage === "function");
        if (!hasRuntime) return { loaded: false };
        const answer = await page
          .evaluate((m) => chrome.runtime.sendMessage(m), message)
          .catch((e) => ({ error: String(e) }));
        return { loaded: true, answer };
      } finally {
        await page.close();
      }
    },
    settle: () => pause(1500),
    async removePermissionOutsideManager(origin) {
      const page = await openOptions();
      try {
        // The browser API itself, from the options page, not the extension's own revoke path.
        return await page.raw.evaluate(
          (pattern) => chrome.permissions.remove({ origins: [pattern] }),
          patternOf(origin),
        );
      } finally {
        await page.close();
      }
    },
    async grantOutsideManager(origin) {
      const page = await openOptions();
      try {
        const cdp = await context.newCDPSession(page.raw);
        const answer = await Promise.race([
          cdp
            .send("Runtime.evaluate", {
              expression: `chrome.permissions.request({ origins: [${JSON.stringify(patternOf(origin))}] })`,
              awaitPromise: true,
              userGesture: true,
              returnByValue: true,
            })
            .then((reply) => reply.result?.value ?? `error: ${reply.exceptionDetails?.text ?? "no value"}`),
          pause(Number(globalThis.process?.env?.SIGNPORT_D3_PROMPT_WAIT_MS) || 20_000).then(() => "no answer"),
        ]);
        await cdp.detach().catch(() => {});
        return answer;
      } finally {
        await page.close();
      }
    },
    async restartWorker() {
      const page = await openOptions();
      try {
        const cdp = await context.newCDPSession(page.raw);
        await cdp.send("ServiceWorker.enable");
        await cdp.send("ServiceWorker.stopAllWorkers");
        await cdp.detach().catch(() => {});
      } finally {
        await page.close();
      }
      for (let waited = 0; context.serviceWorkers().length > 0; waited += POLL_MS) {
        if (waited >= 10_000) throw new Error("the service worker did not stop");
        await pause(POLL_MS);
      }
      await wake();
    },
  };
}
