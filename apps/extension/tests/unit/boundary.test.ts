// SPDX-License-Identifier: GPL-3.0-or-later
import { describe, expect, it, vi } from "vitest";
import { coalesce, internalOperation } from "../../src/lib/internal";

const own = { id: "extension", popupUrl: "chrome-extension://extension/popup.html" };
const popup = { id: own.id, url: own.popupUrl };

const touched: string[] = [];
const listeners: ((message: unknown, sender: object, reply: (value: unknown) => void) => boolean)[] = [];
const native = vi.fn(async () => undefined);
vi.mock("wxt/browser", () => ({
  browser: {
    runtime: new Proxy(
      {
        id: "extension",
        getURL: (path: string) => `chrome-extension://extension${path}`,
        onMessage: { addListener: (listener: (typeof listeners)[number]) => listeners.push(listener) },
        sendNativeMessage: () => native(),
        connectNative: () => native(),
      },
      {
        get(target, property) {
          touched.push(String(property));
          return Reflect.get(target, property);
        },
      },
    ),
  },
}));

describe("internal boundary", () => {
  it.each(["diagnose", "capabilities"])("accepts %s from the popup", (type) => {
    expect(internalOperation({ type }, popup, own)).toBe(type);
  });
  it.each([
    ["another extension", { type: "diagnose" }, { ...popup, id: "other" }],
    ["a content script", { type: "diagnose" }, { id: own.id, url: "https://example.invalid/popup.html" }],
    ["another extension page", { type: "diagnose" }, { id: own.id, url: "chrome-extension://extension/x.html" }],
    ["a popup url with a query", { type: "diagnose" }, { ...popup, url: `${own.popupUrl}?a=1` }],
    ["a frame", { type: "diagnose" }, { ...popup, frameId: 1 }],
    ["no sender url", { type: "diagnose" }, { id: own.id }],
    ["an unknown operation", { type: "signHash" }, popup],
    ["a native action name", { type: "getVersion" }, popup],
    ["an extra member", { type: "diagnose", id: "extension" }, popup],
    ["a forwarded request", { type: "diagnose", payload: {} }, popup],
    ["a string", "diagnose", popup],
    ["null", null, popup],
  ])("refuses %s", (_name, message, sender) => {
    expect(internalOperation(message, sender, own)).toBeNull();
  });

  it("shares one native exchange between concurrent callers, then starts a new one", async () => {
    let runs = 0;
    const run = coalesce(async () => ++runs);
    expect(await Promise.all([run(), run(), run()])).toEqual([1, 1, 1]);
    expect(await run()).toBe(2);
  });
});

describe("service worker", () => {
  it("registers only the internal listener and ignores everyone else", async () => {
    const { default: background } = await import("../../src/entrypoints/background");
    background.main();
    expect(listeners).toHaveLength(1);
    expect(touched.filter((name) => /External|onConnect/.test(name))).toEqual([]);
    const reply = vi.fn();
    const [listener] = listeners;
    expect(listener?.({ type: "diagnose" }, { id: "other", url: own.popupUrl }, reply)).toBe(false);
    expect(listener?.({ type: "signHash" }, popup, reply)).toBe(false);
    expect(native).not.toHaveBeenCalled();
    expect(reply).not.toHaveBeenCalled();
  });
});
