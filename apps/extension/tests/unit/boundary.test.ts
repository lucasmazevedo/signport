// SPDX-License-Identifier: GPL-3.0-or-later
import { describe, expect, it, vi } from "vitest";
import { coalesce, internalOperation, MAX_CALLERS } from "../../src/lib/internal";

const own = { id: "extension", popupUrl: "chrome-extension://extension/popup.html" };
const popup = { id: own.id, url: own.popupUrl };
const options = {
  id: own.id,
  url: "chrome-extension://extension/options.html",
  origin: "chrome-extension://extension",
  frameId: 0,
};

const touched: string[] = [];
const listeners: ((message: unknown, sender: object, reply: (value: unknown) => void) => boolean)[] = [];
const ports: ((port: unknown) => void)[] = [];
const lifecycle: Record<string, (() => void)[]> = {};
const store = vi.fn(async () => ({}));
const native = vi.fn(async () => undefined);
const event = (name: string) => ({
  addListener: (listener: () => void) => {
    lifecycle[name] = [...(lifecycle[name] ?? []), listener];
  },
});
vi.mock("wxt/browser", () => ({
  browser: {
    runtime: new Proxy(
      {
        id: "extension",
        getURL: (path: string) => `chrome-extension://extension${path}`,
        onMessage: { addListener: (listener: (typeof listeners)[number]) => listeners.push(listener) },
        onInstalled: event("installed"),
        onStartup: event("startup"),
        onConnect: { addListener: (listener: (typeof ports)[number]) => ports.push(listener) },
        getManifest: () => ({ version: "0.0.1" }),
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
    storage: { local: { get: () => store(), set: async () => undefined } },
    permissions: {
      onRemoved: event("permissionRemoved"),
      onAdded: event("permissionAdded"),
      contains: async () => false,
      remove: async () => false,
    },
    scripting: {
      registerContentScripts: async () => undefined,
      unregisterContentScripts: async () => undefined,
      getRegisteredContentScripts: async () => [],
    },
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
    expect(touched.filter((name) => /External/.test(name))).toEqual([]);
    // The one port listener is the page bridge of this extension's own content script.
    expect(ports).toHaveLength(1);
    const reply = vi.fn();
    const [listener] = listeners;
    expect(listener?.({ type: "diagnose" }, { id: "other", url: own.popupUrl }, reply)).toBe(false);
    expect(listener?.({ type: "signHash" }, popup, reply)).toBe(false);
    expect(native).not.toHaveBeenCalled();
    expect(reply).not.toHaveBeenCalled();
  });

  it("refuses excess callers through the listener and answers every accepted caller once", async () => {
    vi.useFakeTimers();
    try {
      native.mockImplementation(() => new Promise(() => {}));
      const { default: background } = await import("../../src/entrypoints/background");
      listeners.length = 0;
      background.main();
      const [listener] = listeners;
      const replies: { code: string }[][] = [];
      for (let i = 0; i < MAX_CALLERS + 2; i += 1) {
        const mine: { code: string }[] = [];
        replies.push(mine);
        expect(listener?.({ type: "diagnose" }, popup, (value) => mine.push(value as { code: string }))).toBe(true);
      }
      // Excess callers are answered at once, never queued.
      expect(replies.slice(MAX_CALLERS).map((mine) => mine.map((reply) => reply.code))).toEqual([
        ["RATE_LIMITED"],
        ["RATE_LIMITED"],
      ]);
      await vi.advanceTimersByTimeAsync(10_000);
      expect(replies.slice(0, MAX_CALLERS).map((mine) => mine.map((reply) => reply.code))).toEqual(
        Array(MAX_CALLERS).fill(["TIMEOUT"]),
      );
      // The browser call is still unresolved: the next diagnostic is refused without a second native call.
      const callsBefore = native.mock.calls.length;
      const again: { code: string }[] = [];
      listener?.({ type: "diagnose" }, popup, (value) => again.push(value as { code: string }));
      await vi.advanceTimersByTimeAsync(0);
      expect(again.map((reply) => reply.code)).toEqual(["RATE_LIMITED"]);
      expect(native.mock.calls.length).toBe(callsBefore);
    } finally {
      vi.useRealTimers();
      native.mockImplementation(async () => undefined);
    }
  });
});

describe("service worker, sites", () => {
  async function start() {
    const { default: background } = await import("../../src/entrypoints/background");
    listeners.length = 0;
    for (const name of Object.keys(lifecycle)) lifecycle[name] = [];
    ports.length = 0;
    background.main();
    const [listener] = listeners;
    if (!listener) throw new Error("no listener");
    return listener;
  }

  it("answers the options page about an origin it refuses, without any native call", async () => {
    const listener = await start();
    const replies: unknown[] = [];

    expect(
      listener({ type: "check", origin: "http://a.example.invalid" }, options, (value) => replies.push(value)),
    ).toBe(true);
    await vi.waitFor(() => expect(replies).toHaveLength(1));

    expect(replies[0]).toMatchObject({ ok: false, code: "ORIGIN_INVALID", problem: "not-https" });
    expect(native).not.toHaveBeenCalled();
  });

  it.each([
    [
      "a content script",
      { id: own.id, url: "https://a.example.invalid/", origin: "https://a.example.invalid", frameId: 0 },
    ],
    ["the popup", { ...popup, origin: "chrome-extension://extension", frameId: 0 }],
    ["another extension", { ...options, id: "other" }],
    ["a frame of the options page", { ...options, frameId: 2 }],
  ])("ignores a management request from %s, with no answer and nothing done", async (_name, sender) => {
    const listener = await start();
    const reply = vi.fn();
    store.mockClear();

    for (const type of ["approve", "revoke", "check"]) {
      expect(listener({ type, origin: "https://a.example.invalid" }, sender, reply)).toBe(false);
    }
    expect(listener({ type: "list" }, sender, reply)).toBe(false);

    expect(reply).not.toHaveBeenCalled();
    expect(store).not.toHaveBeenCalled();
    expect(native).not.toHaveBeenCalled();
  });

  it("reconciles at install, start-up and whenever a permission is added or removed", async () => {
    await start();
    for (const name of ["installed", "startup", "permissionRemoved", "permissionAdded"]) {
      store.mockClear();
      expect(lifecycle[name], name).toHaveLength(1);

      lifecycle[name]?.[0]?.();

      await vi.waitFor(() => expect(store, name).toHaveBeenCalled());
    }
  });

  it("registers no other message listener and no external one", async () => {
    await start();
    expect(listeners).toHaveLength(1);
    expect(touched.filter((name) => /External/.test(name))).toEqual([]);
    // The one port listener is the page bridge of this extension's own content script.
    expect(ports).toHaveLength(1);
  });
});

describe("service worker, page bridge", () => {
  async function connect(name: string, sender: object) {
    const { default: background } = await import("../../src/entrypoints/background");
    ports.length = 0;
    background.main();
    const received: ((message: unknown) => void)[] = [];
    const dropped: (() => void)[] = [];
    const port = {
      name,
      sender,
      posted: [] as { error?: { code: string } }[],
      disconnects: 0,
      onMessage: { addListener: (listener: (message: unknown) => void) => received.push(listener) },
      onDisconnect: { addListener: (listener: () => void) => dropped.push(listener) },
      postMessage(message: { error?: { code: string } }) {
        this.posted.push(message);
      },
      disconnect() {
        this.disconnects += 1;
      },
    };
    ports[0]?.(port);
    const deliver = (message: unknown) => {
      for (const listener of received) listener(message);
    };
    const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
    const drop = () => {
      for (const listener of dropped) listener();
    };
    return { port, received, deliver, settle, drop };
  }
  const page = {
    id: "extension",
    origin: "https://app.example",
    url: "https://app.example/",
    frameId: 0,
    tab: { id: 1 },
  };
  const message = {
    channel: "signport",
    version: 1,
    direction: "request",
    requestId: "00000000-0000-4000-8000-000000000001",
    operation: "selectCertificate",
    payload: {},
  };

  it("ignores a port of another name", async () => {
    const world = await connect("other", page);
    expect(world.received).toEqual([]);
  });
  it("answers one request per port and reaches no host for an origin that is not approved", async () => {
    const calls = native.mock.calls.length;
    const world = await connect("signport-bridge", page);
    world.deliver(message);
    world.deliver(message);
    await world.settle();
    expect(world.port.posted.map((reply) => reply.error?.code)).toEqual(["ORIGIN_DENIED"]);
    expect(native.mock.calls.length).toBe(calls);
  });
  it("closes the port without a word to a sender that is not a page of ours", async () => {
    const world = await connect("signport-bridge", { ...page, frameId: 3 });
    world.deliver(message);
    await world.settle();
    expect(world.port.posted).toEqual([]);
    expect(world.port.disconnects).toBe(1);
  });
  it("posts nothing on a port that was closed meanwhile", async () => {
    const world = await connect("signport-bridge", page);
    world.deliver(message);
    world.drop();
    await world.settle();
    expect(world.port.posted).toEqual([]);
  });
});
