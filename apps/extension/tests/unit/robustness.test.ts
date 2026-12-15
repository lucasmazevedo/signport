// SPDX-License-Identifier: GPL-3.0-or-later
// Total interpretation of untrusted responses, VERSION_UNSUPPORTED through both transports, bounded
// diagnostic coalescing and the unresolved one-shot call (review A-01, A-02, A-04, VERSION_UNSUPPORTED).
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { coalesce, MAX_CALLERS, serve } from "../../src/lib/internal";
import { interpret, tooLarge } from "../../src/lib/protocol";
import { diagnose, type Outstanding, readCapabilities } from "../../src/lib/transport";
import { FakeApi, ok, type Request, refused, VERSION } from "./fake";

const HOST = "org.signport.nativehost";
const ID = "01936f3c-0000-7000-8000-00000000000b";
const request: Request = { protocol: 1, requestId: ID, action: "getVersion", payload: {} };

let api: FakeApi;
beforeEach(() => {
  vi.useFakeTimers();
  api = new FakeApi();
});
afterEach(() => {
  expect(vi.getTimerCount()).toBe(0);
  vi.useRealTimers();
});
const transport = () => ({ api, host: HOST });
const code = (outcome: { ok: boolean; code?: string }) => (outcome.ok ? "ok" : outcome.code);
const deep = (levels: number): unknown => {
  let value: unknown = {};
  for (let i = 0; i < levels; i += 1) value = { a: value };
  return value;
};
const listenersOf = (api: FakeApi) => api.port.listeners;

describe("the interpreter is total over untrusted input", () => {
  // 20 000 levels is about 120 KB serialized: under the limit, yet JSON.stringify overflows the stack in Node.
  it.each([1000, 5000, 20_000, 200_000])("refuses %i levels of nesting with a fixed code", (levels) => {
    expect(() => tooLarge(deep(levels))).not.toThrow();
    const outcome = interpret("getVersion", ID, deep(levels));
    expect(outcome).toEqual({
      ok: false,
      code: "INVALID_MESSAGE",
      message: expect.any(String),
      source: "extension",
    });
  });
  it("treats a value that cannot be serialized as too large instead of throwing", () => {
    const cycle: Record<string, unknown> = {};
    cycle.self = cycle;
    expect(tooLarge(cycle)).toBe(true);
    expect(tooLarge({ n: 10n })).toBe(true);
    expect(tooLarge(() => 1)).toBe(true);
    expect(tooLarge(Symbol("x"))).toBe(true);
  });
  it("refuses deeply nested members inside an otherwise valid envelope", () => {
    expect(code(interpret("getVersion", ID, { ...ok(request, VERSION), extra: deep(20_000) }))).toBe("INVALID_MESSAGE");
    expect(code(interpret("getVersion", ID, ok(request, { ...VERSION, capabilities: deep(20_000) })))).toBe(
      "INVALID_MESSAGE",
    );
  });
  it("settles diagnose once with INVALID_MESSAGE for a deeply nested response", async () => {
    api.send = async () => deep(20_000);
    const outcome = await diagnose(transport());
    expect(code(outcome)).toBe("INVALID_MESSAGE");
    expect(JSON.stringify(outcome)).not.toMatch(/RangeError|stack/i);
  });
  it("settles readCapabilities with INVALID_MESSAGE, never a rejection, and cleans up", async () => {
    api.port.answer = (_message, port) => port.emit(deep(20_000));
    const outcome = await readCapabilities(transport());
    expect(code(outcome)).toBe("INVALID_MESSAGE");
    expect(api.port.sent).toHaveLength(1);
    expect(api.port.disconnects).toBe(1);
    expect(listenersOf(api)).toBe(0);
  });
  it("turns an unexpected exception inside the port path into one fixed error and still cleans up", async () => {
    api.port.postMessage = () => {
      throw new Error("/private/path leaked");
    };
    const outcome = await readCapabilities(transport());
    expect(code(outcome)).toBe("NATIVE_DISCONNECTED");
    expect(JSON.stringify(outcome)).not.toContain("/private/path");
    expect(listenersOf(api)).toBe(0);
    expect(api.port.disconnects).toBe(1);
  });
  it("maps an unexpected exception inside the exchange to INTERNAL_ERROR and still closes the port", async () => {
    const outcome = await readCapabilities({
      ...transport(),
      requestId: () => {
        throw new Error("/private/path leaked");
      },
    });
    expect(outcome).toMatchObject({ ok: false, code: "INTERNAL_ERROR" });
    expect(JSON.stringify(outcome)).not.toContain("/private/path");
    expect(api.port.disconnects).toBe(1);
    expect(listenersOf(api)).toBe(0);
  });
  it("answers NATIVE_DISCONNECTED, with a fixed text, if connectNative throws", async () => {
    api.connectNative = () => {
      throw new Error("secret detail");
    };
    const outcome = await readCapabilities(transport());
    expect(JSON.stringify(outcome)).not.toContain("secret detail");
    expect(outcome).toMatchObject({ ok: false, code: "NATIVE_DISCONNECTED", source: "extension" });
  });
});

describe("VERSION_UNSUPPORTED from the host", () => {
  const unsupported = (message: Request) =>
    refused(message, "VERSION_UNSUPPORTED", { supportedProtocolVersions: [2, 3] });
  it("through diagnose: correlated, classified by code, both lists, no follow-up", async () => {
    const seen: Request[] = [];
    api.send = async (message) => {
      seen.push(message);
      return unsupported(message);
    };
    const outcome = await diagnose(transport());
    expect(outcome).toMatchObject({ ok: false, code: "VERSION_UNSUPPORTED", versions: { client: [1], host: [2, 3] } });
    expect(seen).toHaveLength(1);
    expect(api.hosts).toEqual([HOST]);
  });
  it("through diagnose: an answer for another request id is INVALID_MESSAGE, not a version error", async () => {
    api.send = async (message) => ({ ...unsupported(message), requestId: "01936f3c-0000-7000-8000-00000000000c" });
    expect(code(await diagnose(transport()))).toBe("INVALID_MESSAGE");
  });
  it("through the port: reports the lists, sends nothing else, disconnects once, leaves no listener", async () => {
    api.port.answer = (message, port) => port.emit(unsupported(message));
    const outcome = await readCapabilities(transport());
    expect(outcome).toMatchObject({ ok: false, code: "VERSION_UNSUPPORTED", versions: { client: [1], host: [2, 3] } });
    expect(api.port.sent).toHaveLength(1);
    expect(api.port.sent[0]?.action).toBe("getVersion");
    expect(api.port.disconnects).toBe(1);
    expect(listenersOf(api)).toBe(0);
  });
  it("through the port: a second message after the settlement does not reopen the exchange", async () => {
    api.port.answer = (message, port) => port.emit(unsupported(message));
    await readCapabilities(transport());
    api.port.emit(ok(request, VERSION));
    expect(api.port.sent).toHaveLength(1);
  });
});

describe("bounded coalescing of the diagnostic operations", () => {
  it("shares one exchange between concurrent callers and gives each its own reply", async () => {
    let runs = 0;
    const run = coalesce(async () => ++runs);
    const replies: unknown[] = [];
    for (let i = 0; i < 3; i += 1) serve(run, (value) => replies.push(value));
    await vi.waitFor(() => expect(replies).toHaveLength(3));
    expect(replies).toEqual([1, 1, 1]);
  });
  it("refuses callers beyond the limit, without queueing or starting another exchange", async () => {
    let runs = 0;
    let release: (value: number) => void = () => {};
    const run = coalesce(
      () =>
        new Promise<number>((resolve) => {
          runs += 1;
          release = resolve;
        }),
    );
    const replies: unknown[] = [];
    for (let i = 0; i < MAX_CALLERS + 3; i += 1) serve(run, (value) => replies.push(value));
    expect(runs).toBe(1);
    expect(replies).toHaveLength(3); // the excess is answered at once
    expect(replies.every((value) => (value as { code: string }).code === "RATE_LIMITED")).toBe(true);
    release(7);
    await vi.waitFor(() => expect(replies).toHaveLength(MAX_CALLERS + 3));
    expect(replies.filter((value) => value === 7)).toHaveLength(MAX_CALLERS);
    expect(runs).toBe(1);
  });
  it("does not reuse a settled result and recovers after completion", async () => {
    let runs = 0;
    const run = coalesce(async () => ++runs);
    const first: unknown[] = [];
    serve(run, (value) => first.push(value));
    await vi.waitFor(() => expect(first).toEqual([1]));
    const second: unknown[] = [];
    serve(run, (value) => second.push(value));
    await vi.waitFor(() => expect(second).toEqual([2]));
  });
  it("keeps the state of each operation separate", async () => {
    const a = coalesce(async () => "a");
    const b = coalesce(async () => "b");
    const replies: unknown[] = [];
    serve(a, (value) => replies.push(value));
    serve(b, (value) => replies.push(value));
    await vi.waitFor(() => expect(replies).toHaveLength(2));
    expect(replies.sort()).toEqual(["a", "b"]);
  });
  it("replies exactly once with a fixed error when the exchange rejects, for every caller", async () => {
    const run = coalesce(async () => {
      throw new Error("/private/path leaked");
    });
    const replies: { code: string; message: string }[] = [];
    serve(run, (value) => replies.push(value as never));
    serve(run, (value) => replies.push(value as never));
    await vi.waitFor(() => expect(replies).toHaveLength(2));
    expect(replies.map((reply) => reply.code)).toEqual(["INTERNAL_ERROR", "INTERNAL_ERROR"]);
    expect(JSON.stringify(replies)).not.toContain("/private/path");
  });
  it("recovers after a rejected exchange", async () => {
    let fail = true;
    const run = coalesce(async () => {
      if (fail) throw new Error("x");
      return "fine";
    });
    const replies: unknown[] = [];
    serve(run, (value) => replies.push(value));
    await vi.waitFor(() => expect(replies).toHaveLength(1));
    fail = false;
    serve(run, (value) => replies.push(value));
    await vi.waitFor(() => expect(replies).toHaveLength(2));
    expect(replies[1]).toBe("fine");
  });
  it("does not leak an unhandled rejection when the reply itself throws", async () => {
    // Vitest fails the run on an unhandled rejection, so reaching the end proves there was none.
    const run = coalesce(async () => 1);
    serve(run, () => {
      throw new Error("channel closed");
    });
    await vi.advanceTimersByTimeAsync(0);
    await Promise.resolve();
  });
});

describe("a one-shot call that outlives its deadline", () => {
  it("is not repeated while unresolved, and the caller is not left waiting", async () => {
    const outstanding: Outstanding = { busy: false };
    let late: (value: unknown) => void = () => {};
    let sends = 0;
    api.send = () =>
      new Promise((resolve) => {
        sends += 1;
        late = resolve;
      });
    const first = diagnose({ ...transport(), outstanding });
    await vi.advanceTimersByTimeAsync(10_000);
    expect(code(await first)).toBe("TIMEOUT");
    expect(outstanding.busy).toBe(true);
    // Repeated timed-out calls cannot accumulate: the second is refused without calling the browser again.
    expect(code(await diagnose({ ...transport(), outstanding }))).toBe("RATE_LIMITED");
    expect(sends).toBe(1);
    // The late completion releases the guard and its result is not delivered to anyone.
    late(ok({ ...request, requestId: "ignored" }, VERSION));
    await vi.advanceTimersByTimeAsync(0);
    expect(outstanding.busy).toBe(false);
  });
  it("starts a new call after the unresolved one actually completed, with no stale result", async () => {
    const outstanding: Outstanding = { busy: false };
    const resolvers: ((value: unknown) => void)[] = [];
    api.send = (message) =>
      new Promise((resolve) => {
        resolvers.push((value) =>
          resolve(value ?? ok(message, { ...VERSION, applicationVersion: `0.1.${resolvers.length}` })),
        );
      });
    const first = diagnose({ ...transport(), outstanding });
    await vi.advanceTimersByTimeAsync(10_000);
    expect(code(await first)).toBe("TIMEOUT");
    resolvers[0]?.(undefined);
    await vi.advanceTimersByTimeAsync(0);
    const second = diagnose({ ...transport(), outstanding });
    await vi.advanceTimersByTimeAsync(0);
    resolvers[1]?.(undefined);
    const outcome = await second;
    expect(outcome).toMatchObject({ ok: true, value: { applicationVersion: "0.1.2" } });
    expect(outstanding.busy).toBe(false);
  });
  it("releases the guard when the browser call rejects after the deadline", async () => {
    const outstanding: Outstanding = { busy: false };
    let reject: (error: Error) => void = () => {};
    api.send = () =>
      new Promise((_resolve, rejecter) => {
        reject = rejecter;
      });
    const first = diagnose({ ...transport(), outstanding });
    await vi.advanceTimersByTimeAsync(10_000);
    expect(code(await first)).toBe("TIMEOUT");
    reject(new Error("Native host has exited."));
    await vi.advanceTimersByTimeAsync(0);
    expect(outstanding.busy).toBe(false);
  });
  it("releases the guard after an ordinary answer", async () => {
    const outstanding: Outstanding = { busy: false };
    api.send = async (message) => ok(message, VERSION);
    expect(code(await diagnose({ ...transport(), outstanding }))).toBe("ok");
    expect(outstanding.busy).toBe(false);
  });
  it("does not set the guard when the browser throws synchronously", async () => {
    const outstanding: Outstanding = { busy: false };
    api.send = () => {
      throw new Error("Invalid host name");
    };
    expect(code(await diagnose({ ...transport(), outstanding }))).toBe("NATIVE_DISCONNECTED");
    expect(outstanding.busy).toBe(false);
  });
});
