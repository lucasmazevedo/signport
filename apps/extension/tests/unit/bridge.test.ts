// SPDX-License-Identifier: GPL-3.0-or-later
// The page bridge in the worker: sender policy, envelope, bounds, cooldown and delivery (plan P3 §5, ADR-0022).
// Synthetic only: the authorization is three base64url words and the results are not certificates.
import { beforeEach, describe, expect, it } from "vitest";
import { Bridge, type BridgeDeps, type PageSender, pageOf } from "../../src/lib/bridge";
import { MAX_BRIDGE_REQUESTS, MAX_ORIGIN_REQUESTS, SELECT_COOLDOWN_MS } from "../../src/lib/config";
import { failure } from "../../src/lib/errors";
import type { Outcome, VersionResult } from "../../src/lib/protocol";
import * as validators from "../generated/validators.js";

const ORIGIN = "https://app.example";
const EXTENSION = "abcdefghijklmnopabcdefghijklmnop";
const RESULT = { selectionId: "01936f3c-0000-7000-8000-0000000000bb" };
const JWS = "eyJhbGci.eyJqdGki.c2lnbmF0";

const sender = (given: Partial<PageSender> = {}): PageSender => ({
  id: EXTENSION,
  origin: ORIGIN,
  url: `${ORIGIN}/sign?x=1`,
  frameId: 0,
  tab: { id: 7 },
  documentLifecycle: "active",
  ...given,
});

let counter = 0;
const nextId = (): string => `00000000-0000-4000-8000-${String(++counter).padStart(12, "0")}`;
const request = (operation: string, payload: object = {}, more: object = {}) => ({
  channel: "signport",
  version: 1,
  direction: "request",
  requestId: nextId(),
  operation,
  payload,
  ...more,
});
const select = (authorization?: string) =>
  request("selectCertificate", authorization === undefined ? {} : { authorization });

class World {
  approved = new Set([ORIGIN]);
  time = 1_000;
  calls: { origin: string; authorization: string | undefined; signal: AbortSignal }[] = [];
  asked = 0;
  signs: { origin: string; inputs: object; signal: AbortSignal }[] = [];
  answer: () => Promise<Outcome<object>> = async () => ({ ok: true, value: RESULT });
  hostAnswer: () => Promise<Outcome<VersionResult>> | null = () =>
    Promise.resolve({
      ok: true,
      value: { applicationVersion: "0.1.0", supportedProtocolVersions: [1, 2], capabilities: [], platform: "x" },
    });
  deps: BridgeDeps = {
    extensionId: EXTENSION,
    extensionVersion: "0.0.1",
    approved: async (origin) => {
      this.asked += 1;
      return this.approved.has(origin);
    },
    host: () => this.hostAnswer(),
    select: (origin, authorization, signal) => {
      this.calls.push({ origin, authorization, signal });
      return this.answer();
    },
    sign: (origin, inputs, signal) => {
      this.signs.push({ origin, inputs, signal });
      return this.answer();
    },
    now: () => this.time,
  };
  bridge = new Bridge(this.deps);
  run = (message: unknown, from = sender(), gone = new AbortController().signal) =>
    this.bridge.handle(message, from, gone);
  /** Holds every selection open until released. */
  hold(): (outcome?: Outcome<object>) => void {
    const waiting: ((outcome: Outcome<object>) => void)[] = [];
    this.answer = () => new Promise((resolve) => waiting.push(resolve));
    return (outcome = { ok: true, value: RESULT }) => {
      for (const resolve of waiting.splice(0)) resolve(outcome);
    };
  }
}

const settled = () => new Promise((resolve) => setTimeout(resolve, 0));
const code = (reply: Awaited<ReturnType<Bridge["handle"]>>) => reply?.error?.code;

let world: World;
beforeEach(() => {
  world = new World();
});

describe("sender policy", () => {
  it.each<[string, Partial<PageSender>]>([
    ["another extension", { id: "other" }],
    ["no extension id", { id: undefined }],
    ["an iframe", { frameId: 1 }],
    ["no frame", { frameId: undefined }],
    ["no tab", { tab: undefined }],
    ["a tab without id", { tab: {} }],
    ["no origin", { origin: undefined }],
    ["no url", { url: undefined }],
    ["an opaque origin", { origin: "null" }],
    ["an origin that is not the url's", { origin: "https://evil.example" }],
    ["a lookalike url", { url: "https://app.example.evil.example/" }],
    ["a prerendered document", { documentLifecycle: "prerender" }],
    ["a cached document", { documentLifecycle: "cached" }],
  ])("gives no answer and asks nothing for %s", async (_name, change) => {
    expect(await world.run(select(), sender(change))).toBeNull();
    expect(world.asked).toBe(0);
    expect(world.calls).toEqual([]);
  });
  it("accepts a browser that reports no document lifecycle", () => {
    expect(pageOf(sender({ documentLifecycle: undefined }), EXTENSION)).toEqual({ origin: ORIGIN, tab: 7 });
  });
  it.each(["detect", "selectCertificate", "signHash"])("refuses %s on an origin that is not approved", async (name) => {
    const from = sender({ origin: "https://evil.example", url: "https://evil.example/" });
    const reply = await world.run(request(name, name === "signHash" ? { authorization: JWS } : {}), from);
    expect(["ORIGIN_DENIED", "INVALID_MESSAGE"]).toContain(code(reply));
    expect(world.calls).toEqual([]);
  });
  it("takes the origin from the browser, never from the message", async () => {
    await world.run(select());
    expect(world.calls[0]?.origin).toBe(ORIGIN);
    const reply = await world.run(request("selectCertificate", { origin: "https://evil.example" }));
    expect(code(reply)).toBe("INVALID_MESSAGE");
    expect(world.calls).toHaveLength(1);
  });
});

describe("envelope", () => {
  it.each<[string, unknown]>([
    ["a string", "signport"],
    ["null", null],
    ["another channel", { ...select(), channel: "other" }],
    ["a response", { ...select(), direction: "response" }],
    ["no requestId", { ...select(), requestId: undefined }],
    ["a requestId that is not a UUID", { ...select(), requestId: "1" }],
  ])("gives no answer to %s", async (_name, message) => {
    expect(await world.run(message)).toBeNull();
    expect(world.asked).toBe(0);
  });
  it.each<[string, () => unknown]>([
    ["an extra member", () => ({ ...select(), origin: ORIGIN })],
    [
      "a prototype key",
      () => JSON.parse(JSON.stringify(select()).replace('"payload":{}', '"payload":{"__proto__":1}')),
    ],
    ["no payload", () => ({ ...select(), payload: undefined })],
    ["a trust operation", () => request("removeTrust")],
    ["an inventory operation", () => request("listCertificates")],
    ["a payload that is too large", () => select("a".repeat(300_000))],
  ])("refuses %s", async (_name, message) => {
    const reply = await world.run(message());
    expect(code(reply)).toBe("INVALID_MESSAGE");
    expect(world.asked).toBe(0);
    expect(world.calls).toEqual([]);
  });
  it("answers another envelope version with the versions it has, without the operation", async () => {
    const reply = await world.run({ ...request("removeTrust"), version: 2 });
    expect(reply?.error).toMatchObject({ code: "VERSION_UNSUPPORTED", supportedVersions: [1] });
    expect(reply).not.toHaveProperty("operation");
  });
  it("measures the size before reading the version", async () => {
    const reply = await world.run({ ...select(), version: 2, junk: "a".repeat(300_000) });
    expect(code(reply)).toBe("INVALID_MESSAGE");
  });
  it("answers in the canonical response shape, success and refusal", async () => {
    const replies = [
      await world.run(request("detect")),
      await world.run({ ...select(), version: 9 }),
      await world.run({ ...select(), extra: 1 }),
      await world.run(select(), sender({ origin: "https://b.example", url: "https://b.example/" })),
    ];
    for (const reply of replies) expect(validators.validateBridgeResponse(reply)).toBe(true);
  });
});

describe("detect", () => {
  it("reports versions only", async () => {
    const reply = await world.run(request("detect"));
    expect(reply?.result).toEqual({
      extensionVersion: "0.0.1",
      host: { available: true, applicationVersion: "0.1.0", protocolVersion: 2 },
    });
  });
  it.each(["HOST_MISSING", "VERSION_UNSUPPORTED", "NATIVE_DISCONNECTED", "TIMEOUT", "ORIGIN_DENIED"])(
    "tells a page only that the host is unavailable on %s",
    async (name) => {
      world.hostAnswer = () => Promise.resolve(failure(name));
      const reply = await world.run(request("detect"));
      expect(reply?.result).toEqual({ extensionVersion: "0.0.1", host: { available: false } });
    },
  );
  it("refuses when the host check is busy", async () => {
    world.hostAnswer = () => null;
    expect(code(await world.run(request("detect")))).toBe("RATE_LIMITED");
    world.hostAnswer = () => Promise.resolve(failure("RATE_LIMITED"));
    expect(code(await world.run(request("detect")))).toBe("RATE_LIMITED");
  });
});

describe("selectCertificate", () => {
  it("forwards the authorization unchanged, or none for identification", async () => {
    await world.run(select(JWS));
    await world.run(select());
    expect(world.calls.map((call) => call.authorization)).toEqual([JWS, undefined]);
  });
  it("refuses a second call of the same tab while one is open, whatever the JWS", async () => {
    const release = world.hold();
    const first = world.run(select(JWS));
    await settled();
    for (const other of [JWS, "eyJhbGci.eyJqdGki.b3RoZXIx", undefined]) {
      expect(code(await world.run(select(other)))).toBe("RATE_LIMITED");
    }
    release();
    expect((await first)?.success).toBe(true);
    expect(world.calls).toHaveLength(1);
  });
  it("lets another tab reach the Desktop, which has one window", async () => {
    const release = world.hold();
    const first = world.run(select());
    const second = world.run(select(), sender({ tab: { id: 8 } }));
    await settled();
    expect(world.calls).toHaveLength(2);
    release();
    await Promise.all([first, second]);
  });
  it.each(["CONSENT_DECLINED", "TIMEOUT"])("keeps the whole origin quiet after %s", async (name) => {
    world.answer = async () => failure(name);
    expect(code(await world.run(select(JWS)))).toBe(name);
    world.answer = async () => ({ ok: true, value: RESULT });
    world.time += SELECT_COOLDOWN_MS - 1;
    for (const from of [sender(), sender({ tab: { id: 8 } })]) {
      expect(code(await world.run(select("eyJhbGci.eyJqdGki.b3RoZXIx"), from))).toBe("RATE_LIMITED");
    }
    expect(world.calls).toHaveLength(1);
    world.time += 1;
    expect((await world.run(select(JWS)))?.success).toBe(true);
  });
  it("does not quiet another origin", async () => {
    world.approved.add("https://b.example");
    world.answer = async () => failure("CONSENT_DECLINED");
    await world.run(select());
    await world.run(select(), sender({ origin: "https://b.example", url: "https://b.example/", tab: { id: 8 } }));
    expect(world.calls).toHaveLength(2);
  });
  it("forwards the same JWS again after a success: the Desktop window and the Hub receipt decide", async () => {
    await world.run(select(JWS));
    await world.run(select(JWS));
    expect(world.calls).toHaveLength(2);
  });
  it("aborts and delivers nothing when the page leaves", async () => {
    const release = world.hold();
    const gone = new AbortController();
    const first = world.run(select(), sender(), gone.signal);
    await settled();
    gone.abort();
    expect(world.calls[0]?.signal.aborted).toBe(true);
    release();
    expect(await first).toBeNull();
    expect(code(await world.run(select()))).toBe("RATE_LIMITED");
  });
  it("answers a failure of a page that left with nothing either", async () => {
    const release = world.hold();
    const gone = new AbortController();
    const first = world.run(select(), sender(), gone.signal);
    await settled();
    gone.abort();
    release(failure("NATIVE_DISCONNECTED"));
    expect(await first).toBeNull();
  });
  it("asks nothing of the host for a page that already left", async () => {
    const gone = new AbortController();
    gone.abort();
    expect(await world.run(select(), sender(), gone.signal)).toBeNull();
    expect(world.calls).toEqual([]);
  });
  it("delivers nothing if the site was removed while the window was open", async () => {
    const release = world.hold();
    const first = world.run(select());
    await settled();
    world.approved.clear();
    release();
    const reply = await first;
    expect(code(reply)).toBe("ORIGIN_DENIED");
    expect(reply).not.toHaveProperty("result");
  });
  it.each<[string, string]>([
    ["INSTANCE_UNTRUSTED", "INSTANCE_UNTRUSTED"],
    ["VERSION_UNSUPPORTED", "HOST_MISSING"],
    ["SOMETHING_NEW", "INTERNAL_ERROR"],
  ])("maps a host failure %s to %s with the extension's own text", async (from, to) => {
    world.answer = async () => ({ ok: false, code: from, message: "host text", source: "host" });
    const reply = await world.run(select());
    expect(code(reply)).toBe(to);
    expect(reply?.error?.message).not.toBe("host text");
    // A sentence of the extension, not a code.
    expect(reply?.error?.message).toMatch(/^[^_]+ [^_]+\.$/);
  });
  it("answers a thrown error with a fixed refusal and frees the tab", async () => {
    world.answer = async () => {
      throw new Error("secret");
    };
    const reply = await world.run(select());
    expect(code(reply)).toBe("INTERNAL_ERROR");
    expect(JSON.stringify(reply)).not.toContain("secret");
    world.answer = async () => ({ ok: true, value: RESULT });
    expect((await world.run(select()))?.success).toBe(true);
  });
  it("forgets everything with a new worker", async () => {
    world.answer = async () => failure("CONSENT_DECLINED");
    await world.run(select());
    await new Bridge(world.deps).handle(select(), sender(), new AbortController().signal);
    expect(world.calls).toHaveLength(2);
  });
});

describe("bounds", () => {
  const origin = (n: number) => `https://s${n}.example`;
  const from = (n: number, tab: number) => sender({ origin: origin(n), url: `${origin(n)}/`, tab: { id: tab } });

  it("refuses requests over the bound at once and recovers", async () => {
    const release = world.hold();
    const open = Array.from({ length: MAX_BRIDGE_REQUESTS }, (_, tab) => {
      world.approved.add(origin(tab));
      return world.run(select(), from(tab, tab));
    });
    await settled();
    expect(code(await world.run(request("detect")))).toBe("RATE_LIMITED");
    release();
    await Promise.all(open);
    expect((await world.run(request("detect")))?.success).toBe(true);
  });
  it("does not let one origin take every place", async () => {
    const release = world.hold();
    const open = Array.from({ length: MAX_ORIGIN_REQUESTS }, (_, tab) =>
      world.run(select(), sender({ tab: { id: tab } })),
    );
    await settled();
    expect(code(await world.run(request("detect")))).toBe("RATE_LIMITED");
    world.approved.add(origin(1));
    expect((await world.run(request("detect"), from(1, 99)))?.success).toBe(true);
    release();
    await Promise.all(open);
  });
});

describe("ending what is served", () => {
  it("cancels the window of a revoked site and delivers nothing, even if approved again", async () => {
    const release = world.hold();
    const first = world.run(select(JWS));
    await settled();
    world.bridge.close(ORIGIN);
    expect(world.calls[0]?.signal.aborted).toBe(true);
    release();
    const reply = await first;
    expect(code(reply)).toBe("ORIGIN_DENIED");
    expect(reply).not.toHaveProperty("result");
  });
  it("opens no window when the site is revoked while the approval is being read", async () => {
    const pending = world.run(select());
    world.bridge.close(ORIGIN);
    expect(code(await pending)).toBe("ORIGIN_DENIED");
    expect(world.calls).toEqual([]);
  });
  it("leaves other origins alone", async () => {
    const release = world.hold();
    const first = world.run(select());
    await settled();
    world.bridge.close("https://other.example");
    release();
    expect((await first)?.success).toBe(true);
  });
  it("ends a window queued in another tab when one is declined", async () => {
    const waiting: ((outcome: Outcome<object>) => void)[] = [];
    world.answer = () => new Promise((resolve) => waiting.push(resolve));
    const first = world.run(select());
    const second = world.run(select(), sender({ tab: { id: 8 } }));
    await settled();
    waiting[0]?.(failure("CONSENT_DECLINED"));
    expect(code(await first)).toBe("CONSENT_DECLINED");
    expect(world.calls[1]?.signal.aborted).toBe(true);
    waiting[1]?.({ ok: true, value: RESULT });
    expect(code(await second)).toBe("RATE_LIMITED");
  });
});

describe("signHash on the page bridge", () => {
  it("is not cut off by a refusal in another tab: the authorization may already be spent", async () => {
    const world = new World();
    const waiting: ((outcome: Outcome<object>) => void)[] = [];
    world.answer = () => new Promise((resolve) => waiting.push(resolve));
    const payload = {
      attemptId: "01936f3c-0000-7000-8000-0000000000dd",
      signedAttributesDigestB64: `${"A".repeat(43)}=`,
      digestAlgorithm: "SHA-256",
      signatureAlgorithm: "RSA_PKCS1_V1_5",
      certificateSha256: "a".repeat(64),
      authorization: JWS,
    };
    const signing = world.run(request("signHash", payload));
    await settled();
    const other = world.run(select(), sender({ tab: { id: 8 } }));
    await settled();
    waiting[1]?.(failure("CONSENT_DECLINED"));
    expect(code(await other)).toBe("CONSENT_DECLINED");
    expect(world.signs[0]?.signal.aborted).toBe(false);
    waiting[0]?.({
      ok: true,
      value: {
        attemptId: payload.attemptId,
        certificateSha256: payload.certificateSha256,
        signatureAlgorithm: payload.signatureAlgorithm,
        signatureB64: btoa("s".repeat(256)),
      },
    });
    expect((await signing)?.success).toBe(true);
  });

  const PAYLOAD = {
    attemptId: "01936f3c-0000-7000-8000-0000000000dd",
    signedAttributesDigestB64: `${"A".repeat(43)}=`,
    digestAlgorithm: "SHA-256",
    signatureAlgorithm: "RSA_PKCS1_V1_5",
    certificateSha256: "a".repeat(64),
    authorization: JWS,
  };
  const SIGNED = {
    attemptId: PAYLOAD.attemptId,
    certificateSha256: PAYLOAD.certificateSha256,
    signatureAlgorithm: PAYLOAD.signatureAlgorithm,
    signatureB64: btoa("s".repeat(256)),
  };
  const sign = (change: object = {}) => request("signHash", { ...PAYLOAD, ...change });
  let world: World;
  beforeEach(() => {
    world = new World();
    world.answer = async () => ({ ok: true, value: SIGNED });
  });

  it("forwards the closed payload with the browser's origin and delivers the signature", async () => {
    const reply = await world.run(sign());
    expect(reply?.success).toBe(true);
    expect(reply?.operation).toBe("signHash");
    expect(reply?.result).toEqual(SIGNED);
    expect(world.signs).toHaveLength(1);
    expect(world.signs[0]?.origin).toBe(ORIGIN);
    expect(world.signs[0]?.inputs).toEqual(PAYLOAD);
    expect(world.calls).toEqual([]);
    expect(validators.validateBridgeResponse(reply)).toBe(true);
  });

  it.each([
    ["an origin of its own", { origin: "https://b.example" }],
    ["a purpose", { purpose: "identify" }],
    ["no authorization", { authorization: undefined }],
  ])("sends nothing to the host for a payload with %s", async (_name, change) => {
    expect(code(await world.run(sign(change)))).toBe("INVALID_MESSAGE");
    expect(world.signs).toEqual([]);
  });

  it.each([
    ["another attempt", { attemptId: "01936f3c-0000-7000-8000-0000000000ee" }],
    ["another certificate", { certificateSha256: "b".repeat(64) }],
    ["another algorithm", { signatureAlgorithm: "RSA_PSS" }],
  ])("delivers nothing when the host answers about %s", async (_name, change) => {
    world.answer = async () => ({ ok: true, value: { ...SIGNED, ...change } });
    const reply = await world.run(sign());
    expect(reply?.success).toBe(false);
    expect(reply).not.toHaveProperty("result");
  });

  it("keeps one native window per tab, over selection and signature", async () => {
    const release = world.hold();
    const first = world.run(sign());
    await settled();
    expect(code(await world.run(select()))).toBe("RATE_LIMITED");
    expect(code(await world.run(sign()))).toBe("RATE_LIMITED");
    release({ ok: true, value: SIGNED });
    expect((await first)?.success).toBe(true);
    expect(world.signs).toHaveLength(1);
  });

  it.each(["CONSENT_DECLINED", "PIN_CANCELLED", "TIMEOUT"])("waits after %s", async (name) => {
    world.answer = async () => failure(name);
    expect(code(await world.run(sign()))).toBe(name);
    expect(code(await world.run(sign()))).toBe("RATE_LIMITED");
    world.time += SELECT_COOLDOWN_MS;
    expect(code(await world.run(sign()))).toBe(name);
  });

  it("delivers no signature to a site removed while it was signed", async () => {
    const release = world.hold();
    const pending = world.run(sign());
    await settled();
    world.approved.clear();
    release({ ok: true, value: SIGNED });
    expect(code(await pending)).toBe("ORIGIN_DENIED");
  });

  it("cancels the host when the page leaves and answers nothing", async () => {
    const release = world.hold();
    const gone = new AbortController();
    const pending = world.run(sign(), sender(), gone.signal);
    await settled();
    gone.abort();
    expect(world.signs[0]?.signal.aborted).toBe(true);
    release({ ok: true, value: SIGNED });
    expect(await pending).toBeNull();
  });
});
