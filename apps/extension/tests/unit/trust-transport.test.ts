// SPDX-License-Identifier: GPL-3.0-or-later
// The two trust actions on a native port (plan P3 §4, §6.5): negotiated on that port, one operation per port, an action
// sent only if the host lists it and this client implements it, every answer read through the protocol 2 schemas, the
// answer of the person awaited for longer than a diagnostic. The answers are the exact bytes of the host's golden file.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { getTrustStatus, removeTrust } from "../../src/lib/transport";
import { goldenLines } from "../host/golden.mjs";
import { FakeApi, type Request } from "./fake";

const HOST = "org.signport.nativehost";
const ISSUER = "https://a.example.invalid";
const INSTANCE = "01936f3c-0000-7000-8000-0000000000aa";
const ID = "01936f3c-0000-7000-8000-00000000000b";
const dual = goldenLines("responses.protocol-2.jsonl");
const single = goldenLines("responses.jsonl");
const golden = (name: string, nth = 0) => {
  const found = dual.filter((line) => line.name === name);
  const line = found[nth];
  if (!line) throw new Error(`no golden line ${name}`);
  return line.response;
};

let api: FakeApi;
beforeEach(() => {
  vi.useFakeTimers();
  api = new FakeApi();
});
afterEach(() => {
  expect(vi.getTimerCount()).toBe(0);
  vi.useRealTimers();
});

const transport = () => ({ api, host: HOST, requestId: () => ID });

/** The host answers each request with the next entry of the script; a function is given the request. */
type Step = unknown | ((request: Request) => unknown) | "silent";
function script(...steps: Step[]): void {
  let index = 0;
  api.port.answer = (request, port) => {
    const step = steps[index++];
    if (step === "silent") return;
    port.emit(typeof step === "function" ? (step as (r: Request) => unknown)(request) : step);
  };
}
const status = (trusted: boolean) => golden("getTrustStatus", trusted ? 0 : 1);

describe("getTrustStatus", () => {
  it("negotiates on its own port, then asks, then closes: three requests, in this order", async () => {
    script(golden("getVersion"), golden("getCapabilities"), status(true));

    const outcome = await getTrustStatus(transport(), ISSUER);

    expect(outcome).toEqual({ ok: true, value: { trusted: true, instanceId: INSTANCE } });
    expect(api.port.sent).toEqual([
      { protocol: 1, requestId: ID, action: "getVersion", payload: {} },
      { protocol: 2, requestId: ID, action: "getCapabilities", payload: {} },
      { protocol: 2, requestId: ID, action: "getTrustStatus", payload: { issuer: ISSUER } },
    ]);
    expect(api.hosts).toEqual([HOST]);
    expect(api.port.disconnects).toBe(1);
    expect(api.port.listeners).toBe(0);
  });

  it("reads a host that does not trust the issuer as not trusted", async () => {
    script(golden("getVersion"), golden("getCapabilities"), status(false));

    expect(await getTrustStatus(transport(), ISSUER)).toEqual({ ok: true, value: { trusted: false } });
  });

  it("never sends an action to a host that speaks protocol 1 only, and does not emulate it", async () => {
    script(single.find((line) => line.name === "getVersion")?.response);

    expect(await getTrustStatus(transport(), ISSUER)).toMatchObject({
      ok: false,
      code: "DRIVER_UNAVAILABLE",
      source: "extension",
    });
    expect(api.port.sent).toHaveLength(1);
    expect(api.port.disconnects).toBe(1);
  });

  it("never sends an action that the host does not list", async () => {
    const unlisted = {
      ...(golden("getCapabilities") as { result: object }),
      result: { ...(golden("getCapabilities") as { result: object }).result, capabilities: ["getCapabilities"] },
    };
    script(golden("getVersion"), unlisted);

    expect(await getTrustStatus(transport(), ISSUER)).toMatchObject({ ok: false, code: "DRIVER_UNAVAILABLE" });
    expect(api.port.sent.map((r) => r.action)).toEqual(["getVersion", "getCapabilities"]);
  });

  it("refuses a host that lists no protocol in common, with both lists", async () => {
    const future = {
      ...(golden("getVersion") as { result: object }),
      result: { ...(golden("getVersion") as { result: object }).result, supportedProtocolVersions: [3] },
    };
    script(future);

    expect(await getTrustStatus(transport(), ISSUER)).toMatchObject({
      ok: false,
      code: "VERSION_UNSUPPORTED",
      versions: { client: [1, 2], host: [3] },
    });
    expect(api.port.sent).toHaveLength(1);
  });

  it("reads the protocol 1 refusal of a host that cannot serve protocol 2, once, with both lists", async () => {
    script(golden("getVersion"), golden("versionUnsupported"));

    expect(await getTrustStatus(transport(), ISSUER)).toMatchObject({
      ok: false,
      code: "VERSION_UNSUPPORTED",
      source: "host",
      versions: { client: [1, 2], host: [1, 2] },
    });
    expect(api.port.sent).toHaveLength(2);
  });

  it.each([
    [
      "the answer of another request",
      (r: Request) => ({ ...(status(true) as object), requestId: r.requestId.replace(/b$/, "c") }),
    ],
    ["a null request id", { ...(status(true) as object), requestId: null }],
    ["a protocol 1 envelope", { ...(status(true) as object), protocol: 1 }],
    ["a trusted answer without an instance", { ...(status(true) as object), result: { trusted: true } }],
    [
      "a not trusted answer with an instance",
      { ...(status(true) as object), result: { trusted: false, instanceId: INSTANCE } },
    ],
    [
      "an answer that lists keys",
      { ...(status(true) as object), result: { trusted: true, instanceId: INSTANCE, keys: [] } },
    ],
    [
      "an answer with a thumbprint",
      { ...(status(true) as object), result: { trusted: true, instanceId: INSTANCE, thumbprint: "AAAA" } },
    ],
    ["an unknown member", { ...(status(true) as object), extra: 1 }],
    ["an instance that is not a uuid", { ...(status(true) as object), result: { trusted: true, instanceId: "x" } }],
    ["an answer that is not an object", "trusted"],
    ["nothing", undefined],
    ["more than 256 KiB", { ...(status(true) as object), padding: "a".repeat(262_144) }],
  ])("refuses %s and closes the port", async (_name, answer) => {
    script(golden("getVersion"), golden("getCapabilities"), answer as Step);

    expect(await getTrustStatus(transport(), ISSUER)).toMatchObject({
      ok: false,
      code: "INVALID_MESSAGE",
      source: "extension",
    });
    expect(api.port.disconnects).toBe(1);
    expect(api.port.listeners).toBe(0);
  });

  it("keeps the code of a host failure and never its text", async () => {
    script(golden("getVersion"), golden("getCapabilities"), golden("keyInRemoval"));

    const outcome = await getTrustStatus(transport(), ISSUER);

    expect(outcome).toMatchObject({ ok: false, code: "INVALID_MESSAGE", source: "host" });
    expect(JSON.stringify(outcome)).not.toContain("The message is not valid");
  });

  it.each([
    "http://a.example.invalid",
    "https://a.example.invalid/",
    "https://A.example.invalid",
    "https://*.example.invalid",
    "",
    "https://u@a.example.invalid",
  ])("opens no port for the issuer %j, which the schema refuses", async (issuer) => {
    expect(await getTrustStatus(transport(), issuer)).toMatchObject({
      ok: false,
      code: "INVALID_MESSAGE",
      source: "extension",
    });
    expect(api.hosts).toEqual([]);
  });

  it("waits ten seconds for the host, like a diagnostic, and then disconnects", async () => {
    script(golden("getVersion"), golden("getCapabilities"), "silent");
    const pending = getTrustStatus(transport(), ISSUER);

    await vi.advanceTimersByTimeAsync(9_999);
    expect(api.port.disconnects).toBe(0);
    await vi.advanceTimersByTimeAsync(1);

    expect(await pending).toMatchObject({ ok: false, code: "TIMEOUT" });
    expect(api.port.disconnects).toBe(1);
  });

  it.each([
    ["Specified native messaging host not found.", "HOST_MISSING"],
    ["Access to the specified native messaging host is forbidden.", "ORIGIN_DENIED"],
    ["anything else the browser says", "NATIVE_DISCONNECTED"],
  ])("maps a disconnection with %j to %s", async (text, expected) => {
    script("silent");
    const pending = getTrustStatus(transport(), ISSUER);
    await vi.advanceTimersByTimeAsync(0);
    api.error = text;

    api.port.drop();

    expect(await pending).toMatchObject({ ok: false, code: expected });
  });

  it("is a refusal if the port cannot be opened", async () => {
    api.connectNative = () => {
      throw new Error("no port");
    };

    expect(await getTrustStatus(transport(), ISSUER)).toMatchObject({ ok: false, code: "NATIVE_DISCONNECTED" });
  });
});

describe("removeTrust", () => {
  it("sends exactly the issuer and the instance, and reads the removal", async () => {
    script(golden("getVersion"), golden("getCapabilities"), golden("removeTrust", 2));

    expect(await removeTrust(transport(), ISSUER, INSTANCE)).toEqual({ ok: true, value: { removed: true } });
    expect(api.port.sent.at(-1)).toEqual({
      protocol: 2,
      requestId: ID,
      action: "removeTrust",
      payload: { issuer: ISSUER, instanceId: INSTANCE },
    });
    expect(api.port.disconnects).toBe(1);
  });

  it.each([
    ["the person declined", 1, "CONSENT_DECLINED"],
    ["nothing matched", 0, "INSTANCE_UNTRUSTED"],
  ])("keeps %s as a host refusal", async (_name, nth, expected) => {
    script(golden("getVersion"), golden("getCapabilities"), golden("removeTrust", nth));

    expect(await removeTrust(transport(), ISSUER, INSTANCE)).toMatchObject({
      ok: false,
      code: expected,
      source: "host",
    });
  });

  it("waits for the person for a hundred and fifty seconds, longer than the native window lives, then disconnects", async () => {
    script(golden("getVersion"), golden("getCapabilities"), "silent");
    const pending = removeTrust(transport(), ISSUER, INSTANCE);

    await vi.advanceTimersByTimeAsync(149_999);
    expect(api.port.disconnects).toBe(0);
    await vi.advanceTimersByTimeAsync(1);

    expect(await pending).toMatchObject({ ok: false, code: "TIMEOUT" });
    expect(api.port.disconnects).toBe(1);
  });

  it("negotiates with the short deadline: only the removal itself waits for the person", async () => {
    script(golden("getVersion"), "silent");
    const pending = removeTrust(transport(), ISSUER, INSTANCE);

    await vi.advanceTimersByTimeAsync(10_000);

    expect(await pending).toMatchObject({ ok: false, code: "TIMEOUT" });
    expect(api.port.sent).toHaveLength(2);
  });

  it.each([
    ["a result that is not removed", { ...(golden("removeTrust", 2) as object), result: { removed: false } }],
    ["a result with other members", { ...(golden("removeTrust", 2) as object), result: { removed: true, keys: [] } }],
    ["a success without a result", { protocol: 2, requestId: ID, success: true }],
    ["the status answer of another action", golden("getTrustStatus")],
  ])("refuses %s", async (_name, answer) => {
    script(golden("getVersion"), golden("getCapabilities"), answer as Step);

    expect(await removeTrust(transport(), ISSUER, INSTANCE)).toMatchObject({ ok: false, code: "INVALID_MESSAGE" });
  });

  it.each([
    ["an instance that is not a uuid", ISSUER, "not-a-uuid"],
    ["an issuer that is not an origin", "https://a.example.invalid/x", INSTANCE],
    ["an empty instance", ISSUER, ""],
  ])("opens no port for %s", async (_name, issuer, instanceId) => {
    expect(await removeTrust(transport(), issuer, instanceId)).toMatchObject({ ok: false, code: "INVALID_MESSAGE" });
    expect(api.hosts).toEqual([]);
  });

  it("never retries: a disconnection during the removal is final", async () => {
    script(golden("getVersion"), golden("getCapabilities"), "silent");
    const pending = removeTrust(transport(), ISSUER, INSTANCE);
    await vi.advanceTimersByTimeAsync(0);

    api.port.drop();

    expect(await pending).toMatchObject({ ok: false, code: "NATIVE_DISCONNECTED" });
    expect(api.hosts).toHaveLength(1);
    expect(api.port.sent).toHaveLength(3);
  });
});
