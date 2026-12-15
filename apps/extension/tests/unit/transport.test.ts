// SPDX-License-Identifier: GPL-3.0-or-later
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { browserErrorCode } from "../../src/lib/errors";
import { buildRequest, interpret, type Operation, selectVersion, tooLarge } from "../../src/lib/protocol";
import { diagnose, readCapabilities } from "../../src/lib/transport";
import { CAPABILITIES, FakeApi, ok, type Request, refused, resultFor, VERSION } from "./fake";

const HOST = "org.signport.nativehost";
const ID = "01936f3c-0000-7000-8000-00000000000b";
const OTHER = "01936f3c-0000-7000-8000-00000000000c";
const request: Request = { protocol: 1, requestId: ID, action: "getVersion", payload: {} };

let api: FakeApi;
beforeEach(() => {
  vi.useFakeTimers();
  api = new FakeApi();
});
afterEach(() => {
  // Whatever happened, no deadline is left running.
  expect(vi.getTimerCount()).toBe(0);
  vi.useRealTimers();
});

const transport = () => ({ api, host: HOST });
const code = (outcome: { ok: boolean; code?: string }) => (outcome.ok ? "ok" : outcome.code);

describe("reading a response", () => {
  it("accepts the matching valid result", () => {
    expect(interpret("getVersion", ID, ok(request, VERSION))).toEqual({ ok: true, value: VERSION });
  });
  it.each([
    ["another request id", { ...ok(request, VERSION), requestId: OTHER }],
    ["a null request id", { ...refused(request, "INVALID_MESSAGE"), requestId: null }],
    ["another protocol", { ...ok(request, VERSION), protocol: 2 }],
    ["an unknown member", { ...ok(request, VERSION), extra: true }],
    ["the result of another action", ok(request, CAPABILITIES)],
    ["a result with a path in it", ok(request, { ...VERSION, path: "C:\\x" })],
    ["malformed capabilities", ok(request, { ...VERSION, capabilities: ["sign"] })],
    ["a code of another surface", refused(request, "NOT_FOUND")],
    ["not an object", "ok"],
    ["nothing", undefined],
    ["null", null],
    ["more than 256 KiB", ok(request, { ...VERSION, padding: "a".repeat(262_144) })],
  ])("refuses %s", (_name, response) => {
    expect(code(interpret("getVersion", ID, response))).toBe("INVALID_MESSAGE");
  });
  it("keeps a host refusal code and never its text", () => {
    const outcome = interpret("getVersion", ID, refused(request, "DRIVER_UNAVAILABLE"));
    expect(outcome).toMatchObject({ ok: false, code: "DRIVER_UNAVAILABLE" });
    expect(JSON.stringify(outcome)).not.toContain("host text");
  });
  it("gives a fixed text to a registry code it does not list", () => {
    const outcome = interpret("getVersion", ID, refused(request, "REPLAY"));
    expect(outcome).toEqual({
      ok: false,
      code: "REPLAY",
      message: "The SignPort host refused the request.",
      source: "host",
    });
  });
  it("reports both lists of a conforming VERSION_UNSUPPORTED", () => {
    const response = refused(request, "VERSION_UNSUPPORTED", { supportedProtocolVersions: [2, 3] });
    expect(interpret("getVersion", ID, response)).toMatchObject({
      code: "VERSION_UNSUPPORTED",
      versions: { client: [1], host: [2, 3] },
    });
  });
});

describe("message limit and outgoing requests", () => {
  it("measures 256 KiB in bytes, not characters", () => {
    expect(tooLarge("a".repeat(262_142))).toBe(false);
    expect(tooLarge("a".repeat(262_143))).toBe(true);
    expect(tooLarge("é".repeat(140_000))).toBe(true);
  });
  it("builds only requests that match the schema", () => {
    expect(buildRequest("getCapabilities", ID)).toEqual({ ...request, action: "getCapabilities" });
    expect(() => buildRequest("getVersion", "not-a-uuid")).toThrow();
    expect(() => buildRequest("sign" as Operation, ID)).toThrow();
  });
});

describe("version selection", () => {
  it("takes the highest version both sides implement", () => {
    expect(selectVersion([1, 2])).toEqual({ ok: true, value: 1 });
  });
  it.each([[[2]], [[2, 3]], [[]]])("refuses %j", (host) => {
    expect(selectVersion(host)).toMatchObject({ code: "VERSION_UNSUPPORTED", versions: { client: [1], host } });
  });
});

describe("browser error strings", () => {
  it.each([
    ["Specified native messaging host not found.", "HOST_MISSING"],
    ["Access to the specified native messaging host is forbidden.", "ORIGIN_DENIED"],
    ["Native host has exited.", "NATIVE_DISCONNECTED"],
    ["Error when communicating with the native messaging host.", "NATIVE_DISCONNECTED"],
    ["specified native messaging host not found", "NATIVE_DISCONNECTED"],
    ["Something new at /Users/x/host", "NATIVE_DISCONNECTED"],
    [undefined, "NATIVE_DISCONNECTED"],
  ])("maps %s", (text, expected) => {
    expect(browserErrorCode(text)).toBe(expected);
  });
});

describe("one-shot diagnostic", () => {
  it("sends one protocol 1 getVersion to the configured host", async () => {
    const sent: Request[] = [];
    api.send = async (message) => {
      sent.push(message);
      return ok(message, VERSION);
    };
    expect(await diagnose(transport())).toEqual({ ok: true, value: VERSION });
    expect(sent).toHaveLength(1);
    expect(sent[0]).toMatchObject({ protocol: 1, action: "getVersion", payload: {} });
    expect(api.hosts).toEqual([HOST]);
  });
  it("uses a new request id each time", async () => {
    const ids: string[] = [];
    api.send = async (message) => {
      ids.push(message.requestId);
      return ok(message, VERSION);
    };
    await diagnose(transport());
    await diagnose(transport());
    expect(new Set(ids).size).toBe(2);
  });
  it("does not classify an advertisement without version 1 as malformed", async () => {
    api.send = async (message) => ok(message, { ...VERSION, supportedProtocolVersions: [2] });
    expect(await diagnose(transport())).toMatchObject({ code: "VERSION_UNSUPPORTED", versions: { host: [2] } });
  });
  it.each([
    ["Specified native messaging host not found.", "HOST_MISSING"],
    ["Access to the specified native messaging host is forbidden.", "ORIGIN_DENIED"],
    ["/private/path leaked", "NATIVE_DISCONNECTED"],
  ])("maps the rejection %s and does not forward it", async (text, expected) => {
    api.send = async () => {
      throw new Error(text);
    };
    const outcome = await diagnose(transport());
    expect(code(outcome)).toBe(expected);
    expect(JSON.stringify(outcome)).not.toContain(text);
  });
  it("fails after ten seconds, once, and ignores the late response", async () => {
    let late: (value: unknown) => void = () => {};
    let sent: Request | undefined;
    api.send = (message) => {
      sent = message;
      return new Promise((resolve) => {
        late = resolve;
      });
    };
    let settled = 0;
    const running = diagnose(transport()).then((outcome) => {
      settled += 1;
      return outcome;
    });
    await vi.advanceTimersByTimeAsync(9_999);
    expect(settled).toBe(0);
    await vi.advanceTimersByTimeAsync(1);
    expect(code(await running)).toBe("TIMEOUT");
    late(ok(sent as Request, VERSION));
    await vi.advanceTimersByTimeAsync(0);
    expect(settled).toBe(1);
  });
});

describe("one port per operation", () => {
  const healthy = () => {
    api.port.answer = (message, port) => port.emit(ok(message, resultFor(message)));
  };
  /** Runs `behave` for the named action and answers the other one. */
  const at = (action: string, behave: (message: Request) => void) => {
    api.port.answer = (message, port) => {
      if (message.action === action) behave(message);
      else port.emit(ok(message, resultFor(message)));
    };
  };
  const finished = () => {
    expect(api.port.listeners).toBe(0);
    expect(api.port.disconnects).toBeLessThanOrEqual(1);
  };

  it("negotiates, asks, then disconnects and leaves no listener", async () => {
    healthy();
    expect(await readCapabilities(transport())).toEqual({
      ok: true,
      value: { applicationVersion: "0.1.0", protocolVersion: 1, platform: "windows-x64", capabilities: CAPABILITIES },
    });
    expect(api.port.sent.map((message) => message.action)).toEqual(["getVersion", "getCapabilities"]);
    expect(api.port.disconnects).toBe(1);
    finished();
  });
  it("does not send what the host does not advertise", async () => {
    api.port.answer = (message, port) => port.emit(ok(message, { ...VERSION, capabilities: ["getVersion"] }));
    expect(code(await readCapabilities(transport()))).toBe("DRIVER_UNAVAILABLE");
    expect(api.port.sent).toHaveLength(1);
    finished();
  });
  it("does not send anything after a version mismatch", async () => {
    api.port.answer = (message, port) => port.emit(ok(message, { ...VERSION, supportedProtocolVersions: [2] }));
    expect(code(await readCapabilities(transport()))).toBe("VERSION_UNSUPPORTED");
    expect(api.port.sent).toHaveLength(1);
    finished();
  });
  it.each(["getVersion", "getCapabilities"])("settles a disconnection during %s", async (action) => {
    api.error = "Native host has exited.";
    at(action, () => api.port.drop());
    expect(code(await readCapabilities(transport()))).toBe("NATIVE_DISCONNECTED");
    finished();
  });
  it("reports a missing host seen as an immediate disconnection", async () => {
    api.error = "Specified native messaging host not found.";
    at("getVersion", () => api.port.drop());
    expect(code(await readCapabilities(transport()))).toBe("HOST_MISSING");
    finished();
  });
  it("settles a disconnection between negotiation and the command", async () => {
    api.port.answer = (message, port) => {
      port.emit(ok(message, resultFor(message)));
      port.drop();
    };
    expect(code(await readCapabilities(transport()))).toBe("NATIVE_DISCONNECTED");
    expect(api.port.sent).toHaveLength(1);
    finished();
  });
  it.each(["getVersion", "getCapabilities"])("times out during %s", async (action) => {
    at(action, () => {});
    const running = readCapabilities(transport());
    await vi.advanceTimersByTimeAsync(10_000);
    expect(code(await running)).toBe("TIMEOUT");
    finished();
  });
  it.each([
    ["a wrong id", (message: Request) => ({ ...ok(message, resultFor(message)), requestId: OTHER })],
    ["a malformed message", () => ({ success: true })],
    ["the wrong result shape", (message: Request) => ok(message, VERSION)],
  ])("closes the port on %s", async (_name, reply) => {
    at("getCapabilities", (message) => api.port.emit(reply(message)));
    expect(code(await readCapabilities(transport()))).toBe("INVALID_MESSAGE");
    finished();
  });
  it("closes the port on a duplicate response", async () => {
    api.port.answer = (message, port) => {
      const response = ok(message, resultFor(message));
      port.emit(response);
      port.emit(response);
    };
    expect(code(await readCapabilities(transport()))).toBe("INVALID_MESSAGE");
    expect(api.port.sent).toHaveLength(1);
    finished();
  });
  it("closes the port on an unsolicited message before any request is answered twice", async () => {
    api.port.answer = (message, port) => {
      if (message.action === "getVersion") {
        port.emit(ok(message, VERSION));
        port.emit({ unsolicited: true });
      }
    };
    expect(code(await readCapabilities(transport()))).toBe("INVALID_MESSAGE");
    finished();
  });
  it("ignores what arrives after the operation ended", async () => {
    healthy();
    const outcome = await readCapabilities(transport());
    api.port.emit({ late: true });
    api.port.drop();
    expect(outcome.ok).toBe(true);
    expect(api.port.disconnects).toBe(1);
  });
  it("fails closed when the port cannot be opened or written", async () => {
    api.connectNative = () => {
      throw new Error("Invalid native messaging host name specified.");
    };
    expect(code(await readCapabilities(transport()))).toBe("NATIVE_DISCONNECTED");
    api = new FakeApi();
    api.port.postMessage = () => {
      throw new Error("Attempting to use a disconnected port object");
    };
    expect(code(await readCapabilities(transport()))).toBe("NATIVE_DISCONNECTED");
    finished();
  });
});
