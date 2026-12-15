// SPDX-License-Identifier: GPL-3.0-or-later
// Where a failure came from (review SR-D1-01, SR-D1-02): a valid host error is "host"; every failure the
// extension makes itself is "extension"; a `source` carried by a response or a message is never read.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ERROR_MESSAGES, failure } from "../../src/lib/errors";
import { coalesce, MAX_CALLERS, serve } from "../../src/lib/internal";
import { runDiagnostics } from "../../src/lib/popup";
import { interpret } from "../../src/lib/protocol";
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
  vi.useRealTimers();
});
const transport = () => ({ api, host: HOST });

describe("failure provenance in the transport", () => {
  it("a valid host INTERNAL_ERROR is from the host, one-shot and port", async () => {
    api.send = async (message) => refused(message, "INTERNAL_ERROR");
    expect(await diagnose(transport())).toMatchObject({ ok: false, code: "INTERNAL_ERROR", source: "host" });
    api.port.answer = (message, port) => port.emit(refused(message, "INTERNAL_ERROR"));
    expect(await readCapabilities(transport())).toMatchObject({ ok: false, code: "INTERNAL_ERROR", source: "host" });
  });

  it("a locally generated INTERNAL_ERROR is from the extension, with the same code and text", async () => {
    const local = await diagnose({
      ...transport(),
      requestId: () => {
        throw new Error("secret");
      },
    });
    api.send = async (message) => refused(message, "INTERNAL_ERROR");
    const fromHost = await diagnose(transport());
    expect(local).toMatchObject({ ok: false, code: "INTERNAL_ERROR", source: "extension" });
    expect(fromHost).toMatchObject({ ok: false, code: "INTERNAL_ERROR", source: "host" });
    expect(local.ok ? "" : local.message).toBe(fromHost.ok ? "" : fromHost.message);
    expect(JSON.stringify(local)).not.toContain("secret");
  });

  it("a host ORIGIN_DENIED and the browser's refusal are told apart", async () => {
    api.send = async (message) => refused(message, "ORIGIN_DENIED");
    expect(await diagnose(transport())).toMatchObject({ ok: false, code: "ORIGIN_DENIED", source: "host" });
    api.send = async () => {
      throw new Error("Access to the specified native messaging host is forbidden.");
    };
    expect(await diagnose(transport())).toMatchObject({ ok: false, code: "ORIGIN_DENIED", source: "extension" });
  });

  it("HOST_MISSING, a timeout, an invalid response and a disconnection are from the extension", async () => {
    api.send = async () => {
      throw new Error("Specified native messaging host not found.");
    };
    expect(await diagnose(transport())).toMatchObject({ code: "HOST_MISSING", source: "extension" });
    api.send = async () => ({ garbage: true });
    expect(await diagnose(transport())).toMatchObject({ code: "INVALID_MESSAGE", source: "extension" });
    api.send = () => new Promise(() => {});
    const pending = diagnose(transport());
    await vi.advanceTimersByTimeAsync(10_000);
    expect(await pending).toMatchObject({ code: "TIMEOUT", source: "extension" });
  });

  it("a VERSION_UNSUPPORTED from the host is from the host, one chosen locally is from the extension", async () => {
    api.send = async (message) => refused(message, "VERSION_UNSUPPORTED", { supportedProtocolVersions: [2] });
    expect(await diagnose(transport())).toMatchObject({ code: "VERSION_UNSUPPORTED", source: "host" });
    api.port.answer = (message, port) =>
      port.emit(ok(message, { ...VERSION, supportedProtocolVersions: [2], capabilities: ["getVersion"] }));
    expect(await readCapabilities(transport())).toMatchObject({ code: "VERSION_UNSUPPORTED", source: "extension" });
  });

  it("a native RATE_LIMITED is not a valid native error: it is refused as invalid, from the extension", async () => {
    api.send = async (message) => refused(message, "RATE_LIMITED");
    expect(await diagnose(transport())).toMatchObject({ code: "INVALID_MESSAGE", source: "extension" });
    api.port.answer = (message, port) => port.emit(refused(message, "RATE_LIMITED"));
    expect(await readCapabilities(transport())).toMatchObject({ code: "INVALID_MESSAGE", source: "extension" });
  });

  it("a source carried by a response is never read", () => {
    const forgedFailure = { ok: false, code: "INTERNAL_ERROR", message: "x", source: "host" };
    expect(interpret("getVersion", ID, forgedFailure)).toMatchObject({ code: "INVALID_MESSAGE", source: "extension" });
    const wrongId = { ...refused(request, "INTERNAL_ERROR"), requestId: "01936f3c-0000-7000-8000-0000000000ff" };
    const withSource = { ...wrongId, error: { ...wrongId.error, source: "host" }, source: "host" };
    expect(interpret("getVersion", ID, withSource)).toMatchObject({ code: "INVALID_MESSAGE", source: "extension" });
    const asked = { ...refused(request, "INTERNAL_ERROR"), source: "extension" };
    const outcome = interpret("getVersion", ID, asked);
    // Either the schema refuses the extra key, or the error is the host's; the claimed source decides nothing.
    expect(outcome).toMatchObject(
      outcome.ok ? {} : outcome.code === "INVALID_MESSAGE" ? { source: "extension" } : { source: "host" },
    );
  });
});

describe("local refusals", () => {
  it("RATE_LIMITED while a call is outstanding is local and says what is happening", async () => {
    const outstanding: Outstanding = { busy: true };
    const outcome = await diagnose({ ...transport(), outstanding });
    expect(outcome).toMatchObject({
      ok: false,
      code: "RATE_LIMITED",
      source: "extension",
      message: "A diagnostic request is still in progress. Try again later.",
    });
  });

  it("the excess caller and an internal rejection are local", async () => {
    const callers = coalesce(() => new Promise<never>(() => {}), MAX_CALLERS);
    for (let i = 0; i < MAX_CALLERS; i += 1) expect(callers()).not.toBeNull();
    expect(callers()).toBeNull();
    const replies: unknown[] = [];
    serve(
      () => null,
      (value) => replies.push(value),
    );
    serve(
      () => Promise.reject(new Error("secret")),
      (value) => replies.push(value),
    );
    await vi.advanceTimersByTimeAsync(0);
    expect(replies).toEqual([
      expect.objectContaining({ code: "RATE_LIMITED", source: "extension" }),
      expect.objectContaining({ code: "INTERNAL_ERROR", source: "extension" }),
    ]);
    expect(JSON.stringify(replies)).not.toContain("secret");
  });

  it("failure() defaults to the extension and only an explicit argument says host", () => {
    expect(failure("INTERNAL_ERROR").source).toBe("extension");
    expect(failure("INTERNAL_ERROR", undefined, "host").source).toBe("host");
    expect(ERROR_MESSAGES.RATE_LIMITED).toBe("A diagnostic request is still in progress. Try again later.");
  });
});

describe("the popup", () => {
  const run = async (answers: unknown[]) => {
    const shown: Record<string, string> = {};
    const sent: string[] = [];
    await runDiagnostics(
      async (message) => {
        sent.push(message.type);
        return answers.shift();
      },
      (id, text) => {
        shown[id] = text;
      },
    );
    return { shown, sent };
  };
  const connected = { ok: true, value: { applicationVersion: "0.1.0", platform: "windows-x64" } };

  it("shows the source of a host failure and of a local one, as fixed text", async () => {
    const fromHost = await run([failure("INTERNAL_ERROR", undefined, "host")]);
    expect(fromHost.shown.source).toBe("host");
    const fromExtension = await run([failure("INTERNAL_ERROR")]);
    expect(fromExtension.shown.source).toBe("extension");
    expect(fromExtension.shown.error).toBe(`INTERNAL_ERROR: ${ERROR_MESSAGES.INTERNAL_ERROR}`);
  });

  it("shows an unrecognised or missing source as unknown and never echoes it", async () => {
    for (const source of ["<img src=x onerror=alert(1)>", "HOST", undefined, 7]) {
      const { shown } = await run([{ ...failure("TIMEOUT"), source }]);
      expect(shown.source).toBe("unknown");
      expect(JSON.stringify(shown)).not.toContain("onerror");
    }
  });

  it("stops after a failed diagnose instead of asking for capabilities", async () => {
    const { sent, shown } = await run([failure("HOST_MISSING"), { ok: true, value: {} }]);
    expect(sent).toEqual(["diagnose"]);
    expect(shown.status).toBe("Not available");
  });

  it("asks for capabilities after a successful diagnose and shows that failure's source", async () => {
    const { sent, shown } = await run([connected, failure("INVALID_MESSAGE")]);
    expect(sent).toEqual(["diagnose", "capabilities"]);
    expect(shown.source).toBe("extension");
  });
});
