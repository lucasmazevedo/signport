// SPDX-License-Identifier: GPL-3.0-or-later
// The native side of signHash over a port driven by hand. Nothing here is a certificate or a signature.
import { describe, expect, it, vi } from "vitest";
import { signHash } from "../../src/lib/transport";
import { FakeApi, type Request } from "./fake";

const ORIGIN = "https://app.example";
const INPUTS = {
  attemptId: "01936f3c-0000-7000-8000-0000000000dd",
  signedAttributesDigestB64: `${"A".repeat(43)}=`,
  digestAlgorithm: "SHA-256",
  signatureAlgorithm: "RSA_PKCS1_V1_5",
  certificateSha256: "a".repeat(64),
  authorization: "eyJhbGci.eyJqdGki.c2lnbmF0",
};
const SIGNED = {
  attemptId: INPUTS.attemptId,
  certificateSha256: INPUTS.certificateSha256,
  signatureAlgorithm: INPUTS.signatureAlgorithm,
  signatureB64: btoa("s".repeat(256)),
};

function host(result: object, listed = true, versions = [1, 2]) {
  const api = new FakeApi();
  api.port.answer = (request: Request, port) => {
    const ok = (value: object) => ({ requestId: request.requestId, success: true, result: value });
    if (request.action === "getVersion") {
      port.emit({
        protocol: 1,
        ...ok({
          applicationVersion: "0.1.0",
          supportedProtocolVersions: versions,
          capabilities: ["getVersion", "getCapabilities"],
          platform: "windows-x64",
        }),
      });
    } else if (request.action === "getCapabilities") {
      port.emit({
        protocol: 2,
        ...ok({
          digestAlgorithms: ["SHA-256"],
          signatureAlgorithms: ["RSA_PKCS1_V1_5"],
          keyProviders: [],
          maxMessageBytes: 262_144,
          capabilities: listed ? ["getCapabilities", "signHash"] : ["getCapabilities"],
        }),
      });
    } else port.emit({ protocol: 2, ...ok(result) });
  };
  return api;
}
const run = (api: FakeApi, inputs: typeof INPUTS = INPUTS, signal = new AbortController().signal) =>
  signHash({ api, host: "h" }, ORIGIN, inputs, signal);
const actions = (api: FakeApi) => api.port.sent.map((request) => (request as Request).action);

describe("signHash on the native port", () => {
  it("waits as long as an authorization lives and the person takes", async () => {
    vi.useFakeTimers();
    try {
      const api = host(SIGNED);
      const answer = api.port.answer;
      api.port.answer = (request: Request, port) => {
        if (request.action === "signHash") setTimeout(() => answer?.(request, port), 330_000);
        else answer?.(request, port);
      };
      const outcome = run(api);
      await vi.advanceTimersByTimeAsync(330_000);
      await expect(outcome).resolves.toMatchObject({ ok: true });
    } finally {
      vi.useRealTimers();
    }
  });

  it("sends the origin and the inputs once, on protocol 2, and closes the port", async () => {
    const api = host(SIGNED);
    expect(await run(api)).toEqual({ ok: true, value: SIGNED });
    expect(actions(api)).toEqual(["getVersion", "getCapabilities", "signHash"]);
    expect((api.port.sent.at(-1) as Request).payload).toEqual({ origin: ORIGIN, ...INPUTS });
    expect(api.port.disconnects).toBe(1);
  });
  it.each<[string, boolean, number[]]>([
    ["that does not list it", false, [1, 2]],
    ["without protocol 2", true, [1]],
  ])("sends no signature request to a host %s", async (_name, listed, versions) => {
    const api = host(SIGNED, listed, versions);
    expect(await run(api)).toMatchObject({ ok: false, code: "DRIVER_UNAVAILABLE" });
    expect(actions(api)).not.toContain("signHash");
  });
  it("opens no port for inputs the schema refuses", async () => {
    const api = host(SIGNED);
    expect(await run(api, { ...INPUTS, certificateSha256: "x" })).toMatchObject({ code: "INVALID_MESSAGE" });
    expect(api.hosts).toEqual([]);
  });
  it("does not accept a result that is not a signature", async () => {
    const api = host({ ...SIGNED, extra: true });
    expect(await run(api)).toMatchObject({ ok: false, code: "INVALID_MESSAGE" });
  });
  it("sends nothing when the page already left", async () => {
    const api = host(SIGNED);
    const gone = new AbortController();
    gone.abort();
    expect(await run(api, INPUTS, gone.signal)).toMatchObject({ ok: false });
    expect(api.hosts).toEqual([]);
  });
});
