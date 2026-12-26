// SPDX-License-Identifier: GPL-3.0-or-later
// The native side of selectCertificate over a port driven by hand. Nothing here is a certificate.
import { describe, expect, it } from "vitest";
import { selectCertificate } from "../../src/lib/transport";
import { FakeApi, type Request } from "./fake";

const ORIGIN = "https://app.example";
const JWS = "eyJhbGci.eyJqdGki.c2lnbmF0";
const IDENTIFY = {
  selectionId: "01936f3c-0000-7000-8000-0000000000bb",
  keyAlgorithm: "RSA",
  expiresOn: "2099-01-01",
  label: "SINTÉTICO",
};
const SIGNING = {
  selectionId: "01936f3c-0000-7000-8000-0000000000cc",
  certificateDerB64: "MAMCAQE=",
  chainDerB64: [],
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
          capabilities: listed ? ["getCapabilities", "selectCertificate"] : ["getCapabilities"],
        }),
      });
    } else port.emit({ protocol: 2, ...ok(result) });
  };
  return api;
}
const run = (api: FakeApi, authorization?: string, signal = new AbortController().signal) =>
  selectCertificate({ api, host: "h" }, ORIGIN, authorization, signal);
const last = (api: FakeApi) => api.port.sent.at(-1) as Request;

describe("selectCertificate on the native port", () => {
  it("sends origin and purpose only for identification", async () => {
    const api = host(IDENTIFY);
    expect(await run(api)).toEqual({ ok: true, value: IDENTIFY });
    expect(last(api).payload).toEqual({ origin: ORIGIN, purpose: "identify" });
    expect(api.port.disconnects).toBe(1);
  });
  it("sends the authorization for a signing selection", async () => {
    const api = host(SIGNING);
    expect(await run(api, JWS)).toEqual({ ok: true, value: SIGNING });
    expect(last(api).payload).toEqual({ origin: ORIGIN, purpose: "select-signing-certificate", authorization: JWS });
  });
  it.each<[string, object, string | undefined]>([
    ["a signing result to an identification", SIGNING, undefined],
    ["an identification result to a signing selection", IDENTIFY, JWS],
    ["a result with an extra member", { ...IDENTIFY, certificateSha256: "a".repeat(64) }, undefined],
  ])("does not accept %s", async (_name, result, authorization) => {
    expect(await run(host(result), authorization)).toMatchObject({ ok: false, code: "INVALID_MESSAGE" });
  });
  it("never emulates an action the host does not list", async () => {
    for (const api of [host(IDENTIFY, false), host(IDENTIFY, true, [1])]) {
      expect(await run(api)).toMatchObject({ ok: false, code: "DRIVER_UNAVAILABLE" });
      expect(api.port.sent.map((request) => request.action)).not.toContain("selectCertificate");
    }
  });
  it("opens no port for a malformed authorization or an origin that is not https", async () => {
    const api = host(SIGNING);
    expect(await run(api, "not a jws")).toMatchObject({ code: "INVALID_MESSAGE" });
    expect(
      await selectCertificate({ api, host: "h" }, "http://a.example", undefined, new AbortController().signal),
    ).toMatchObject({ code: "INVALID_MESSAGE" });
    expect(api.hosts).toEqual([]);
  });
  it("closes the port as soon as the caller aborts, which cancels the window", async () => {
    const api = host(IDENTIFY);
    const answer = api.port.answer;
    const caller = new AbortController();
    api.port.answer = (request, port) => {
      if (request.action === "selectCertificate") caller.abort();
      else answer(request, port);
    };
    expect(await run(api, undefined, caller.signal)).toMatchObject({ ok: false, code: "NATIVE_DISCONNECTED" });
    expect(api.port.disconnects).toBe(1);
  });
  it("starts nothing for a caller that already gave up", async () => {
    const api = host(IDENTIFY);
    const caller = new AbortController();
    caller.abort();
    await run(api, undefined, caller.signal);
    expect(api.hosts).toEqual([]);
  });
});
