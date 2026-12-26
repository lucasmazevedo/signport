// SPDX-License-Identifier: GPL-3.0-or-later
// The synthetic host of the browser campaign, protocol 2 (P3-D3): trust status and removal over a synthetic registry.
// Its answers are compared with the golden answers of the real Desktop host, and validated by the protocol 2 schemas.
// It is a test double: it creates no trust, reads no certificate and touches no hardware.
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  validateGetTrustStatusResult2,
  validateRequest2,
  validateResponse,
  validateResponse2,
} from "../generated/validators.js";
import { goldenLines } from "../host/golden.mjs";
import { answer, answer2, CAPABILITIES_2, frame, VERSION_DUAL } from "../host/host.mjs";

const ID = "01936f3c-0000-7000-8000-00000000000b";
const ISSUER = "https://a.example.invalid";
const OTHER = "https://b.example.invalid";
const INSTANCE = "01936f3c-0000-7000-8000-0000000000aa";
const golden = goldenLines("responses.protocol-2.jsonl");
const request2 = (action, payload = {}, requestId = ID) => ({ protocol: 2, requestId, action, payload });
const unframe = (bytes) => JSON.parse(bytes.subarray(4, 4 + bytes.readUInt32LE(0)).toString("utf8"));
const world = (trust = { [ISSUER]: INSTANCE }) => ({ dual: true, trust: { ...trust }, changed: false });
const ask = (step, request, w = world()) => answer(step, request, w);
const reply = (bytes) => unframe(bytes);
const fromGolden = (name, index = 0) => golden.filter((line) => line.name === name)[index].response;

describe("protocol 2 answers of the synthetic host against the Desktop golden answers", () => {
  it("lists getTrustStatus and removeTrust exactly as the golden getCapabilities does", () => {
    const response = reply(ask(undefined, request2("getCapabilities")));
    expect(response).toEqual(fromGolden("getCapabilities"));
    expect(response.result).toEqual(CAPABILITIES_2);
    expect(validateResponse2(response)).toBe(true);
  });
  it("answers getTrustStatus trusted with the golden shape (an instance id) and untrusted without one", () => {
    const trusted = reply(ask(undefined, request2("getTrustStatus", { issuer: ISSUER })));
    expect(trusted).toEqual(fromGolden("getTrustStatus", 0));
    const untrusted = reply(ask(undefined, request2("getTrustStatus", { issuer: OTHER })));
    expect(untrusted).toEqual(fromGolden("getTrustStatus", 1));
    expect(validateResponse2(trusted) && validateResponse2(untrusted)).toBe(true);
  });
  it("follows the golden sequence of a removal: untrusted, confirmed, status untrusted, then untrusted again", () => {
    const w = world();
    const removal = request2("removeTrust", { issuer: ISSUER, instanceId: INSTANCE });
    expect(reply(ask({ remove: "declined" }, removal, w))).toEqual(fromGolden("removeTrust", 1));
    expect(w.trust[ISSUER]).toBe(INSTANCE);
    expect(reply(ask(undefined, removal, w))).toEqual(fromGolden("removeTrust", 2));
    expect(w.changed).toBe(true);
    expect(reply(ask(undefined, request2("getTrustStatus", { issuer: ISSUER }), w))).toEqual(
      fromGolden("getTrustStatus", 2),
    );
    expect(reply(ask(undefined, removal, w))).toEqual(fromGolden("removeTrust", 3));
  });
  it("refuses a removal of another instance or of an issuer it never trusted, and removes nothing", () => {
    const w = world();
    const other = "01936f3c-0000-7000-8000-0000000000bb";
    expect(reply(ask(undefined, request2("removeTrust", { issuer: ISSUER, instanceId: other }), w))).toEqual(
      fromGolden("removeTrust", 0),
    );
    expect(reply(ask(undefined, request2("removeTrust", { issuer: OTHER, instanceId: INSTANCE }), w))).toEqual(
      fromGolden("removeTrust", 0),
    );
    expect(w.trust).toEqual({ [ISSUER]: INSTANCE });
  });
  it("models a registry changed by someone else during the removal: the host answers untrusted and the entry is gone", () => {
    const w = world();
    const response = reply(
      ask({ remove: "changed" }, request2("removeTrust", { issuer: ISSUER, instanceId: INSTANCE }), w),
    );
    expect(response).toEqual(fromGolden("removeTrust", 0));
    expect(w.trust).toEqual({});
  });
  it("forces a status for a scenario, and a canonical failure, without touching the registry", () => {
    const w = world({});
    const forced = reply(ask({ status: "trusted" }, request2("getTrustStatus", { issuer: ISSUER }), w));
    expect(forced).toMatchObject({ success: true, result: { trusted: true, instanceId: INSTANCE } });
    expect(validateResponse2(forced)).toBe(true);
    const failed = reply(ask({ error: "INTERNAL_ERROR" }, request2("getTrustStatus", { issuer: ISSUER }), w));
    expect(failed).toMatchObject({ protocol: 2, success: false, error: { code: "INTERNAL_ERROR", retryable: false } });
    expect(validateResponse2(failed)).toBe(true);
    expect(w.trust).toEqual({});
  });
  it("answers with a wrong request id, a malformed body, silence or an exit when the step says so", () => {
    const q = request2("getTrustStatus", { issuer: ISSUER });
    expect(reply(ask({ requestId: "01936f3c-0000-7000-8000-0000000000dd" }, q)).requestId).not.toBe(ID);
    expect(ask({ silent: true }, q).length).toBe(0);
    expect(ask({ exit: true }, q)).toBeNull();
    const malformed = reply(
      ask({ respond: { protocol: 2, requestId: ID, success: true, result: { trusted: "yes" } } }, q),
    );
    expect(validateGetTrustStatusResult2(malformed.result)).toBe(false);
  });
  it("lists only the capabilities a scenario names (a host that cannot remove trust)", () => {
    const response = reply(ask({ capabilities: ["getCapabilities", "getTrustStatus"] }, request2("getCapabilities")));
    expect(response.result.capabilities).toEqual(["getCapabilities", "getTrustStatus"]);
    expect(validateResponse2(response)).toBe(true);
  });
  it("refuses a protocol 2 request the schema refuses, without echoing it, and any action of a later stage", () => {
    for (const bad of [
      request2("getTrustStatus", { issuer: "http://a.example.invalid" }),
      request2("getTrustStatus", { issuer: ISSUER, secret: "SECRET-VALUE" }),
    ]) {
      expect(validateRequest2(bad)).toBe(false);
      const response = reply(answer2(undefined, bad, world()));
      expect(response).toMatchObject({ success: false, error: { code: "INVALID_MESSAGE" } });
      expect(JSON.stringify(response)).not.toContain("SECRET-VALUE");
    }
  });
  it.each(["listCertificates", "readCertificate", "signHash"])(
    "refuses %s, an action of a later stage, and does nothing",
    (action) => {
      const response = reply(answer2(undefined, request2(action), world()));
      expect(response).toMatchObject({
        protocol: 2,
        success: false,
        error: { code: "INVALID_MESSAGE" },
      });
      expect(Object.keys(response)).not.toContain("result");
    },
  );
  it("advertises both protocols in getVersion only when the scenario is dual, and a protocol 1 host stays as in D1", () => {
    const dual = reply(ask(undefined, { protocol: 1, requestId: ID, action: "getVersion", payload: {} }));
    expect(dual.result.supportedProtocolVersions).toEqual([1, 2]);
    expect(dual.result).toEqual(VERSION_DUAL);
    expect(validateResponse(dual)).toBe(true);
    const single = reply(
      answer(undefined, { protocol: 1, requestId: ID, action: "getVersion", payload: {} }, { dual: false, trust: {} }),
    );
    expect(single.result.supportedProtocolVersions).toEqual([1]);
    const refused = reply(
      answer(undefined, request2("getCapabilities"), { dual: false, trust: { [ISSUER]: INSTANCE } }),
    );
    expect(refused).toMatchObject({ protocol: 1, requestId: null, success: false, error: { code: "INVALID_MESSAGE" } });
  });
});

const dirs = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
const host = fileURLToPath(new URL("../host/host.mjs", import.meta.url));

describe("the registry across the processes of one scenario", () => {
  it("keeps a confirmed removal for the next process and records the issuer, never an instance id, in the trace", () => {
    const work = mkdtempSync(join(tmpdir(), "signport-host2-test-"));
    dirs.push(work);
    const state = join(work, "state");
    const scenario = { dual: true, trust: { [ISSUER]: INSTANCE }, processes: [] };
    writeFileSync(join(work, "scenario"), JSON.stringify(scenario));
    const run = (message) => {
      const result = spawnSync(process.execPath, [host, "--serve", join(work, "scenario"), join(state, "trace")], {
        input: frame(message),
        cwd: work,
      });
      return unframe(result.stdout);
    };
    spawnSync("mkdir", ["-p", state]);
    const first = run(request2("removeTrust", { issuer: ISSUER, instanceId: INSTANCE }));
    expect(first).toMatchObject({ success: true, result: { removed: true } });
    const second = run(request2("getTrustStatus", { issuer: ISSUER }, "01936f3c-0000-7000-8000-0000000000cc"));
    expect(second).toMatchObject({ success: true, result: { trusted: false } });
    const trace = readFileSync(join(state, "trace"), "utf8").trim().split("\n").map(JSON.parse);
    expect(trace).toEqual([
      { process: 1, action: "removeTrust", requestId: ID, protocol: 2, valid: true, issuer: ISSUER },
      {
        process: 2,
        action: "getTrustStatus",
        requestId: "01936f3c-0000-7000-8000-0000000000cc",
        protocol: 2,
        valid: true,
        issuer: ISSUER,
      },
    ]);
    expect(JSON.stringify(trace)).not.toContain(INSTANCE);
  });
});
