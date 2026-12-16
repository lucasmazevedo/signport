// SPDX-License-Identifier: GPL-3.0-or-later
// The synthetic host as a process, and its answers through the generated validators. No browser.
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { validateGetCapabilitiesResult, validateGetVersionResult, validateResponse } from "../generated/validators.js";
import { adapt, answer, FIXTURE_ID, frame, LIMIT, STDERR } from "../host/host.mjs";

const ID = "01936f3c-0000-7000-8000-0000000000aa";
const request = (action, requestId = ID) => ({ protocol: 1, requestId, action, payload: {} });
const unframe = (bytes) => JSON.parse(bytes.subarray(4, 4 + bytes.readUInt32LE(0)).toString("utf8"));
const unframeAll = (bytes) => {
  const out = [];
  let rest = bytes;
  while (rest.length >= 4) {
    const length = rest.readUInt32LE(0);
    out.push(unframe(rest));
    rest = rest.subarray(4 + length);
  }
  return out;
};
const host = fileURLToPath(new URL("../host/host.mjs", import.meta.url));
const raw = (text) => {
  const header = Buffer.alloc(4);
  header.writeUInt32LE(Buffer.byteLength(text));
  return Buffer.concat([header, Buffer.from(text)]);
};
const dirs = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
function serve(input, scenario) {
  const work = mkdtempSync(join(tmpdir(), "signport-host-test-"));
  dirs.push(work);
  const args = [host, "--serve"];
  if (scenario) {
    writeFileSync(join(work, "scenario"), JSON.stringify(scenario));
    args.push(join(work, "scenario"), join(work, "trace"));
  }
  const run = spawnSync(process.execPath, args, { input, cwd: work });
  const trace = scenario
    ? readFileSync(join(work, "trace"), "utf8")
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line))
    : [];
  return { run, trace, work };
}

describe("synthetic host", () => {
  it.each([
    ["getVersion", validateGetVersionResult],
    ["getCapabilities", validateGetCapabilitiesResult],
  ])("frames a conforming %s answer over stdio", (action, validate) => {
    const { run } = serve(frame(request(action)));
    expect(run.status).toBe(0);
    const response = unframe(run.stdout);
    expect(response.requestId).toBe(ID);
    expect(validateResponse(response)).toBe(true);
    expect(validate(response.result)).toBe(true);
    expect(run.stderr.length).toBe(0);
  });
  it("terminates cleanly with nothing written when stdin closes between frames", () => {
    const { run } = serve(Buffer.alloc(0));
    expect([run.status, run.stdout.length, run.stderr.length]).toEqual([0, 0, 0]);
  });
  it("answers several requests in order on one connection", () => {
    const { run } = serve(Buffer.concat([frame(request("getVersion")), frame(request("getCapabilities"))]));
    expect(unframeAll(run.stdout).map((response) => Object.keys(response.result)[0])).toEqual([
      "applicationVersion",
      "digestAlgorithms",
    ]);
  });
});

describe("malformed and unexpected input", () => {
  // Answers are fixture-only: the canonical "unparsable" response, with a null request id.
  const unparsable = {
    protocol: 1,
    requestId: null,
    success: false,
    error: { code: "INVALID_MESSAGE", message: "The message is not valid.", retryable: false },
  };
  it("answers invalid JSON with the canonical unparsable response and never repeats the payload", () => {
    const { run } = serve(raw('{"secret-marker": SECRET-VALUE'));
    expect(run.status).toBe(0);
    expect(unframe(run.stdout)).toEqual(unparsable);
    expect(validateResponse(unframe(run.stdout))).toBe(true);
    expect(run.stderr.toString()).toBe("");
    expect(run.stdout.toString()).not.toContain("SECRET-VALUE");
  });
  it.each([
    ["a non-object", "7"],
    ["null", "null"],
    ["an array", "[]"],
    ["a request id that is not a UUID", JSON.stringify(request("getVersion", "not-a-uuid"))],
    ["a request id with a trailing line feed", JSON.stringify(request("getVersion", `${ID}\n`))],
    ["a missing request id", JSON.stringify({ protocol: 1, action: "getVersion", payload: {} })],
    ["another protocol", JSON.stringify({ ...request("getVersion"), protocol: 2 })],
    ["a payload that is not empty", JSON.stringify({ ...request("getVersion"), payload: { secret: "SECRET-VALUE" } })],
    ["an unknown action", JSON.stringify(request("signData"))],
    ["an action of another type", JSON.stringify({ ...request("getVersion"), action: 7 })],
  ])("answers %s with the unparsable response, and records no action it did not understand", (_name, text) => {
    const { run } = serve(raw(text));
    expect(run.status).toBe(0);
    expect(unframe(run.stdout)).toEqual(unparsable);
    expect(run.stderr.toString()).toBe("");
    expect(run.stdout.toString()).not.toContain("SECRET-VALUE");
  });
  it.each(["listCertificates", "readCertificate", "signHash"])(
    "refuses %s, an action of a later stage, with the request id and does nothing",
    (action) => {
      const { run } = serve(frame({ ...request(action), payload: {} }));
      const response = unframe(run.stdout);
      expect(validateResponse(response)).toBe(true);
      expect(response).toMatchObject({ success: false, error: { code: "INVALID_MESSAGE" } });
      expect(Object.keys(response)).not.toContain("result");
    },
  );
  it("exits with a fixed message on a truncated frame, answering nothing", () => {
    const whole = frame(request("getVersion"));
    const { run } = serve(whole.subarray(0, whole.length - 3));
    expect(run.status).toBe(1);
    expect(run.stdout.length).toBe(0);
    expect(run.stderr.toString()).toBe(STDERR.truncated);
  });
  it("exits with a fixed message on a partial header", () => {
    const { run } = serve(Buffer.from([1, 0]));
    expect([run.status, run.stderr.toString()]).toEqual([1, STDERR.truncated]);
  });
  it("exits on an oversized frame without reading it and without echoing it", () => {
    const header = Buffer.alloc(4);
    header.writeUInt32LE(LIMIT + 1);
    const { run } = serve(Buffer.concat([header, Buffer.from("SECRET-VALUE".repeat(10))]));
    expect([run.status, run.stdout.length, run.stderr.toString()]).toEqual([1, 0, STDERR.oversized]);
  });
  it("accepts a frame exactly at the limit as a message, not as a framing error", () => {
    const body = JSON.stringify({ padding: "a".repeat(LIMIT - 14) });
    expect(Buffer.byteLength(body)).toBe(LIMIT);
    const { run } = serve(raw(body));
    expect(run.status).toBe(0);
    expect(unframe(run.stdout)).toEqual(unparsable);
  });
});

describe("scenarios, replay and trace", () => {
  it("replays a fixture as it is, giving it only the request id of the fixture id", () => {
    const fixture = {
      protocol: 1,
      requestId: FIXTURE_ID,
      success: false,
      error: { code: "PIN_CANCELLED", message: "x", retryable: false },
    };
    expect(adapt(fixture, ID)).toEqual({ ...fixture, requestId: ID });
    expect(adapt({ ...fixture, requestId: null }, ID).requestId).toBeNull();
    expect(adapt({ ...fixture, requestId: "other" }, ID).requestId).toBe("other");
    expect(adapt("not an object", ID)).toBe("not an object");
    const broken = { protocol: 1, requestId: FIXTURE_ID, success: true };
    expect(adapt(broken, ID)).toEqual({ ...broken, requestId: ID }); // intentional invalidity is kept
  });
  it("answers each process from its own list and records only action and request id", () => {
    const scenario = { processes: [[{ respond: { protocol: 1, requestId: FIXTURE_ID, success: true } }]] };
    const first = serve(frame(request("getVersion")), scenario);
    expect(unframe(first.run.stdout)).toEqual({ protocol: 1, requestId: ID, success: true });
    expect(first.trace).toEqual([{ process: 1, action: "getVersion", requestId: ID, valid: true }]);
    expect(first.run.stderr.length).toBe(0);
  });
  it("records whether each request passed the request schema, and nothing of an invalid one", () => {
    const scenario = { processes: [[{ default: true }, { default: true }]] };
    const bad = { protocol: 1, requestId: ID, action: "getVersion", payload: { secret: "do-not-log" } };
    const both = serve(Buffer.concat([frame(request("getVersion")), frame(bad)]), scenario);
    expect(both.trace.map((line) => line.valid)).toEqual([true, false]);
    expect(JSON.stringify(both.trace)).not.toContain("do-not-log");
    expect(both.run.stderr.toString()).not.toContain("do-not-log");
  });
  it("numbers successive processes in one state directory", () => {
    const work = mkdtempSync(join(tmpdir(), "signport-host-test-"));
    dirs.push(work);
    writeFileSync(join(work, "scenario"), JSON.stringify({ processes: [[{ default: true }], [{ exit: true }]] }));
    const args = [host, "--serve", join(work, "scenario"), join(work, "trace")];
    const one = spawnSync(process.execPath, args, { input: frame(request("getVersion")), cwd: work });
    const two = spawnSync(process.execPath, args, { input: frame(request("getVersion")), cwd: work });
    expect(unframe(one.stdout).success).toBe(true);
    expect([two.status, two.stdout.length]).toEqual([0, 0]);
    expect(
      readFileSync(join(work, "trace"), "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line).process),
    ).toEqual([1, 2]);
  });
  it.each([
    ["silent", { silent: true }, 0],
    ["exit", { exit: true }, 0],
  ])("%s writes nothing", (_name, step) => {
    expect(answer(step, request("getVersion"))?.length ?? null).toSatisfy((value) => value === 0 || value === null);
  });
  it("offers the version advertisement and the wrong id as plain scenario steps", () => {
    const unsupported = unframe(answer({ default: true, versions: [2] }, request("getVersion")));
    expect(unsupported.result.supportedProtocolVersions).toEqual([2]);
    expect(unframe(answer({ default: true, requestId: FIXTURE_ID }, request("getVersion"))).requestId).toBe(FIXTURE_ID);
  });
  it("never answers an action of a later stage with a result", () => {
    for (const action of ["listCertificates", "readCertificate", "signHash"]) {
      expect(unframe(answer({ default: true }, request(action))).success).toBe(false);
    }
  });
});
