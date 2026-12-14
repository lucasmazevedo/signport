// SPDX-License-Identifier: GPL-3.0-or-later
// The synthetic host as a process, and its answers through the generated validators. No browser.
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { validateGetCapabilitiesResult, validateGetVersionResult, validateResponse } from "../generated/validators.js";
import { answer, frame } from "../host/host.mjs";

const request = (action) => ({ protocol: 1, requestId: "01936f3c-0000-7000-8000-00000000000b", action, payload: {} });
const unframe = (bytes) => JSON.parse(bytes.subarray(4, 4 + bytes.readUInt32LE(0)).toString("utf8"));

describe("synthetic host", () => {
  it.each([
    ["getVersion", validateGetVersionResult],
    ["getCapabilities", validateGetCapabilitiesResult],
  ])("frames a conforming %s answer over stdio", (action, validate) => {
    const host = fileURLToPath(new URL("../host/host.mjs", import.meta.url));
    const run = spawnSync(process.execPath, [host, "--serve"], { input: frame(request(action)) });
    expect(run.status).toBe(0);
    const response = unframe(run.stdout);
    expect(validateResponse(response)).toBe(true);
    expect(validate(response.result)).toBe(true);
    expect(run.stderr.length).toBe(0);
  });
  it("answers no other action", () => {
    expect(answer("ok", request("signHash"))).toBeNull();
  });
});
