// SPDX-License-Identifier: GPL-3.0-or-later
// The 256 KiB guard runs BEFORE any schema validator (review A-03: it kills the surviving mutant that removed
// the size check). The generated validators are wrapped with spies; the real ones still decide.
import { beforeEach, describe, expect, it, vi } from "vitest";

const spies = vi.hoisted(() => ({ calls: [] as string[], throwOnResponse: false }));
vi.mock("../../src/generated/validators.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/generated/validators.js")>();
  const wrap =
    <A extends unknown[], R>(name: string, fn: (...args: A) => R) =>
    (...args: A): R => {
      spies.calls.push(name);
      if (name === "validateResponse" && spies.throwOnResponse) throw new Error("validator failure");
      return fn(...args);
    };
  return {
    ...real,
    validateResponse: wrap("validateResponse", real.validateResponse),
    validateGetVersionResult: wrap("validateGetVersionResult", real.validateGetVersionResult),
    validateGetCapabilitiesResult: wrap("validateGetCapabilitiesResult", real.validateGetCapabilitiesResult),
  };
});

import { interpret } from "../../src/lib/protocol";
import { ok, type Request, VERSION } from "./fake";

const ID = "01936f3c-0000-7000-8000-00000000000b";
const request: Request = { protocol: 1, requestId: ID, action: "getVersion", payload: {} };
beforeEach(() => {
  spies.calls.length = 0;
  spies.throwOnResponse = false;
});

describe("size guard before the validators", () => {
  it("never invokes a validator for a response over 256 KiB", () => {
    const outcome = interpret("getVersion", ID, ok(request, { ...VERSION, padding: "a".repeat(262_144) }));
    expect(outcome).toMatchObject({ ok: false, code: "INVALID_MESSAGE" });
    expect(spies.calls).toEqual([]);
  });
  it("never invokes a validator for a value that cannot be serialized", () => {
    let value: unknown = {};
    for (let i = 0; i < 20_000; i += 1) value = { a: value };
    expect(interpret("getVersion", ID, value)).toMatchObject({ code: "INVALID_MESSAGE" });
    expect(spies.calls).toEqual([]);
  });
  it("does invoke them for a response at the limit's side that is small (the spy is live)", () => {
    expect(interpret("getVersion", ID, ok(request, VERSION)).ok).toBe(true);
    expect(spies.calls).toEqual(["validateResponse", "validateGetVersionResult"]);
  });
  it("turns an exception from a validator into a fixed INVALID_MESSAGE", () => {
    spies.throwOnResponse = true;
    const outcome = interpret("getVersion", ID, ok(request, VERSION));
    expect(outcome).toMatchObject({ ok: false, code: "INVALID_MESSAGE" });
    expect(JSON.stringify(outcome)).not.toContain("validator failure");
  });
});
