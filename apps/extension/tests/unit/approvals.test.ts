// SPDX-License-Identifier: GPL-3.0-or-later
// What is read from storage is never trusted as it is: each entry must be exactly an approval of this build, once.
import { describe, expect, it } from "vitest";
import { MAX_APPROVALS, readApprovals, STORAGE_KEY, writeApprovals } from "../../src/lib/approvals";
import { FakeStorage, INSTANCE_A, INSTANCE_B, Log, SITE_A, SITE_B } from "./site-fakes";

const policy = { allowLocalhost: false };
const entry = (origin: string, instanceId = INSTANCE_A) => ({
  origin,
  issuer: origin,
  instanceId,
  approvedAt: "2026-12-19T12:00:00.000Z",
});

function storage(value: unknown): FakeStorage {
  const area = new FakeStorage(new Log());
  if (value !== undefined) area.data[STORAGE_KEY] = value;
  return area;
}

describe("approvals in storage", () => {
  it("reads nothing as no approvals", async () => {
    expect(await readApprovals(storage(undefined), policy)).toEqual({ approvals: [], rejected: 0 });
  });

  it("reads what was written, entry for entry", async () => {
    const area = storage(undefined);
    await writeApprovals(area, [entry(SITE_A), entry(SITE_B, INSTANCE_B)]);
    const read = await readApprovals(area, policy);
    expect(read.approvals).toEqual([entry(SITE_A), entry(SITE_B, INSTANCE_B)]);
    expect(read.rejected).toBe(0);
  });

  it.each([
    ["not a list", { origin: SITE_A }],
    ["a string", "approved"],
    ["null", null],
  ])("treats a value that is %s as no approvals at all", async (_name, value) => {
    expect(await readApprovals(storage(value), policy)).toEqual({ approvals: [], rejected: 1 });
  });

  it.each([
    ["an extra member", { ...entry(SITE_A), certificate: "AAAA" }],
    ["a missing member", { origin: SITE_A, issuer: SITE_A, instanceId: INSTANCE_A }],
    ["an issuer that is not the origin", { ...entry(SITE_A), issuer: SITE_B }],
    ["an origin that is not canonical", entry("https://A.example.invalid")],
    ["an origin padded with white space", entry(" https://a.example.invalid")],
    ["an origin with a trailing newline", entry("https://a.example.invalid\n")],
    ["an origin with a path", entry(`${SITE_A}/x`)],
    ["a plain http origin", entry("http://a.example.invalid")],
    ["an address", entry("https://10.0.0.1")],
    ["localhost in a distributed build", entry("https://localhost")],
    ["an instance id that is not a uuid", entry(SITE_A, "not-a-uuid")],
    ["a time that is not a time", { ...entry(SITE_A), approvedAt: "yesterday" }],
    ["a number", 7],
    ["null", null],
    ["a nested list", [entry(SITE_A)]],
  ])("drops an entry with %s and counts it", async (_name, bad) => {
    const read = await readApprovals(storage([entry(SITE_B, INSTANCE_B), bad]), policy);
    expect(read.approvals).toEqual([entry(SITE_B, INSTANCE_B)]);
    expect(read.rejected).toBe(1);
  });

  it("keeps an origin once and drops the repeat", async () => {
    const read = await readApprovals(storage([entry(SITE_A), entry(SITE_A, INSTANCE_B)]), policy);
    expect(read.approvals).toHaveLength(1);
    expect(read.approvals[0]?.instanceId).toBe(INSTANCE_A);
    expect(read.rejected).toBe(1);
  });

  it("keeps at most as many approvals as the host stores installations", async () => {
    const many = Array.from({ length: MAX_APPROVALS + 3 }, (_v, i) => entry(`https://s${i}.example.invalid`));
    const read = await readApprovals(storage(many), policy);
    expect(read.approvals).toHaveLength(MAX_APPROVALS);
    expect(read.rejected).toBe(3);
  });

  it("accepts localhost only where the build allows it", async () => {
    const stored = [entry("https://localhost:8443")];
    expect((await readApprovals(storage(stored), { allowLocalhost: true })).approvals).toHaveLength(1);
    expect((await readApprovals(storage(stored), { allowLocalhost: false })).approvals).toHaveLength(0);
  });

  it("lets a storage failure reach the caller, which then fails closed", async () => {
    const area = storage([entry(SITE_A)]);
    area.failGet = true;
    await expect(readApprovals(area, policy)).rejects.toThrow();
  });
});
