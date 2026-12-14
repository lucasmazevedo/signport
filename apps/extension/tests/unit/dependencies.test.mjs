// SPDX-License-Identifier: GPL-3.0-or-later
// The inventory check covers every document of the lockfile, and a reader that stops at one document fails.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { check } from "../../scripts/dependencies.mjs";
import { parseLockfile } from "../../scripts/lockfile.mjs";

const read = (name) => readFileSync(new URL(`../../${name}`, import.meta.url), "utf8");
const lock = read("pnpm-lock.yaml");
const inventory = JSON.parse(read("dependencies.json"));
const manifest = JSON.parse(read("package.json"));
const documents = lock.split(/^---$/m).filter((part) => part.trim());
const copy = () => structuredClone(inventory);

describe("dependency inventory", () => {
  it("matches the lockfile", () => {
    expect(check(lock, inventory, manifest)).toEqual([]);
  });
  it("reads both documents of the pnpm lockfile", () => {
    expect(documents).toHaveLength(2);
    expect(parseLockfile(lock)).toHaveLength(2);
  });
  it.each([0, 1])("fails when only document %i is read", (index) => {
    expect(check(documents[index], inventory, manifest)).not.toEqual([]);
  });
  it.each([
    ["a licence that was not accepted", (row) => Object.assign(row, { licence: "GPL-2.0-only" })],
    ["a changed integrity", (row) => Object.assign(row, { integrity: "sha512-AAAA" })],
    ["an unverified signature", (row) => Object.assign(row, { signature: "failed" })],
    ["a new lifecycle script", (row) => Object.assign(row, { lifecycle: ["postinstall"] })],
    ["a missing row", (_row, rows) => rows.shift()],
  ])("fails on %s", (_name, change) => {
    const altered = copy();
    change(altered.documents[1][0], altered.documents[1]);
    expect(check(lock, altered, manifest)).not.toEqual([]);
  });
  it("refuses a source outside the registry", () => {
    const git = lock.replace(
      /resolution: \{integrity: sha512-[^}]+\}/,
      "resolution: {tarball: https://example.invalid/x}",
    );
    expect(() => parseLockfile(git)).toThrow();
  });
});
