// SPDX-License-Identifier: GPL-3.0-or-later
// The inventory check covers every document of the lockfile. The negative controls are in lockfile.test.mjs.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { check, checkPolicy } from "../../scripts/dependencies.mjs";
import { parseLockfile } from "../../scripts/lockfile.mjs";

const read = (name) => readFileSync(new URL(`../../${name}`, import.meta.url), "utf8");
const lock = read("pnpm-lock.yaml");
const inventory = JSON.parse(read("dependencies.json"));
const manifest = JSON.parse(read("package.json"));

describe("dependency inventory", () => {
  it("matches the lockfile, the workspace policy and the approved graph", () => {
    expect(
      check(
        lock,
        inventory,
        manifest,
        read("pnpm-workspace.yaml"),
        JSON.parse(read("graph-approval.json")),
        read("dependencies.json"),
      ),
    ).toEqual([]);
  });
  it("reads both documents of the pnpm lockfile", () => {
    expect(parseLockfile(lock)).toHaveLength(2);
  });
  it.each([0, 1])("fails when only document %i is read", (index) => {
    const documents = lock.split(/^---$/m).filter((part) => part.trim());
    const only = `---${documents[index].trimEnd()}\n`;
    const failures = checkPolicy(only, inventory, manifest, read("pnpm-workspace.yaml"));
    expect(failures.length).toBeGreaterThan(0);
  });
});
