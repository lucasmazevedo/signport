// SPDX-License-Identifier: GPL-3.0-or-later
// Negative controls for the strict lockfile reader and the dependency policy gate (plan P3 §11, review C-02, C-05).
// Every case alters a real copy of the lockfile in memory and expects the gate to refuse it, never to skip it.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { check, readWorkspacePolicy } from "../../scripts/dependencies.mjs";
import { parseLockfile } from "../../scripts/lockfile.mjs";

const read = (name) => readFileSync(new URL(`../../${name}`, import.meta.url), "utf8");
const lock = read("pnpm-lock.yaml");
const inventory = JSON.parse(read("dependencies.json"));
const manifest = JSON.parse(read("package.json"));
const workspace = read("pnpm-workspace.yaml");
const approval = JSON.parse(read("graph-approval.json"));
const gate = (text, over = {}) =>
  check(text, over.inventory ?? inventory, over.manifest ?? manifest, over.workspace ?? workspace, approval);
const PKG = "  evil@1.0.0:\n    resolution: {integrity: sha512-AAAAAAAA}\n\n";
const SNAP = "  evil@1.0.0: {}\n\n";
const inject = (text, anchor, addition) => {
  expect(text.split(anchor).length).toBe(3); // anchor occurs once per document
  const at = text.lastIndexOf(anchor);
  return text.slice(0, at) + addition + text.slice(at);
};
const secondDocument = lock.slice(lock.lastIndexOf("---\nlockfileVersion"));

describe("strict lockfile reader", () => {
  it("reads the real lockfile completely", () => {
    const [manager, project] = parseLockfile(lock);
    expect([manager.packages.size, project.packages.size]).toEqual([15, 183]);
    expect(manager.snapshots.size).toBe(15);
    expect(project.snapshots.size).toBe(183);
  });

  it("refuses the reviewed bypass: a column-zero comment before an injected package", () => {
    const attack = lock.replace("\nsnapshots:\n\n  '@1natsu", `\n# x\n${PKG}snapshots:\n\n  '@1natsu`);
    // The previous reader returned no failure and counts unchanged for this input.
    expect(attack).not.toBe(lock);
    expect(() => parseLockfile(attack)).toThrow(/unsupported line|unexpected/);
    expect(() => gate(attack)).toThrow(/lockfile/);
  });

  it.each([
    ["a column-zero comment", (t) => t.replace("\npackages:\n", "\n# comment\npackages:\n")],
    ["an indented comment", (t) => t.replace("\npackages:\n\n", "\npackages:\n  # comment\n\n")],
    ["an unexpected section header", (t) => `${t.slice(0, -1)}\nextra:\n  a: b\n`],
    ["an unexpected top-level scalar", (t) => t.replace("lockfileVersion: '9.0'", "lockfileVersion: '9.0'\nfoo: bar")],
    [
      "sections out of order",
      (t) =>
        t
          .replace(/^packages:/m, "zzz:")
          .replace("snapshots:", "packages:")
          .replace("zzz:", "snapshots:"),
    ],
    ["a different lockfile version", (t) => t.replace("lockfileVersion: '9.0'", "lockfileVersion: '10.0'")],
    ["a tab", (t) => t.replace("\n    resolution", "\n\tresolution")],
    ["carriage returns", (t) => t.replaceAll("\n", "\r\n")],
    ["odd indentation", (t) => t.replace("\n    cpu: [arm64]", "\n   cpu: [arm64]")],
    ["a byte-order mark", (t) => `\ufeff${t}`],
    ["a missing leading document marker", (t) => t.slice(4)],
    ["trailing blank lines", (t) => `${t}\n`],
    ["no final newline", (t) => t.slice(0, -1)],
    ["unexpected trailing content", (t) => `${t}trailing\n`],
    ["a malformed document boundary", (t) => t.replace(/^---$/m, "--- ").replace("--- \n", "--- \n")],
    ["a document-end marker", (t) => t.replace(/\n---\nlockfileVersion/, "\n...\n---\nlockfileVersion")],
    ["an empty document", (t) => `${t}---\n`],
    ["an unknown package field", (t) => t.replace("    hasBin: true", "    scripts: x")],
    [
      "a git source",
      (t) =>
        t.replace(/resolution: \{integrity: sha512-[^}]+\}/, "resolution: {tarball: https://example.invalid/x.tgz}"),
    ],
    ["a git+ reference", (t) => t.replace("version: 8.20.0", "version: git+https://example.invalid/ajv.git")],
    ["an override block", (t) => t.replace("\nimporters:", "\noverrides:\n  a: b\nimporters:")],
    ["a patchedDependencies block", (t) => t.replace("\nimporters:", "\npatchedDependencies:\n  a: b\nimporters:")],
    ["a catalogs block", (t) => t.replace("\nimporters:", "\ncatalogs:\n  a: b\nimporters:")],
    ["an unknown snapshot field", (t) => t.replace("    optional: true", "    surprise: true")],
    [
      "a duplicate package entry",
      (t) => inject(t, "snapshots:\n", "  '@1natsu/wait-element@5.0.0':\n    resolution: {integrity: sha512-AAAA}\n\n"),
    ],
    ["a package without a snapshot", (t) => inject(t, "snapshots:\n", PKG)],
    ["a snapshot without a package", (t) => `${t.slice(0, -1)}${SNAP}`],
    [
      "a dependency on an unlocked package",
      (t) => t.replace("      defu: 6.1.7\n", "      defu: 6.1.7\n      ghost: 1.0.0\n"),
    ],
    ["an alias dependency", (t) => t.replace("      defu: 6.1.7\n", "      defu: npm:other@1.0.0\n")],
    ["a changed importer version", (t) => t.replace("        version: 8.20.0\n", "        version: 8.19.0\n")],
    [
      "a configDependencies entry",
      (t) =>
        t.replace(
          "    configDependencies: {}\n",
          "    configDependencies:\n      x:\n        specifier: 1.0.0\n        version: 1.0.0\n",
        ),
    ],
    ["a package with no integrity", (t) => t.replace(/resolution: \{integrity: sha512-[^}]+\}/, "resolution: {}")],
    [
      "an unknown importer section",
      (t) =>
        t.replace(
          "\n    devDependencies:",
          "\n    mystery:\n      a:\n        specifier: 1\n        version: 1.0.0\n    devDependencies:",
        ),
    ],
  ])("refuses %s", (_name, change) => {
    const attack = change(lock);
    expect(attack).not.toBe(lock);
    expect(() => parseLockfile(attack)).toThrow(/lockfile/);
  });

  it("refuses an injected package placed after a comment in the second document too", () => {
    const attack = lock.replace(secondDocument, secondDocument.replace("\nsnapshots:", `\n# x\n${PKG}snapshots:`));
    expect(attack).not.toBe(lock);
    expect(() => parseLockfile(attack)).toThrow();
  });
});

describe("dependency policy gate", () => {
  it("accepts the approved graph", () => {
    expect(gate(lock)).toEqual([]);
  });

  it("fails on an extra package that is consistently added to the lockfile", () => {
    // Added to packages and snapshots of the second document: parsed fine, refused by the inventory and the approved graph.
    const withPackage = lock.replace(
      /\nsnapshots:\n\n {2}'@1natsu\/wait-element@5.0.0'/,
      `\n${PKG.trimEnd()}\n\nsnapshots:\n\n${SNAP}  '@1natsu/wait-element@5.0.0'`,
    );
    expect(withPackage).not.toBe(lock);
    const failures = gate(withPackage);
    expect(failures.some((line) => line.includes("evil@1.0.0: not in the inventory"))).toBe(true);
    expect(failures.some((line) => line.includes("approved graph"))).toBe(true);
  });

  it.each([["a reader that sees only the first document", (t) => t.slice(0, t.lastIndexOf("---\nlockfileVersion"))]])(
    "fails with %s",
    (_name, change) => {
      expect(() => gate(change(lock))).toThrow();
    },
  );

  it("fails when documents are missing from the lockfile or the inventory", () => {
    expect(gate(secondDocument)).not.toEqual([]);
    const short = structuredClone(inventory);
    short.documents.pop();
    expect(gate(lock, { inventory: short }).join("\n")).toMatch(/2 documents, inventory 1/);
  });

  const mutateRow = (change) => {
    const altered = structuredClone(inventory);
    change(altered.documents[1][0], altered.documents[1]);
    return gate(lock, { inventory: altered });
  };
  it.each([
    ["a licence that was not accepted", (row) => Object.assign(row, { licence: "GPL-2.0-only" })],
    ["a changed integrity", (row) => Object.assign(row, { integrity: "sha512-AAAA" })],
    ["a recorded signature state that is not verified", (row) => Object.assign(row, { signature: "failed" })],
    ["a new lifecycle script", (row) => Object.assign(row, { lifecycle: ["postinstall"] })],
    ["a recorded bundledDependencies entry", (row) => Object.assign(row, { bundled: ["x"] })],
    ["an unreadable bundled record", (row) => Object.assign(row, { bundled: true })],
    ["a platform field that differs from the lockfile", (row) => Object.assign(row, { os: "plan9" })],
    ["a missing row", (_row, rows) => rows.shift()],
    ["a duplicate row", (row, rows) => rows.push(structuredClone(row))],
    ["a row without a lockfile package", (_row, rows) => rows.push({ ...rows[1], name: "ghost" })],
  ])("fails on %s", (_name, change) => {
    expect(mutateRow(change)).not.toEqual([]);
  });

  it("fails when a lifecycle script appears on a package that is not approved to carry one", () => {
    const altered = structuredClone(inventory);
    const row = altered.documents[1].find((entry) => entry.name === "esbuild" || entry.name === "vite");
    row.lifecycle = ["install"];
    expect(gate(lock, { inventory: altered }).join("\n")).toMatch(/lifecycle script install/);
  });

  describe("workspace policy (allowBuilds)", () => {
    it("reads the approved policy", () => {
      expect(readWorkspacePolicy(workspace).allowBuilds.get("fsevents")).toBe(false);
    });
    it.each([
      ["fsevents allowed to build", workspace.replace("fsevents: false", "fsevents: true")],
      ["a package allowed to build", `${workspace}  esbuild: true\n`],
      ["a package newly listed", `${workspace}  esbuild: false\n`],
      ["the denial removed", "allowBuilds: {}\n"],
      ["build approval for everything", `${workspace}dangerouslyAllowAllBuilds: true\n`],
      ["an override in the workspace file", `${workspace}overrides:\n  a: b\n`],
      ["a patchedDependencies entry", `${workspace}patchedDependencies:\n  a: x.patch\n`],
      ["configDependencies in the workspace", `${workspace}configDependencies:\n  a: 1.0.0\n`],
      ["an unreadable line", `${workspace}  this is not a rule\n`],
    ])("fails on %s", (_name, text) => {
      expect(gate(lock, { workspace: text }).length).toBeGreaterThan(0);
    });
  });

  describe("manifest policy", () => {
    const withManifest = (change) => {
      const altered = structuredClone(manifest);
      change(altered);
      return gate(lock, { manifest: altered });
    };
    it.each([
      ["a range instead of an exact version", (m) => (m.devDependencies.ajv = "^8.20.0")],
      ["a different version", (m) => (m.devDependencies.ajv = "8.19.0")],
      ["a new direct dependency", (m) => (m.devDependencies.leftpad = "1.0.0")],
      ["a removed direct dependency", (m) => delete m.devDependencies.ajv],
      ["a runtime dependency", (m) => (m.dependencies = { x: "1.0.0" })],
      ["package.json overrides", (m) => (m.overrides = { a: "1.0.0" })],
      ["a pnpm settings block", (m) => (m.pnpm = { overrides: {} })],
      ["a different package manager", (m) => (m.packageManager = "pnpm@12.4.1")],
    ])("fails on %s", (_name, change) => {
      expect(withManifest(change).length).toBeGreaterThan(0);
    });
  });

  describe("approved graph identity", () => {
    it("fails when the lockfile differs in any byte even if everything else agrees", () => {
      const noted = lock
        .replace("lockfileVersion: '9.0'", "lockfileVersion: '9.0'\n\nsettings: {}")
        .replace("\n\nsettings: {}", "\n");
      expect(noted).not.toBe(lock);
      expect(gate(noted).join("\n")).toMatch(/approved graph/);
    });
    it("fails when the inventory differs", () => {
      const altered = structuredClone(inventory);
      altered.documents[1][0].attestation = !altered.documents[1][0].attestation;
      expect(gate(lock, { inventory: altered }).join("\n")).toMatch(/approved graph/);
    });
    it("records the counts of the approved graph", () => {
      expect(approval.packages).toBe(198);
      expect(approval.documents).toEqual([15, 183]);
    });
  });
});
