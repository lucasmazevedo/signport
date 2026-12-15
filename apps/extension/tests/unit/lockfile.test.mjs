// SPDX-License-Identifier: GPL-3.0-or-later
// Negative controls for the strict lockfile reader and the dependency policy gate (plan P3 §11, review C-02, C-05).
// Every case alters a real copy of the lockfile in memory and expects the gate to refuse it, never to skip it.
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { COMPLETION, check, checkPolicy, readWorkspacePolicy, sha256 } from "../../scripts/dependencies.mjs";
import { parseLockfile } from "../../scripts/lockfile.mjs";

const read = (name) => readFileSync(new URL(`../../${name}`, import.meta.url), "utf8");
const lock = read("pnpm-lock.yaml");
const inventory = JSON.parse(read("dependencies.json"));
const manifest = JSON.parse(read("package.json"));
const workspace = read("pnpm-workspace.yaml");
const approval = JSON.parse(read("graph-approval.json"));
const inventoryText = read("dependencies.json");
// `isolated` runs the policy checks alone, so one control can be tested without the approved-graph comparison that
// any change would also trip. `gate` is the production check, which always needs a valid approval record.
const isolated = (text, over = {}) =>
  checkPolicy(text, over.inventory ?? inventory, over.manifest ?? manifest, over.workspace ?? workspace);
const gate = (text, over = {}) =>
  check(
    text,
    over.inventory ?? inventory,
    over.manifest ?? manifest,
    over.workspace ?? workspace,
    "approval" in over ? over.approval : approval,
    "inventoryText" in over ? over.inventoryText : over.inventory ? JSON.stringify(over.inventory) : inventoryText,
  );
const VALID_INTEGRITY = `sha512-${"A".repeat(86)}==`;
const PKG = `  evil@1.0.0:\n    resolution: {integrity: ${VALID_INTEGRITY}}\n\n`;
const SNAP = "  evil@1.0.0: {}\n\n";
const inject = (text, anchor, addition) => {
  expect(text.split(anchor).length).toBe(3); // anchor occurs once per document
  const at = text.lastIndexOf(anchor);
  return text.slice(0, at) + addition + text.slice(at);
};
const secondDocument = lock.slice(lock.lastIndexOf("---\nlockfileVersion"));

// What each refusal must say: a case that fails for another reason than the one it names proves nothing.
const WHY = {
  "a column-zero comment": /unsupported line/,
  "an indented comment": /unsupported line/,
  "an unexpected section header": /unexpected top-level key extra/,
  "an unexpected top-level scalar": /unexpected top-level key foo/,
  "sections out of order": /sections out of order/,
  "a different lockfile version": /lockfileVersion is not 9.0/,
  "a tab": /tab or carriage return/,
  "a carriage return inside a document": /tab or carriage return/,
  "carriage returns": /must start with a document marker/, // CRLF breaks the very first line
  "odd indentation": /unexpected indentation/,
  "a byte-order mark": /must start with a document marker/,
  "a missing leading document marker": /must start with a document marker/,
  "trailing blank lines": /exactly one newline/,
  "no final newline": /exactly one newline/,
  "unexpected trailing content": /unsupported line/,
  "a malformed document boundary": /document marker|malformed document boundary/,
  "a document-end marker": /malformed document boundary/,
  "an empty document": /is empty/,
  "an unknown package field": /unknown field scripts/,
  "a git source": /unexpected source or rewrite/,
  "a git+ reference": /unexpected source or rewrite/,
  "an override block": /unexpected source or rewrite/,
  "a patchedDependencies block": /unexpected source or rewrite/,
  "a catalogs block": /unexpected source or rewrite/,
  "an unknown snapshot field": /unknown field surprise/,
  "a duplicate package entry": /duplicate key/,
  "a package without a snapshot": /package without snapshot/,
  "a snapshot without a package": /snapshot without package/,
  "a dependency on an unlocked package": /depends on unlocked ghost/,
  "an alias dependency": /not a registry version/,
  "a changed importer version": /resolves to unlocked/,
  "a configDependencies entry": /resolves to unlocked/,
  "a package with no integrity": /unexpected source or rewrite/,
  "a package key with leading text": /unreadable key|unexpected/,
  "a package key with trailing text": /unreadable key|unexpected/,
  "an integrity of the wrong length": /not a registry integrity|unexpected/,
  "an unknown importer section": /unknown section mystery/,
};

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
    ["a carriage return inside a document", (t) => t.replace("\nimporters:\n", "\nimporters:\r\n")],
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
    ["a snapshot without a package", (t) => `${t}  evil@1.0.0: {}\n`],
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
      "a package key with leading text",
      (t) => t.replace(/^ {2}'@1natsu\/wait-element@5\.0\.0':/gm, "  'x @1natsu/wait-element@5.0.0':"),
    ],
    [
      "a package key with trailing text",
      (t) => t.replace(/^ {2}'@1natsu\/wait-element@5\.0\.0':/gm, "  '@1natsu/wait-element@5.0.0 x':"),
    ],
    [
      "an integrity of the wrong length",
      (t) => t.replace(/(resolution: \{integrity: sha512-[A-Za-z0-9+/]{86})==/, "$1AAAA=="),
    ],

    [
      "an unknown importer section",
      (t) =>
        t.replace(
          "\n    devDependencies:",
          "\n    mystery:\n      a:\n        specifier: 1\n        version: 1.0.0\n    devDependencies:",
        ),
    ],
  ])("refuses %s", (name, change) => {
    const attack = change(lock);
    expect(attack).not.toBe(lock);
    expect(WHY[name], `no expected reason for ${name}`).toBeInstanceOf(RegExp);
    expect(() => parseLockfile(attack)).toThrow(WHY[name]);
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
    return isolated(lock, { inventory: altered });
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
    expect(isolated(lock, { inventory: altered }).join("\n")).toMatch(/lifecycle script install/);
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
      ["a duplicate allowBuilds entry", workspace.replace("fsevents: false", "fsevents: false\n  fsevents: false")],
      ["a duplicate setting", `${workspace}allowBuilds:\n`],
    ])("fails on %s", (_name, text) => {
      expect(isolated(lock, { workspace: text }).length).toBeGreaterThan(0);
    });
    it("names a duplicated setting, not only an unreadable file", () => {
      expect(isolated(lock, { workspace: `${workspace}allowBuilds:\n` }).join()).toMatch(
        /duplicate setting: allowBuilds/,
      );
    });
  });

  describe("manifest policy", () => {
    const withManifest = (change) => {
      const altered = structuredClone(manifest);
      change(altered);
      return isolated(lock, { manifest: altered });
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
    it("fails when only the bytes of the inventory differ (formatting), not its content", () => {
      const reformatted = JSON.stringify(inventory, null, 4);
      const failures = gate(lock, { inventoryText: reformatted }).join("\n");
      expect(failures).toMatch(/bytes differ from the approved graph/);
      expect(failures).not.toMatch(/content differs/);
    });
    it("records the counts of the approved graph", () => {
      expect(approval.packages).toBe(198);
      expect(approval.documents).toEqual([15, 183]);
    });
    it("separates the file digest, the normalized digest and the lockfile digest", () => {
      expect(approval.lockfileSha256).toBe(sha256(lock));
      expect(approval.inventoryFileSha256).toBe(sha256(inventoryText));
      expect(approval.inventoryNormalizedSha256).toBe(sha256(JSON.stringify(inventory)));
      expect(approval.inventoryFileSha256).not.toBe(approval.inventoryNormalizedSha256);
    });
  });

  describe("mandatory approval record", () => {
    it.each([
      ["null", null],
      ["false", false],
      ["zero", 0],
      ["an empty string", ""],
      ["undefined", undefined],
      ["an array", []],
      ["an empty object", {}],
    ])("a consistent graph cannot pass with %s as the approval", (_name, value) => {
      expect(gate(lock, { approval: value }).join("\n")).toMatch(/graph-approval\.json/);
      expect(gate(lock, { approval: value })).not.toEqual([]);
    });
    it.each([
      ["a missing key", (a) => delete a.lockfileSha256],
      ["an unexpected key", (a) => (a.extra = 1)],
      ["the retired key name", (a) => (a.inventoryCanonicalSha256 = a.inventoryNormalizedSha256)],
      ["a package count as text", (a) => (a.packages = "198")],
      ["a zero package count", (a) => (a.packages = 0)],
      ["a wrong package count", (a) => (a.packages = 197)],
      ["documents that do not add up", (a) => (a.documents = [15, 182])],
      ["documents of another split", (a) => (a.documents = [16, 182])],
      ["one document", (a) => (a.documents = [198])],
      ["a digest with capitals", (a) => (a.lockfileSha256 = a.lockfileSha256.toUpperCase())],
      ["a short digest", (a) => (a.inventoryFileSha256 = "abc")],
      ["a digest of another value", (a) => (a.inventoryNormalizedSha256 = "0".repeat(64))],
      ["an empty decision", (a) => (a.decision = " ")],
    ])("fails on %s", (_name, change) => {
      const altered = structuredClone(approval);
      change(altered);
      expect(gate(lock, { approval: altered })).not.toEqual([]);
    });
    it("the real approval passes and is the only thing that lets the graph pass", () => {
      expect(gate(lock)).toEqual([]);
    });
  });

  describe("the command line", () => {
    const copy = (approvalText) => {
      const dir = mkdtempSync(join(tmpdir(), "signport-deps-"));
      mkdirSync(join(dir, "scripts"));
      for (const file of [
        "scripts/dependencies.mjs",
        "scripts/lockfile.mjs",
        "scripts/entry.mjs",
        "pnpm-lock.yaml",
        "dependencies.json",
        "package.json",
        "pnpm-workspace.yaml",
      ]) {
        copyFileSync(new URL(`../../${file}`, import.meta.url), join(dir, file));
      }
      if (approvalText !== undefined) writeFileSync(join(dir, "graph-approval.json"), approvalText);
      return dir;
    };
    const run = (dir) =>
      spawnSync(process.execPath, [join(dir, "scripts/dependencies.mjs"), "check"], { encoding: "utf8" });
    it("passes with the real approval record", () => {
      const dir = copy(read("graph-approval.json"));
      try {
        const result = run(dir);
        expect(result.status).toBe(0);
        // The positive completion line CI requires next to the exit status.
        expect(result.stdout.split("\n")).toContain(COMPLETION);
      } finally {
        rmSync(dir, { recursive: true });
      }
    });
    it("still runs, and fails, when started through a symbolic link to the checkout", () => {
      // The plain argv[1] comparison made the gate exit 0 without checking anything on a linked path.
      const dir = copy("null");
      const link = `${dir}-link`;
      symlinkSync(dir, link);
      try {
        const result = run(link);
        expect(result.status).toBe(1);
        expect(result.stderr).toMatch(/graph-approval\.json/); // the gate really ran
        expect(result.stdout.split("\n")).not.toContain(COMPLETION);
      } finally {
        rmSync(link);
        rmSync(dir, { recursive: true });
      }
    });
    it.each([
      ["null", "null"],
      ["false", "false"],
      ["0", "0"],
      ["an empty object", "{}"],
      ["text that is not JSON", "not json"],
      ["no record at all", undefined],
    ])("fails with %s as graph-approval.json", (_name, text) => {
      const dir = copy(text);
      try {
        const result = run(dir);
        expect(result.status).toBe(1);
        expect(result.stderr).toMatch(/graph-approval\.json/);
        expect(result.stdout.split("\n")).not.toContain(COMPLETION); // never printed on a failed gate
      } finally {
        rmSync(dir, { recursive: true });
      }
    });
  });

  describe("libc fields of the native packages", () => {
    const withLibc = (change) => {
      const key = [...parseLockfile(lock)[1].packages.keys()].find((k) => k.startsWith("lightningcss-linux-x64-gnu@"));
      expect(key).toBeDefined();
      const at = lock.indexOf(`  ${key}:`);
      const end = lock.indexOf("\n\n", at);
      const block = lock.slice(at, end);
      const altered = change(block);
      expect(altered).not.toBe(block);
      return lock.slice(0, at) + altered + lock.slice(end);
    };
    it("accepts the real graph", () => {
      expect(isolated(lock)).toEqual([]);
    });
    it.each([
      [
        "a musl libc on a gnu package",
        (b) => b.replace("libc: [glibc]", "libc: [musl]"),
        /libc musl but the name is not a musl build/,
      ],
      ["an unknown libc", (b) => b.replace("libc: [glibc]", "libc: [bionic]"), /is not glibc or musl/],
      ["a missing libc on a gnu package", (b) => b.replace(/\n {4}libc: \[glibc\]/, ""), /without a libc field/],
      ["a libc on another os", (b) => b.replace("os: [linux]", "os: [darwin]"), /on os darwin/],
    ])("fails on %s", (_name, change, reason) => {
      expect(isolated(withLibc(change)).join("\n")).toMatch(reason);
    });
  });

  describe("configDependencies", () => {
    it("is refused by the gate even when the parser can read the package it names", () => {
      const altered = lock.replace(/(importers:\n {2}\.:\n)(?=(?:.*\n)*?---)/, "$1");
      const documents = lock.split(/^---$/m).filter((part) => part.trim());
      const project = documents[1];
      const at = project.indexOf("  .:\n") + "  .:\n".length;
      const withConfig = `${project.slice(0, at)}    configDependencies:\n      ajv:\n        specifier: 8.20.0\n        version: 8.20.0\n${project.slice(at)}`;
      const text = `---${documents[0]}---${withConfig}`;
      expect(altered).toBe(lock);
      expect(() => parseLockfile(text)).not.toThrow();
      expect(isolated(text).join("\n")).toMatch(/unapproved configDependencies entry/);
    });
  });
});
