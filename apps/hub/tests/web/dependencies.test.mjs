// @vitest-environment node
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { checkInventory, checkManifest, checkRecord, readWorkspacePolicy } from "../../tools/web-dependencies.mjs";

const read = (name) => readFileSync(new URL(`../../${name}`, import.meta.url), "utf8");
const manifest = JSON.parse(read("package.json"));
const lock = read("pnpm-lock.yaml");
const workspace = read("pnpm-workspace.yaml");
const inventory = JSON.parse(read("web-dependencies.json"));
const record = JSON.parse(read("web-graph-approval.json"));

describe("dependency gate", () => {
  it("passes for the committed graph", () => {
    const { failures, documents } = checkManifest(manifest, lock, workspace);
    expect(failures).toEqual([]);
    expect(checkInventory(documents, inventory)).toEqual([]);
    expect(checkRecord(record, lock, read("web-dependencies.json"))).toEqual([]);
  });

  it("never records an approval on its own", () => {
    expect(record.status).toMatch(/^(pending-maintainer-approval|approved-by-maintainer)$/);
  });

  it("refuses a range, an override and an unlocked direct dependency", () => {
    const range = { ...manifest, dependencies: { ...manifest.dependencies, react: "^19.3.1" } };
    expect(checkManifest(range, lock, workspace).failures.join("\n")).toContain("not an exact version");
    expect(checkManifest({ ...manifest, overrides: { x: "1.0.0" } }, lock, workspace).failures.join("\n")).toContain(
      "overrides",
    );
    const extra = { ...manifest, dependencies: { ...manifest.dependencies, "left-pad": "1.3.0" } };
    expect(checkManifest(extra, lock, workspace).failures.join("\n")).toContain("left-pad");
    const removed = { ...manifest, dependencies: { ...manifest.dependencies } };
    delete removed.dependencies.clsx;
    expect(checkManifest(removed, lock, workspace).failures.join("\n")).toContain(
      "clsx is locked but not in package.json",
    );
  });

  it("refuses another package manager version and a wrong package count", () => {
    const other = { ...manifest, packageManager: "pnpm@0.0.1" };
    expect(checkManifest(other, lock, workspace).failures.join("\n")).toContain("packageManager differs");
    const text = read("web-dependencies.json");
    expect(checkRecord({ ...record, packages: record.packages + 1 }, lock, text).join("\n")).toContain("package count");
  });

  it("refuses an allowed build and an unknown workspace setting", () => {
    expect(readWorkspacePolicy("allowBuilds:\n  fsevents: true\n").join("\n")).toContain("a build is allowed");
    expect(readWorkspacePolicy("allowBuilds:\n  fsevents: false\nhoist: true\n").join("\n")).toContain(
      "unapproved setting",
    );
  });

  it("refuses a lockfile with a foreign source or an injected package", () => {
    const git = lock.replace(
      /resolution: \{integrity: sha512-[^}]+\}/,
      "resolution: {tarball: https://example.test/x.tgz}",
    );
    expect(checkManifest(manifest, git, workspace).failures.join("\n")).toMatch(/lockfile/);
    const injected = lock.replace(
      "  react@19.3.1:",
      "  react@19.3.1:\n    resolution: {integrity: sha512-x}\n  zzz@1.0.0:",
    );
    expect(checkManifest(manifest, injected, workspace).failures.length).toBeGreaterThan(0);
  });

  it("refuses an inventory that differs from the lockfile", () => {
    const { documents } = checkManifest(manifest, lock, workspace);
    const copy = JSON.parse(JSON.stringify(inventory));
    copy.documents[1][0].integrity = `sha512-${"A".repeat(86)}==`;
    expect(checkInventory(documents, copy).join("\n")).toContain("integrity differs");
    const missing = JSON.parse(JSON.stringify(inventory));
    missing.documents[1].pop();
    expect(checkInventory(documents, missing).join("\n")).toContain("no row for");
    const licence = JSON.parse(JSON.stringify(inventory));
    licence.documents[1][0].licence = "GPL-3.0-only";
    expect(checkInventory(documents, licence).join("\n")).toContain("licence not accepted");
    const script = JSON.parse(JSON.stringify(inventory));
    script.documents[1][0].lifecycle = ["postinstall"];
    expect(checkInventory(documents, script).join("\n")).toContain("unexpected lifecycle script");
  });

  it("refuses a record whose hashes no longer match, so an approval cannot outlive a change", () => {
    const changed = `${lock}\n`;
    expect(
      checkRecord({ ...record, status: "approved-by-maintainer" }, changed, read("web-dependencies.json")).join("\n"),
    ).toContain("lockfile changed");
    const digest = createHash("sha256").update(read("web-dependencies.json")).digest("hex");
    expect(digest).toBe(record.inventoryFileSha256);
    expect(checkRecord({ ...record, extra: 1 }, lock, read("web-dependencies.json"))[0]).toContain("another shape");
  });
});
