// SPDX-License-Identifier: GPL-3.0-or-later
// B-3: the browser result goes to a dedicated directory, never into the protected inputs. Real temporary directories.
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  RESULT_DIR_VARIABLE,
  RESULT_FILE,
  ResultPathError,
  resolveResultDirectory,
  writeResult,
} from "../browser/result-path.mjs";

let base;
let repo;
let browser;
let results;
beforeEach(() => {
  base = realpathSync(mkdtempSync(path.join(tmpdir(), "sp-result-")));
  repo = path.join(base, "repo");
  browser = path.join(base, "browser");
  results = path.join(base, "results");
  for (const d of [repo, browser, results, path.join(repo, ".output")]) mkdirSync(d, { recursive: true });
});
afterEach(() => rmSync(base, { recursive: true, force: true }));

const resolve = (env) =>
  resolveResultDirectory({ env, protectedRoots: [repo, browser], legacyDirectory: path.join(repo, ".output") });

describe("result destination", () => {
  it("accepts a separate resolved directory when a browser is requested", async () => {
    const out = await resolve({ SIGNPORT_BROWSER_PATH: "/x/chrome", [RESULT_DIR_VARIABLE]: results });
    expect(out).toEqual({ directory: results, legacy: false });
  });

  it("keeps the legacy NOT RUN destination only when no browser is requested", async () => {
    expect(await resolve({})).toEqual({ directory: path.join(repo, ".output"), legacy: true });
    await expect(resolve({ SIGNPORT_BROWSER_PATH: "/x/chrome" })).rejects.toThrow(ResultPathError);
    await expect(resolve({ SIGNPORT_BROWSER_DIR: browser, [RESULT_DIR_VARIABLE]: "" })).rejects.toThrow(
      ResultPathError,
    );
  });

  it("refuses a directory inside the artifact tree, the staging tree or the browser tree", async () => {
    for (const bad of [path.join(repo, ".output"), repo, browser]) {
      await expect(resolve({ [RESULT_DIR_VARIABLE]: bad })).rejects.toThrow(/overlaps/);
    }
    const nested = path.join(browser, "sub");
    mkdirSync(nested);
    await expect(resolve({ [RESULT_DIR_VARIABLE]: nested })).rejects.toThrow(/overlaps/);
  });

  it("refuses a directory that contains a protected tree", async () => {
    await expect(resolve({ [RESULT_DIR_VARIABLE]: base })).rejects.toThrow(/overlaps/);
  });

  it("refuses a symlink, even one that points at a harmless directory", async () => {
    const link = path.join(base, "link");
    symlinkSync(results, link);
    await expect(resolve({ [RESULT_DIR_VARIABLE]: link })).rejects.toThrow(/link/);
    const toRepo = path.join(base, "toRepo");
    symlinkSync(repo, toRepo);
    await expect(resolve({ [RESULT_DIR_VARIABLE]: toRepo })).rejects.toThrow(ResultPathError);
  });

  it("refuses a component symlink that resolves into a protected tree", async () => {
    const via = path.join(base, "via");
    symlinkSync(repo, via);
    mkdirSync(path.join(repo, "inside"));
    await expect(resolve({ [RESULT_DIR_VARIABLE]: path.join(via, "inside") })).rejects.toThrow(ResultPathError);
  });

  it("refuses relative, non-normalized, missing, file and NUL paths", async () => {
    const file = path.join(base, "file");
    writeFileSync(file, "x");
    for (const bad of ["relative/dir", `${results}/../results`, path.join(base, "missing"), file, `${results}\0x`]) {
      await expect(resolve({ [RESULT_DIR_VARIABLE]: bad })).rejects.toThrow(ResultPathError);
    }
  });
});

describe("result write", () => {
  it("creates the file exclusively and never overwrites or follows a link", async () => {
    const target = await writeResult(results, '{"a":1}\n', false);
    expect(readFileSync(target, "utf8")).toBe('{"a":1}\n');
    await expect(writeResult(results, "second", false)).rejects.toMatchObject({ code: "EEXIST" });
    expect(readFileSync(target, "utf8")).toBe('{"a":1}\n');
    rmSync(target);
    const victim = path.join(base, "victim");
    writeFileSync(victim, "keep");
    symlinkSync(victim, path.join(results, RESULT_FILE));
    await expect(writeResult(results, "x", false)).rejects.toThrow();
    expect(readFileSync(victim, "utf8")).toBe("keep");
  });

  it("legacy mode truncates its own file but still refuses a symlink", async () => {
    await writeResult(path.join(repo, ".output"), "one", true);
    await writeResult(path.join(repo, ".output"), "two", true);
    expect(readFileSync(path.join(repo, ".output", RESULT_FILE), "utf8")).toBe("two");
    rmSync(path.join(repo, ".output", RESULT_FILE));
    symlinkSync(path.join(base, "victim2"), path.join(repo, ".output", RESULT_FILE));
    await expect(writeResult(path.join(repo, ".output"), "x", true)).rejects.toThrow();
  });
});
