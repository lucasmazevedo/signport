// SPDX-License-Identifier: GPL-3.0-or-later
// Launch options the browser runner must keep, checked without a browser.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const runner = readFileSync(new URL("../browser/run.mjs", import.meta.url), "utf8");

describe("browser runner launch", () => {
  it("keeps the browser sandbox on", () => {
    expect(runner).toContain("chromiumSandbox: true");
    expect(runner).not.toContain('"--no-sandbox"');
    expect(runner).not.toContain("--disable-setuid-sandbox");
  });
  it("does not hand the caller's environment to the browser", () => {
    expect(runner).toContain('env: { HOME: work, PATH: "/usr/bin:/bin", TMPDIR: work }');
    expect(runner).not.toContain("...process.env");
  });
});
