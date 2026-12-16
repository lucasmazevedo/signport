// SPDX-License-Identifier: GPL-3.0-or-later
// Lifecycle of the build evidence: only a complete campaign followed by a passing artifact verification may leave
// `evidence.json`; a failure at any point leaves none, and a previous success never survives a later failure.

import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { ARTIFACTS, BROWSERS } from "../../scripts/artifacts.mjs";
import {
  concludeCampaign,
  FINAL,
  invalidate,
  loadEvidence,
  PENDING,
  publish,
  STATUS_COMPLETE,
  STATUS_PENDING,
  validateEvidence,
  withdraw,
} from "../../scripts/evidence.mjs";

const dirs = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
const temp = () => {
  const dir = mkdtempSync(join(tmpdir(), "signport-evidence-test-"));
  dirs.push(dir);
  return dir;
};
const names = Object.keys(ARTIFACTS).flatMap((artifact) => BROWSERS.map((browser) => `${artifact}/${browser}-mv3`));
const hex = (c) => c.repeat(64);

function campaign() {
  const report = { node: "v22.19.0", platform: "test", artifacts: {} };
  for (const name of names)
    report.artifacts[name] = { digest: hex("a"), files: { x: { bytes: 1, sha256: hex("b") } }, repeatIdentical: true };
  for (const browser of BROWSERS) {
    report[`equivalence-${browser}`] = { differingFiles: ["background.js"], unexplained: [] };
    report[`bundled-${browser}`] = ["ajv@8.20.0"];
    report[`injectedRuntime-${browser}`] = { present: true, components: ["x"] };
  }
  return report;
}
const checks = () => Object.fromEntries(names.map((name) => [name, { controls: 75, rejected: 75 }]));
const files = (dir) => readdirSync(dir).sort();

describe("a successful campaign", () => {
  it("leaves only the pending record until the artifact verification publishes it atomically", async () => {
    const dir = temp();
    expect(await concludeCampaign(dir, campaign(), [])).toEqual({ ok: true, failures: [] });
    expect(files(dir)).toEqual([PENDING]);
    const pending = JSON.parse(readFileSync(join(dir, PENDING), "utf8"));
    expect(pending.status).toBe(STATUS_PENDING);
    // The pending record is not evidence for any consumer.
    expect(validateEvidence(pending, { requireComplete: true }).join()).toMatch(/evidence status/);
    const record = await publish(dir, pending, checks());
    expect(record.status).toBe(STATUS_COMPLETE);
    expect(files(dir)).toEqual([FINAL]); // no pending record, no temporary file
    expect(validateEvidence(JSON.parse(readFileSync(join(dir, FINAL), "utf8")), { requireComplete: true })).toEqual([]);
  });
});

describe("a failed campaign leaves no evidence", () => {
  it.each([
    ["a failed build", "build failed"],
    ["a determinism failure", "candidate/chrome: not deterministic: background.js"],
    ["an equivalence failure", "chrome: synthetic differs from candidate beyond the host: x"],
    ["unexpected bundled packages", "chrome: unexpected bundled packages: x"],
  ])("%s", async (_name, failure) => {
    const dir = temp();
    expect((await concludeCampaign(dir, campaign(), [failure])).ok).toBe(false);
    expect(files(dir)).toEqual([]);
  });
  it("removes a previous success: stale evidence cannot survive a later failed campaign", async () => {
    const dir = temp();
    await concludeCampaign(dir, campaign(), []);
    await publish(dir, JSON.parse(readFileSync(join(dir, PENDING), "utf8")), checks());
    expect(existsSync(join(dir, FINAL))).toBe(true);
    await concludeCampaign(dir, campaign(), ["a later build failed"]);
    expect(files(dir)).toEqual([]);
  });
  it("invalidate removes both files before a new campaign starts", async () => {
    const dir = temp();
    writeFileSync(join(dir, FINAL), "{}");
    writeFileSync(join(dir, PENDING), "{}");
    await invalidate(dir);
    expect(files(dir)).toEqual([]);
  });
});

describe("a failed artifact verification leaves no evidence", () => {
  it("withdraws a pending record and a published one", async () => {
    const dir = temp();
    await concludeCampaign(dir, campaign(), []);
    await withdraw(dir);
    expect(files(dir)).toEqual([]);
    writeFileSync(join(dir, FINAL), "{}");
    writeFileSync(join(dir, `${FINAL}.tmp`), "{}");
    await withdraw(dir);
    expect(files(dir)).toEqual([]);
  });
  it("refuses to publish an incomplete verification record", async () => {
    const dir = temp();
    await concludeCampaign(dir, campaign(), []);
    const pending = JSON.parse(readFileSync(join(dir, PENDING), "utf8"));
    const partial = checks();
    delete partial[names[0]];
    await expect(publish(dir, pending, partial)).rejects.toThrow(/artifact verification not recorded/);
    const short = checks();
    short[names[1]] = { controls: 75, rejected: 74 };
    await expect(publish(dir, pending, short)).rejects.toThrow(/artifact verification not recorded/);
    expect(existsSync(join(dir, FINAL))).toBe(false);
  });
});

describe("validation of the record", () => {
  const complete = () => ({ ...campaign(), status: STATUS_COMPLETE, artifactChecks: checks() });
  it("accepts a complete record", () => expect(validateEvidence(complete(), { requireComplete: true })).toEqual([]));
  it.each([
    ["no status (the old format)", (r) => delete r.status, /evidence status/],
    ["the pending status", (r) => (r.status = STATUS_PENDING), /evidence status/],
    ["a missing artifact", (r) => delete r.artifacts[names[0]], /no digest/],
    ["a malformed digest", (r) => (r.artifacts[names[0]].digest = "abc"), /no digest/],
    ["a digest without a repeat check", (r) => (r.artifacts[names[0]].repeatIdentical = false), /repeat identically/],
    ["an unexplained equivalence difference", (r) => (r["equivalence-chrome"].unexplained = ["x"]), /equivalence/],
    ["a missing equivalence", (r) => delete r["equivalence-edge"], /equivalence/],
    ["no bundled packages", (r) => (r["bundled-chrome"] = []), /bundled/],
    ["missing runtime helpers", (r) => (r["injectedRuntime-edge"].present = false), /runtime helpers/],
    ["no artifact checks", (r) => delete r.artifactChecks, /verification not recorded/],
    ["a non-object", () => null, /not an object|evidence/],
  ])("rejects %s", (_name, change, message) => {
    let record = complete();
    const changed = change(record);
    if (changed === null) record = null;
    expect(validateEvidence(record, { requireComplete: true }).join()).toMatch(message);
  });
});

describe("the real check-artifacts entrypoint publishes only after verification", () => {
  const script = fileURLToPath(new URL("../../scripts/check-artifacts.mjs", import.meta.url));
  const output = fileURLToPath(new URL("../../.output", import.meta.url));
  const present = existsSync(join(output, "candidate/chrome-mv3/manifest.json"));
  it.skipIf(!present)(
    "withdraws the evidence when an artifact violates a check",
    () => {
      // Work on a copy of .output so that the real evidence is untouched.
      const copy = temp();
      for (const mode of Object.keys(ARTIFACTS)) {
        for (const browser of BROWSERS) {
          const from = join(output, mode, `${browser}-mv3`);
          const to = join(copy, mode, `${browser}-mv3`);
          mkdirSync(join(to, "chunks"), { recursive: true });
          for (const entry of readdirSync(from, { recursive: true })) {
            const source = join(from, entry);
            try {
              writeFileSync(join(to, entry), readFileSync(source));
            } catch {
              mkdirSync(join(to, entry), { recursive: true });
            }
          }
        }
      }
      writeFileSync(join(copy, FINAL), "{}");
      writeFileSync(
        join(copy, "synthetic/chrome-mv3/background.js"),
        `${readFileSync(join(copy, "synthetic/chrome-mv3/background.js"), "utf8")}\nfetch("x");`,
      );
      const run = spawnSync(process.execPath, [script, copy], { encoding: "utf8" });
      expect(run.status).toBe(1);
      expect(existsSync(join(copy, FINAL))).toBe(false);
      expect(existsSync(join(copy, PENDING))).toBe(false);
    },
    60000,
  );
  it.skipIf(!present)("withdraws the evidence when the verification itself crashes", () => {
    const copy = temp();
    writeFileSync(join(copy, FINAL), "{}");
    const run = spawnSync(process.execPath, [script, copy], { encoding: "utf8" });
    expect(run.status).toBe(1);
    expect(run.stderr).toMatch(/did not complete/);
    expect(existsSync(join(copy, FINAL))).toBe(false);
  });
  it.skipIf(!present)(
    "publishes nothing when no campaign left a pending record",
    () => {
      const copy = temp();
      for (const mode of Object.keys(ARTIFACTS)) {
        for (const browser of BROWSERS) {
          const from = join(output, mode, `${browser}-mv3`);
          const to = join(copy, mode, `${browser}-mv3`);
          mkdirSync(join(to, "chunks"), { recursive: true });
          for (const entry of readdirSync(from, { recursive: true })) {
            try {
              writeFileSync(join(to, entry), readFileSync(join(from, entry)));
            } catch {
              mkdirSync(join(to, entry), { recursive: true });
            }
          }
        }
      }
      const run = spawnSync(process.execPath, [script, copy], { encoding: "utf8" });
      expect(run.status).toBe(1);
      expect(run.stderr).toMatch(/no build evidence published/);
      expect(existsSync(join(copy, FINAL))).toBe(false);
    },
    60000,
  );
});

describe("what the runner consumes", () => {
  it("accepts only a complete record", async () => {
    const dir = temp();
    await concludeCampaign(dir, campaign(), []);
    expect((await loadEvidence(dir)).problems.length).toBeGreaterThan(0); // pending is not evidence
    await publish(dir, JSON.parse(readFileSync(join(dir, PENDING), "utf8")), checks());
    const loaded = await loadEvidence(dir);
    expect(loaded.problems).toEqual([]);
    expect(Object.keys(loaded.artifacts).sort()).toEqual([...names].sort());
  });
  it.each([
    ["no file", () => {}],
    ["malformed JSON", (dir) => writeFileSync(join(dir, FINAL), "not json")],
    ["the old format without a status", (dir) => writeFileSync(join(dir, FINAL), JSON.stringify(campaign()))],
    [
      "a record that failed the repeat check",
      (dir) => {
        const record = { ...campaign(), status: STATUS_COMPLETE, artifactChecks: checks() };
        record.artifacts[names[0]].repeatIdentical = false;
        writeFileSync(join(dir, FINAL), JSON.stringify(record));
      },
    ],
  ])("treats %s as absent: the runner gets no digests", async (_name, setup) => {
    const dir = temp();
    setup(dir);
    const loaded = await loadEvidence(dir);
    expect(loaded.artifacts).toEqual({});
    expect(loaded.problems.length).toBeGreaterThan(0);
  });
});
