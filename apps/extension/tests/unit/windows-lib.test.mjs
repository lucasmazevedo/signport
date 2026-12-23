// SPDX-License-Identifier: GPL-3.0-or-later
// The decisions of the assisted Windows campaign (level B of P3-D3), tested on any machine.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { deferredScenarios } from "../browser/d3-deferred.mjs";
import { D3_AUTO, D3_GRANTED } from "../browser/d3-scenarios.mjs";
import {
  acceptEvidence,
  buildReport,
  cleanSlate,
  mergeRun,
  nativeManifest,
  ownsProcess,
  PRESETS,
  REAL_REGISTRY,
  REGISTRY,
  registrationPlan,
  removalPlan,
  rowStatus,
  STATUS,
  sanitize,
  worst,
  wrapperText,
} from "../browser/windows/lib.mjs";
import { CATALOG_IDS, MATRIX, STEP_IDS } from "../browser/windows/matrix.mjs";

const allIds = [...D3_AUTO, ...D3_GRANTED].map((scenario) => scenario.id);

describe("the matrix", () => {
  it("has the 26 rows of the plan, numbered in order", () => {
    expect(MATRIX).toHaveLength(26);
    expect(MATRIX.map((row) => row.row)).toEqual(MATRIX.map((_row, index) => `W${String(index + 1).padStart(2, "0")}`));
  });
  it("points every catalog id at a scenario that exists", () => {
    for (const id of CATALOG_IDS) expect(allIds, id).toContain(id);
    for (const row of MATRIX)
      for (const id of row.ids) expect([...CATALOG_IDS, ...STEP_IDS], `${row.row} ${id}`).toContain(id);
  });
  it("covers every deferred scenario of level A: none can be forgotten between the levels", () => {
    const covered = new Set(MATRIX.flatMap((row) => row.ids));
    for (const scenario of deferredScenarios(D3_AUTO, D3_GRANTED))
      expect(covered.has(scenario.id), scenario.id).toBe(true);
  });
  it("is the table of the procedure document, row by row", () => {
    const doc = readFileSync(new URL("../../../../docs/plans/P3-D3-windows-procedure.md", import.meta.url), "utf8");
    for (const row of MATRIX) expect(doc.includes(`| ${row.row} |`), row.row).toBe(true);
  });
});

describe("the registration", () => {
  it("is created only when nothing exists under the key, and an existing one is refused, never replaced", () => {
    expect(registrationPlan("chrome", null).ok).toBe(true);
    for (const existing of ["C:\\x\\manifest.json", "", "(default)"]) {
      const plan = registrationPlan("edge", existing);
      expect(plan.ok).toBe(false);
      expect(plan.reason).toMatch(/refusing to replace/);
    }
    expect(registrationPlan("firefox", null).ok).toBe(false);
  });
  it("never names the key of the real Desktop host", () => {
    for (const key of Object.values(REGISTRY)) expect(key).toMatch(/org\.signport\.extensiontest$/);
    for (const [browser, key] of Object.entries(REAL_REGISTRY)) expect(key).not.toBe(REGISTRY[browser]);
  });
  it("removes only what this campaign created and what is still its own", () => {
    const recorded = { created: true, key: REGISTRY.chrome, manifest: "M" };
    expect(removalPlan(recorded, "M").remove).toBe(true);
    expect(removalPlan(recorded, "other").remove).toBe(false);
    expect(removalPlan(recorded, null).remove).toBe(false);
    expect(removalPlan({ created: false, key: REGISTRY.chrome, manifest: "M" }, "M").remove).toBe(false);
    expect(removalPlan(undefined, "M").remove).toBe(false);
  });
  it("allows exactly the extension under test, and the wrapper keeps the stream clean", () => {
    const manifest = nativeManifest({ extensionId: "abcdefghijklmnopabcdefghijklmnop", wrapper: "C:\\w\\host.cmd" });
    expect(manifest.allowed_origins).toEqual(["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"]);
    expect(manifest.name).toBe("org.signport.extensiontest");
    const text = wrapperText({
      node: "C:\\n\\node.exe",
      hostScript: "C:\\r\\host.mjs",
      scenario: "C:\\w\\scenario",
      trace: "C:\\w\\state\\trace",
    });
    expect(text.startsWith("@echo off\r\n")).toBe(true);
    expect(text).toContain("--serve");
  });
});

describe("the presets", () => {
  it("each trusts only what its name says, and none approves every origin", () => {
    expect(Object.keys(PRESETS.none.trust)).toEqual([]);
    for (const [name, preset] of Object.entries(PRESETS)) {
      expect(preset.dual, name).toBe(true);
      expect(Object.keys(preset.trust).length, name).toBeLessThanOrEqual(1);
    }
  });
});

describe("the status of a row", () => {
  const row = { kind: "scenario", ids: ["a", "b"] };
  it("is PASS only when every id passed", () => {
    expect(rowStatus(row, { a: { status: "passed" }, b: { status: "passed" } })).toBe(STATUS.PASS);
  });
  it("is FAIL when any id failed, whatever else passed", () => {
    expect(rowStatus(row, { a: { status: "passed" }, b: { status: "failed" } })).toBe(STATUS.FAIL);
  });
  it("is NOT_RUN, never PASS, when an id has no result or was unavailable", () => {
    expect(rowStatus(row, { a: { status: "passed" } })).toBe(STATUS.NOT_RUN);
    expect(rowStatus(row, { a: { status: "passed" }, b: { status: "unavailable" } })).toBe(STATUS.NOT_RUN);
    expect(rowStatus(row, {})).toBe(STATUS.NOT_RUN);
  });
  it("waits for a person on an observation row, and takes the person's answer", () => {
    const observe = { kind: "observe", ids: ["o"] };
    expect(rowStatus(observe, {}, {})).toBe(STATUS.HUMAN_REQUIRED);
    expect(rowStatus(observe, {}, { o: { status: "PASS" } })).toBe(STATUS.PASS);
    expect(rowStatus(observe, {}, { o: { status: "FAIL" } })).toBe(STATUS.FAIL);
    expect(rowStatus(observe, {}, { o: { status: "maybe" } })).toBe(STATUS.FAIL);
  });
  it("orders the verdicts FAIL, NOT_RUN, HUMAN_REQUIRED, PASS", () => {
    expect(worst([STATUS.PASS, STATUS.HUMAN_REQUIRED, STATUS.NOT_RUN, STATUS.FAIL])).toBe(STATUS.FAIL);
    expect(worst([STATUS.PASS, STATUS.HUMAN_REQUIRED, STATUS.NOT_RUN])).toBe(STATUS.NOT_RUN);
    expect(worst([STATUS.PASS, STATUS.HUMAN_REQUIRED])).toBe(STATUS.HUMAN_REQUIRED);
    expect(worst([])).toBe(STATUS.PASS);
  });
});

describe("the report", () => {
  const passing = (row) => Object.fromEntries(row.ids.map((id) => [id, { status: "passed" }]));
  const full = () => ({
    version: "1",
    extensionId: "x",
    install: { verified: true, extensionId: "x" },
    results: Object.assign({}, ...MATRIX.map(passing)),
    answers: Object.fromEntries(
      MATRIX.filter((row) => row.kind === "observe").flatMap((row) => row.ids.map((id) => [id, { status: "PASS" }])),
    ),
    confirmed: Object.fromEntries(
      MATRIX.filter((row) => row.human).map((row) => [
        row.human.scenario,
        { prompt: "yes", action: row.human.actions[0] },
      ]),
    ),
  });
  it("is PASS only when both browsers passed every row", () => {
    expect(buildReport({ candidate: "c", browsers: { chrome: full(), edge: full() } }).overall).toBe(STATUS.PASS);
  });
  it("is NOT_RUN when a browser was not run, and a failed row fails the whole", () => {
    expect(buildReport({ candidate: "c", browsers: { chrome: full() } }).overall).toBe(STATUS.NOT_RUN);
    const broken = full();
    broken.results[MATRIX[8].ids[0]] = { status: "failed" };
    expect(buildReport({ candidate: "c", browsers: { chrome: broken, edge: full() } }).overall).toBe(STATUS.FAIL);
  });
  it("keeps the stop condition: a recorded broader grant fails the report even if every row passed", () => {
    const stopped = { ...full(), stopCondition: { origin: "https://b.example.invalid", detail: "reachable" } };
    const report = buildReport({ candidate: "c", browsers: { chrome: stopped, edge: full() } });
    expect(report.overall).toBe(STATUS.FAIL);
    expect(report.stopCondition.browser).toBe("chrome");
  });
  it("never says the D3 is accepted", () => {
    expect(JSON.stringify(buildReport({ candidate: "c", browsers: {} }))).not.toMatch(/"(accepted|approved|ready)"/i);
  });
});

describe("sanitizing", () => {
  it("replaces the work directory, the home and the user, and bounds the length", () => {
    const out = sanitize("C:\\Users\\Ana\\work\\x failed for Ana", {
      home: "C:\\Users\\Ana",
      user: "Ana",
      work: "C:\\Users\\Ana\\work",
    });
    expect(out).not.toMatch(/Ana/);
    expect(sanitize("x".repeat(1000)).length).toBe(300);
  });
});

describe("evidence integrity", () => {
  it("never lets a later run erase an earlier failure or stop condition", () => {
    const previous = {
      results: { a: { status: "failed" }, b: { status: "passed" } },
      stopCondition: { scenario: "permissions: x" },
    };
    const merged = mergeRun(previous, {
      results: { a: { status: "passed" }, b: { status: "passed" }, c: { status: "passed" } },
      stopCondition: null,
    });
    expect(merged.results.a.status).toBe("failed");
    expect(merged.results.c.status).toBe("passed");
    expect(merged.stopCondition).toEqual({ scenario: "permissions: x" });
    const report = buildReport({ candidate: "c", browsers: { chrome: merged, edge: merged } });
    expect(report.overall).toBe(STATUS.FAIL);
  });
  it("rejects a file of another campaign", () => {
    expect(acceptEvidence({ nonce: "n1", results: {} }, "n1")).not.toBeNull();
    expect(acceptEvidence({ nonce: "n0", results: {} }, "n1")).toBeNull();
    expect(acceptEvidence(null, "n1")).toBeNull();
    expect(acceptEvidence({ results: {} }, "n1")).toBeNull();
  });
  it("owns a process only when image and start time both match", () => {
    const recorded = { path: "C:\\A\\chrome.exe", started: "1" };
    expect(ownsProcess(recorded, { path: "c:\\a\\CHROME.exe", started: "1" })).toBe(true);
    expect(ownsProcess(recorded, { path: "C:\\A\\chrome.exe", started: "2" })).toBe(false);
    expect(ownsProcess(recorded, { path: "C:\\B\\other.exe", started: "1" })).toBe(false);
    expect(ownsProcess(recorded, null)).toBe(false);
    expect(ownsProcess(undefined, recorded)).toBe(false);
  });
  it("refuses a scenario on an extension that kept a grant, an approval or a script", () => {
    expect(cleanSlate({ origins: [], approvals: [], scripts: [] })).toEqual([]);
    expect(cleanSlate({ origins: ["https://a/*"], approvals: [], scripts: [] })).toHaveLength(1);
    expect(cleanSlate({ origins: [], approvals: [1], scripts: [1] })).toHaveLength(2);
    expect(cleanSlate(undefined)).toHaveLength(3);
  });
  it("does not mark 'permission accepted' when the browser refused", () => {
    const row = MATRIX.find((item) => item.row === "W07");
    expect(rowStatus(row, { [row.ids[0]]: { status: "passed" }, [row.ids[1]]: { status: "failed" } })).toBe(
      STATUS.FAIL,
    );
  });
});
