// SPDX-License-Identifier: GPL-3.0-or-later
// The accounting of the P3-D3 browser scenarios, with a fake browser. What is proved here is the control flow: every
// scenario is run or listed as unavailable, nothing that did not run is a success, and a failure is a failure. What the
// scenarios assert about a real browser is established only by the browser run itself.
import { describe, expect, it } from "vitest";
import { approveNotice, checkView, codeText, revokeNotice } from "../../src/lib/options-view";
import {
  deferredEntry,
  deferredScenarios,
  executedScenarios,
  GRANT_MODE,
  STATUS_HUMAN,
} from "../browser/d3-deferred.mjs";
import { createChecker, humanRequired, plannedFor, runD3, suiteCounts } from "../browser/d3-run.mjs";
import { catalogProblems, D3_AUTO, D3_GRANTED, d3Counts, HUMAN, SUITES, TEXT } from "../browser/d3-scenarios.mjs";

const pass = async () => {};
const scenario = (id, extra = {}) => ({ id, suite: "onboarding", tier: "auto", run: pass, ...extra });

/** A ctx whose browser is a fake: `kitFor` gives the kit of a profile; every open/close is logged. */
function setup({ catalog, kit = () => ({}), stopAfter = Number.POSITIVE_INFINITY, deadlineMs, mode = "native" } = {}) {
  const log = [];
  const records = [];
  const evidence = {};
  let opens = 0;
  const makeSession = (name) => ({
    kit: async () => ({
      openOptions: async () => ({ close: async () => log.push(`page-close ${name}`) }),
      ...kit(name),
    }),
    close: async () => log.push(`close ${name}`),
  });
  const ctx = {
    target: "chrome",
    label: "Chrome label",
    mode,
    catalog,
    deadlineMs,
    evidence,
    deps: {
      clock: { setTimeout, clearTimeout },
      fs: {
        resetState: async (_space, _processes, id, world) => log.push(`reset ${id} ${JSON.stringify(world)}`),
        readTrace: async () => [],
      },
    },
    open: async (name) => {
      opens += 1;
      log.push(`open ${name}`);
      return { space: { name }, session: makeSession(name), name };
    },
    reopen: async (opened) => {
      log.push(`reopen ${opened.name}`);
      opened.session = makeSession(`${opened.name} again`);
    },
    registerHost: async () => log.push("register"),
    clearHost: async () => log.push("clear"),
    record: (entry, failures, extra) =>
      records.push({ ...entry, ...extra, status: failures.length === 0 ? "passed" : "failed", failures }),
    stopped: () => records.length >= stopAfter,
  };
  return { ctx, log, records, evidence, opens: () => opens };
}

const probeWith = (outcome) =>
  scenario("probe", {
    probe: true,
    async run(k) {
      k.observe("permissionRequest", outcome);
    },
  });

describe("the catalog", () => {
  it("has no duplicate id, unknown suite or tier, and every scenario can run", () => {
    expect(catalogProblems()).toEqual([]);
    expect(catalogProblems([scenario("a"), scenario("a")])).toEqual(["duplicate id a"]);
    expect(catalogProblems([{ ...scenario("b"), suite: "x" }])).toEqual(["b: unknown suite x"]);
    expect(catalogProblems([{ ...scenario("c"), run: undefined }])).toEqual(["c: no run"]);
  });
  it("counts by suite and tier, and the numbers add up", () => {
    const counts = d3Counts();
    expect(counts.auto).toBe(D3_AUTO.length);
    expect(counts.granted).toBe(D3_GRANTED.length);
    expect(counts.human).toBe(HUMAN.length);
    for (const suite of SUITES) {
      expect(counts.bySuite[suite].auto + counts.bySuite[suite].granted).toBeGreaterThan(0);
    }
    expect(SUITES.reduce((n, suite) => n + counts.bySuite[suite].auto + counts.bySuite[suite].granted, 0)).toBe(
      counts.auto + counts.granted,
    );
  });
  it("covers each required situation of the onboarding, revocation and reconciliation", () => {
    const ids = [...D3_AUTO, ...D3_GRANTED].map((entry) => entry.id).join("\n");
    for (const needed of [
      /desktop available/,
      /desktop missing/,
      /old/,
      /incompatible protocol/,
      /not an address/,
      /http refused/,
      /credentials refused/,
      /path refused/,
      /wildcard refused/,
      /IP address refused/,
      /loopback refused/,
      /unknown to the Desktop/,
      /site recognised/,
      /editing the address/,
      /disconnects during the verification/,
      /malformed answer/,
      /wrong request id/,
      /INTERNAL_ERROR/,
      /INSTANCE_UNTRUSTED/,
      /does not answer in time/,
      /cancelling the removal/,
      /confirmed removal/,
      /declined in the Desktop/,
      /registry changed during/,
      /disconnects during the removal/,
      /double click/,
      /browser restart/,
      /service worker restart/,
      /removed outside the extension/,
      /does not revive/,
      /default port/,
      /another port/,
      /subframes and navigation/,
    ]) {
      expect(ids, String(needed)).toMatch(needed);
    }
  });
  it("lists what only a person can establish, and never as a scenario", () => {
    expect(HUMAN.length).toBeGreaterThanOrEqual(6);
    expect(humanRequired().every((entry) => /not executed/.test(entry.status))).toBe(true);
    expect([...D3_AUTO, ...D3_GRANTED].some((entry) => HUMAN.includes(entry.id))).toBe(false);
  });
  it("uses the exact texts of the options page", () => {
    expect("O SignPort Desktop ainda não reconhece este site").toMatch(TEXT.unknown);
  });
});

describe("the checker", () => {
  it("collects failures instead of throwing, with bounded values", () => {
    const t = createChecker();
    t.eq([1], [2], "eq");
    t.ok(false, "ok");
    t.match("x".repeat(500), /y/, "match");
    t.eq({ a: 1 }, { a: 1 }, "same");
    expect(t.failures).toHaveLength(3);
    expect(t.failures.every((failure) => failure.length < 260)).toBe(true);
  });
});

describe("running the scenarios of one target", () => {
  const catalog = {
    auto: [
      scenario("a"),
      scenario("b", { registration: "none" }),
      probeWith("granted"),
      scenario("late", { dedicated: true }),
    ],
    granted: [
      scenario("g1", { tier: "granted", suite: "revocation" }),
      scenario("g2", { tier: "granted", suite: "reconciliation" }),
    ],
  };
  it("runs every scenario when the access was granted, in a fixed order, each profile closed", async () => {
    const w = setup({ catalog });
    await runD3(w.ctx);
    expect(w.records.map((entry) => entry.id)).toEqual([
      "chrome: a",
      "chrome: b",
      "chrome: probe",
      "chrome: g1",
      "chrome: g2",
      "chrome: late",
    ]);
    expect(w.records.every((entry) => entry.status === "passed")).toBe(true);
    expect(w.evidence).toMatchObject({ grant: "granted", unavailable: [] });
    const opens = w.log.filter((line) => line.startsWith("open "));
    expect(opens).toEqual([
      "open chrome d3 profile",
      "open chrome d3 probe profile",
      "open chrome d3 revocation profile",
      "open chrome d3 reconciliation profile",
      "open chrome d3 late profile",
    ]);
    expect(w.log.filter((line) => line.startsWith("close "))).toHaveLength(opens.length);
    expect(w.log).toContain("clear");
    expect(w.records[0]).toMatchObject({ group: "d3-onboarding", suite: "onboarding", tier: "auto", target: "chrome" });
  });
  it.each(["refused", "none", undefined])(
    "lists the granted scenarios as unavailable, not as passed, when the browser answered %s",
    async (outcome) => {
      const c = { ...catalog, auto: [probeWith(outcome)] };
      const w = setup({ catalog: c });
      await runD3(w.ctx);
      expect(w.records.map((entry) => entry.id)).toEqual(["chrome: probe"]);
      expect(w.evidence.grant).toBe(outcome ?? "none");
      expect(w.evidence.unavailable.map((entry) => entry.id)).toEqual(["chrome: g1", "chrome: g2"]);
      expect(w.evidence.unavailable[0].reason).toMatch(/needs the browser to have granted/);
      expect(plannedFor(w.evidence.grant)).toMatchObject({ granted: 0 });
    },
  );
  it("does not trust a grant the probe's own checks contradicted", async () => {
    const c = {
      ...catalog,
      auto: [
        scenario("probe", {
          probe: true,
          async run(k, t) {
            k.observe("permissionRequest", "granted");
            t.ok(false, "inconsistent");
          },
        }),
      ],
    };
    const w = setup({ catalog: c });
    await runD3(w.ctx);
    expect(w.evidence.grant).toBe("inconsistent");
    expect(w.records[0].status).toBe("failed");
    expect(w.evidence.unavailable).toHaveLength(2);
  });
  it("records an exception and a failed check as failed scenarios and goes on", async () => {
    const c = {
      auto: [
        scenario("boom", {
          async run() {
            throw new Error("selector not found: ".concat("x".repeat(400)));
          },
        }),
        scenario("bad", {
          async run(_k, t) {
            t.eq(1, 2, "one is two");
          },
        }),
        scenario("fine"),
      ],
      granted: [],
    };
    const w = setup({ catalog: c });
    await runD3(w.ctx);
    expect(w.records.map((entry) => entry.status)).toEqual(["failed", "failed", "passed"]);
    expect(w.records[0].failures[0]).toMatch(/^scenario error: selector not found/);
    expect(w.records[0].failures[0].length).toBeLessThan(260);
  });
  it("fails a scenario that hangs instead of stalling the campaign", async () => {
    const c = { auto: [scenario("hang", { run: () => new Promise(() => {}) })], granted: [] };
    const w = setup({ catalog: c, deadlineMs: 20 });
    await runD3(w.ctx);
    expect(w.records[0]).toMatchObject({ status: "failed" });
    expect(w.records[0].failures[0]).toMatch(/exceeded its deadline/);
  });
  it("hands the scenario its synthetic registry and its processes, and keeps what it observed", async () => {
    const c = {
      auto: [
        scenario("s", {
          world: { dual: true, trust: { "https://a.example.invalid": "i" } },
          async run(k) {
            k.observe("x", 1);
          },
        }),
      ],
      granted: [],
    };
    const w = setup({ catalog: c });
    await runD3(w.ctx);
    expect(w.log).toContain('reset s {"dual":true,"trust":{"https://a.example.invalid":"i"}}');
    expect(w.records[0].observations).toEqual({ x: 1 });
    expect(w.evidence.observations).toEqual({ s: { x: 1 } });
  });
  it("restarts the browser on the same profile and gives the scenario a fresh page", async () => {
    const seen = [];
    const c = {
      auto: [
        scenario("restart", {
          async run(k) {
            seen.push(k.page);
            await k.restartBrowser();
            seen.push(k.page);
          },
        }),
      ],
      granted: [],
    };
    const w = setup({ catalog: c });
    await runD3(w.ctx);
    expect(w.log).toContain("reopen chrome d3 profile");
    expect(seen[0]).not.toBe(seen[1]);
    expect(w.records[0].status).toBe("passed");
  });
  it("stops at an interruption and neither records nor lists what it did not run", async () => {
    const w = setup({ catalog, stopAfter: 1 });
    await runD3(w.ctx);
    expect(w.records).toHaveLength(1);
    expect(w.evidence.unavailable).toEqual([]);
  });
});

describe("the suites in the report", () => {
  it("separates D1 from each D3 suite and counts failures apart", () => {
    const counts = suiteCounts([
      { group: "fixture", status: "passed" },
      { group: "basic", status: "failed" },
      { group: "d3-onboarding", status: "passed" },
      { group: "d3-onboarding", status: "failed" },
      { group: "d3-reconciliation", status: "passed" },
    ]);
    expect(counts.d1).toEqual({ passed: 1, failed: 1 });
    expect(counts["d3-onboarding"]).toEqual({ passed: 1, failed: 1 });
    expect(counts["d3-reconciliation"]).toEqual({ passed: 1, failed: 0 });
    expect(counts["d3-permissions"]).toEqual({ passed: 0, failed: 0 });
  });
});

describe("the supervisor and the catalog agree on the plan", () => {
  it("expects exactly the number of scenarios the catalog holds, so a shrunk catalog cannot pass", async () => {
    const { readFileSync } = await import("node:fs");
    const { fileURLToPath } = await import("node:url");
    const source = readFileSync(
      fileURLToPath(new URL("../../../../tools/ci/browser_campaign.py", import.meta.url)),
      "utf8",
    );
    const constant = (name) => Number(new RegExp(`^${name} = (\\d+)$`, "m").exec(source)?.[1]);
    expect(constant("D3_AUTO_PER_TARGET")).toBe(D3_AUTO.length);
    expect(constant("D3_GRANTED_PER_TARGET")).toBe(D3_GRANTED.length);
    expect(constant("D3_HUMAN_LISTED")).toBe(HUMAN.length);
    expect(constant("PLANNED_SCENARIOS")).toBe(146);
    // The limited mode (level A): the supervisor's own numbers must equal what the harness executes and defers.
    expect(/^D3_MODE = "(\w+)"$/m.exec(source)?.[1]).toBe(GRANT_MODE);
    expect(constant("D3_LIMITED_EXECUTED_PER_TARGET")).toBe(executedScenarios(D3_AUTO).length);
    expect(constant("D3_LIMITED_DEFERRED_PER_TARGET")).toBe(deferredScenarios(D3_AUTO, D3_GRANTED).length);
    const bySuite = (list) => {
      const out = Object.fromEntries(SUITES.map((suite) => [suite, 0]));
      for (const item of list) out[item.suite] += 1;
      return out;
    };
    const parse = (name) => JSON.parse(new RegExp(`^${name} = (\\{.*\\})$`, "m").exec(source)?.[1] ?? "null");
    const fixed = JSON.parse(/^D3_LIMITED_DEFERRED_IDS = (\[.*\])$/m.exec(source)?.[1] ?? "null");
    expect([...fixed].sort()).toEqual(
      deferredScenarios(D3_AUTO, D3_GRANTED)
        .map((item) => item.id)
        .sort(),
    );
    expect(parse("D3_LIMITED_EXECUTED_BY_SUITE")).toEqual(bySuite(executedScenarios(D3_AUTO)));
    expect(parse("D3_LIMITED_DEFERRED_BY_SUITE")).toEqual(bySuite(deferredScenarios(D3_AUTO, D3_GRANTED)));
    const table = (name) => JSON.parse(new RegExp(`^${name} = (\\{.*\\})$`, "m").exec(source)?.[1] ?? "null");
    const counts = d3Counts();
    for (const suite of SUITES) {
      expect(table("D3_AUTO_BY_SUITE")[suite], suite).toBe(counts.bySuite[suite].auto);
      expect(table("D3_GRANTED_BY_SUITE")[suite], suite).toBe(counts.bySuite[suite].granted);
    }
  });
});

describe("the time budget of a target", () => {
  it("records the scenarios it has no time for as failed, in order, and never as passed", async () => {
    let clock = 0;
    const catalog = {
      auto: [
        scenario("first", {
          async run() {
            clock += 100;
          },
        }),
        scenario("second"),
        scenario("third"),
      ],
      granted: [],
    };
    const w = setup({ catalog });
    w.ctx.budgetMs = 50;
    w.ctx.now = () => clock;
    await runD3(w.ctx);
    expect(w.records.map((entry) => [entry.id, entry.status])).toEqual([
      ["chrome: first", "passed"],
      ["chrome: second", "failed"],
      ["chrome: third", "failed"],
    ]);
    expect(w.records[1].failures[0]).toMatch(/budget .* exhausted/);
  });
});

describe("the text patterns of the scenarios against the real texts", () => {
  const joined = (notice) => [notice.title, ...notice.detail].join("");
  const SITE = "https://a.example.invalid";
  const texts = {
    unknown: joined(
      checkView({ ok: true, trusted: false, approved: false, permission: false, approvalRemoved: false }, SITE),
    ),
    recognised: joined(
      checkView({ ok: true, trusted: true, approved: false, permission: false, approvalRemoved: false }, SITE),
    ),
    connectedAlready: joined(
      checkView({ ok: true, trusted: true, approved: true, permission: true, approvalRemoved: false }, SITE),
    ),
    instanceUntrusted: joined(checkView({ ok: false, code: "INSTANCE_UNTRUSTED", source: "host" }, SITE)),
    connected: joined(approveNotice({ ok: true }, SITE)),
    removed: joined(revokeNotice({ ok: true, local: "removed", native: "removed" })),
    declined: joined(revokeNotice({ ok: true, local: "removed", native: "declined" })),
    changed: joined(revokeNotice({ ok: true, local: "removed", native: "changed" })),
    unreachable: joined(revokeNotice({ ok: true, local: "removed", native: "unreachable" })),
  };
  it("matches the recognition pattern on the recognition notice only", () => {
    expect(
      Object.entries(texts)
        .filter(([, text]) => TEXT.recognised.test(text))
        .map(([name]) => name),
    ).toEqual(["recognised"]);
  });
  it("matches each outcome pattern on its own notice only", () => {
    const only = (pattern) =>
      Object.entries(texts)
        .filter(([, text]) => pattern.test(text))
        .map(([name]) => name);
    expect(only(TEXT.unknown)).toEqual(["unknown"]);
    expect(only(TEXT.connected)).toEqual(["connected"]);
    expect(only(TEXT.removed)).toEqual(["removed"]);
    expect(only(TEXT.declined)).toEqual(["declined"]);
    expect(only(TEXT.changed)).toEqual(["changed"]);
    expect(only(TEXT.unreachable)).toEqual(["unreachable"]);
    expect(texts.instanceUntrusted).toMatch(/Não foi possível verificar o site[\s\S]*não reconhece este site/);
    expect(codeText("INSTANCE_UNTRUSTED")).toMatch(/não reconhece este site/);
  });
});

describe("scenarios that must fail when their precondition did not happen", () => {
  const find = (id) => [...D3_AUTO, ...D3_GRANTED].find((entry) => entry.id.includes(id));
  const page = (texts) => ({
    fill: async () => {},
    click: async () => {},
    visible: async () => false,
    waitForText: async (selector) => texts[selector] ?? null,
    sites: async () => [],
  });
  it("fails the re-grant scenario when the browser did not grant again", async () => {
    const t = createChecker();
    const kit = {
      page: page({ "#check-result": "O SignPort Desktop reconhece este site" }),
      worker: { contains: async () => false, approvals: async () => [], scripts: async () => [] },
      host: { trace: async () => [] },
      observe: () => {},
      settle: async () => {},
      removePermissionOutsideManager: async () => true,
      grantOutsideManager: async () => false,
    };
    kit.page.waitForText = async () => "Site conectado";
    await find("does not revive").run(kit, t);
    expect(t.failures.join("\n")).toMatch(/granted the access again/);
  });
  it("fails the timeout scenario when the page never answered", async () => {
    const t = createChecker();
    await find("does not answer in time").run({ page: page({}) }, t);
    expect(t.failures.join("\n")).toMatch(/answered within the wait/);
  });
});

describe("the limited mode: level A (Linux) and level B (Windows) are separated by the plan", () => {
  it("is the mode fixed in the plan, and the executor defaults to it", () => {
    expect(GRANT_MODE).toBe("limited");
  });
  it("executes the auto scenarios except the probe, and lists the probe and the whole granted tier as HUMAN_REQUIRED", async () => {
    const w = setup({
      mode: "limited",
      catalog: {
        auto: [scenario("a"), scenario("b"), { ...probeWith("none"), id: "probe" }],
        granted: [scenario("g1", { tier: "granted", suite: "revocation" }), scenario("g2", { tier: "granted" })],
      },
    });
    await runD3(w.ctx);
    expect(w.records.map((r) => r.id)).toEqual(["chrome: a", "chrome: b"]);
    expect(w.evidence.grant).toBe("not-attempted");
    expect(w.evidence.unavailable).toEqual([]);
    expect(w.evidence.deferred.map((d) => [d.id, d.status, d.situation])).toEqual([
      ["chrome: probe", STATUS_HUMAN, "not executed"],
      ["chrome: g1", STATUS_HUMAN, "not executed"],
      ["chrome: g2", STATUS_HUMAN, "not executed"],
    ]);
  });
  it("lists every deferred scenario with its reason, missing precondition, procedure, evidence and criterion", () => {
    const list = deferredScenarios(D3_AUTO, D3_GRANTED);
    expect(list).toHaveLength(14);
    for (const entry of list.map((item) => deferredEntry("edge", item))) {
      for (const key of ["reason", "missing", "windows", "evidence", "criterion"]) {
        expect(typeof entry[key], key).toBe("string");
        expect(entry[key].length, key).toBeGreaterThan(10);
      }
      expect(entry.id.startsWith("edge: ")).toBe(true);
    }
  });
  it("executes 25 and defers 14 of the real catalog: nothing is lost between the two levels", () => {
    expect(executedScenarios(D3_AUTO)).toHaveLength(25);
    const ids = [...executedScenarios(D3_AUTO), ...deferredScenarios(D3_AUTO, D3_GRANTED)].map((s) => s.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids.length).toBe(D3_AUTO.length + D3_GRANTED.length);
  });
  it("does not open a browser, click or wait for a scenario of level B", async () => {
    const w = setup({
      mode: "limited",
      catalog: { auto: [{ ...probeWith("none"), id: "probe" }], granted: [scenario("g", { tier: "granted" })] },
    });
    await runD3(w.ctx);
    expect(w.opens()).toBe(0);
  });
  it("lists every deferred id in the Windows procedure, so none can be forgotten", async () => {
    const { readFileSync } = await import("node:fs");
    const doc = readFileSync(new URL("../../../../docs/plans/P3-D3-windows-procedure.md", import.meta.url), "utf8");
    for (const item of deferredScenarios(D3_AUTO, D3_GRANTED)) expect(doc.includes(item.id), item.id).toBe(true);
  });
});
