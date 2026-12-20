// SPDX-License-Identifier: GPL-3.0-or-later
// Regressions of the second physical Windows run: the redirect that left the interception, the prompt that appeared before its
// instruction, the automated 20 s wait used with a person, and one failure message for every kind of failure.
import { describe, expect, it } from "vitest";
import { intercept, navigationError, synthetic } from "../browser/d3-intercept.mjs";
import { createChecker } from "../browser/d3-run.mjs";
import { AUTOMATED_PROMPT_WAIT_MS, allow, D3_AUTO, D3_GRANTED, FRAME_SUBCHECKS } from "../browser/d3-scenarios.mjs";
import { buildReport, mayAnswer, STATUS, stopsCampaign, waitGone } from "../browser/windows/lib.mjs";
import { ID, STEP } from "../browser/windows/matrix.mjs";
import { campaignKitExtras, createOperator, fileGate } from "../browser/windows/operator.mjs";
import { STEP_SCENARIOS, WAIT_MS } from "../browser/windows/steps.mjs";

const SITE = "https://a.example.invalid";
const OTHER = "https://b.example.invalid";

function fakeCdp() {
  const handlers = {};
  const sent = [];
  return {
    sent,
    on: (name, handler) => {
      handlers[name] = handler;
    },
    send: async (method, params) => {
      sent.push({ method, params });
    },
    emit: (name, event) => handlers[name](event),
  };
}
const paused = (url, requestId) => ({ requestId, request: { url } });

describe("the synthetic web", () => {
  it("answers every hop of a redirect, keeps the redirect real and records it", async () => {
    const cdp = fakeCdp();
    const seen = await intercept(cdp);
    cdp.emit("Fetch.requestPaused", paused(`${SITE}/redirect`, "1"));
    cdp.emit("Network.requestWillBeSent", {
      redirectResponse: { url: `${SITE}/redirect`, status: 302 },
      request: { url: `${OTHER}/` },
    });
    cdp.emit("Fetch.requestPaused", paused(`${OTHER}/`, "2"));
    expect(seen.hops).toEqual([
      { url: `${SITE}/redirect`, status: 302, action: "fulfilled" },
      { url: `${OTHER}/`, status: 200, action: "fulfilled" },
    ]);
    expect(seen.redirects).toEqual([{ from: `${SITE}/redirect`, status: 302, to: `${OTHER}/` }]);
    const fulfilled = cdp.sent.filter((call) => call.method === "Fetch.fulfillRequest");
    expect(fulfilled.map((call) => call.params.responseCode)).toEqual([302, 200]);
    expect(fulfilled[0].params.responseHeaders).toEqual([{ name: "location", value: `${OTHER}/` }]);
    expect(synthetic(`${SITE}/redirect`).status).toBe(302);
  });
  it("lets nothing that is not synthetic leave, and names the missing route", async () => {
    const cdp = fakeCdp();
    const seen = await intercept(cdp);
    for (const [index, url] of [
      "https://example.com/",
      "http://a.example.invalid/",
      "https://a.example.invalid.evil.test/",
    ].entries())
      cdp.emit("Fetch.requestPaused", paused(url, String(index)));
    expect(cdp.sent.filter((call) => call.method === "Fetch.failRequest")).toHaveLength(3);
    expect(cdp.sent.some((call) => call.method === "Fetch.fulfillRequest")).toBe(false);
    expect(navigationError(new Error("boom"), "https://example.com/", seen).message).toMatch(
      /no synthetic route for https:\/\/example\.com\//,
    );
  });
});

describe("the classification of a failure", () => {
  it("is a violation only when the reach or the access is wider than approved", () => {
    const wider = createChecker();
    wider.reach(["a", "b"], ["a"], "reach");
    expect(wider.classification()).toBe("security-violation");
    const held = createChecker();
    held.noAccess(true, "held");
    expect(held.classification()).toBe("security-violation");
    const narrower = createChecker();
    narrower.reach([], ["a"], "reach");
    narrower.noAccess(undefined, "unknown");
    expect(narrower.classification()).toBe("product-assertion");
    expect(narrower.failures).toHaveLength(2);
  });
  it("halts the campaign for a violation anywhere and keeps the earlier stop rule", () => {
    expect(stopsCampaign(ID.confirmed, "security-violation", STEP.refusal)).toBe(true);
    expect(stopsCampaign(ID.frames, "infrastructure", STEP.refusal)).toBe(true);
    expect(stopsCampaign(STEP.refusal, "missing-human", STEP.refusal)).toBe(true);
    expect(stopsCampaign(ID.confirmed, "product-assertion", STEP.refusal)).toBe(false);
  });
  it("never lets a subcheck that did not run count as passed", async () => {
    const t = createChecker();
    t.plan(["one", "two", "three"]);
    await t.sub("one", () => {});
    await expect(
      t.sub("two", () => {
        throw new Error("x");
      }),
    ).rejects.toThrow("x");
    expect(t.subchecks.map((item) => item.status)).toEqual(["passed", "failed", "not-run"]);
  });
});

/** A browser for the frames scenario: what each page shows, with the granted origin only. */
function framesKit({ redirect = {}, redirectThrows = false, framed = {} } = {}) {
  const base = { scriptable: [], injected: [], hops: [], redirects: [], frames: [], refused: "Cannot access contents" };
  const pages = {
    [`${SITE}/frames`]: {
      ...base,
      scriptable: [`${SITE}/frames`, `${SITE}/inner`],
      injected: [`${SITE}/frames`],
      frames: [`${SITE}/frames`, `${SITE}/inner`, `${OTHER}/inner`],
      ...framed,
    },
    [`${SITE}/redirect`]: {
      ...base,
      finalOrigin: OTHER,
      hops: [
        { url: `${SITE}/redirect`, status: 302, action: "fulfilled" },
        { url: `${OTHER}/`, status: 200, action: "fulfilled" },
      ],
      redirects: [{ from: `${SITE}/redirect`, status: 302, to: `${OTHER}/` }],
      ...redirect,
    },
  };
  return {
    page: { fill: async () => {}, click: async () => {}, waitForText: async (selector) => (selector ? text : "") },
    observe: () => {},
    web: {
      open: async (url) => {
        if (redirectThrows && url.endsWith("/redirect")) throw new Error("net::ERR_NAME_NOT_RESOLVED");
        let current = url;
        return {
          navigate: async (next) => {
            current = next;
          },
          probe: async () => pages[current] ?? { ...base, finalOrigin: new URL(current).origin },
          close: async () => {},
        };
      },
    },
  };
}
const text = "O SignPort Desktop reconhece este site. Site conectado";
const frames = D3_GRANTED.find((scenario) => scenario.id === ID.frames);
async function runFrames(options) {
  const t = createChecker();
  let thrown = null;
  await frames.run(framesKit(options), t).catch((error) => {
    thrown = error;
    t.fail(error.message, "infrastructure");
  });
  return { t, thrown, subs: Object.fromEntries(t.subchecks.map((item) => [item.name, item.status])) };
}

describe("the frames, navigation and redirect scenario", () => {
  it("records every material subcheck and passes a correct browser", async () => {
    const { t, subs } = await runFrames();
    expect(t.failures).toEqual([]);
    expect(Object.keys(subs)).toEqual([...FRAME_SUBCHECKS]);
    expect(Object.values(subs).every((status) => status === "passed")).toBe(true);
  });
  it("fails when the destination was not intercepted", async () => {
    const { t, subs } = await runFrames({
      redirect: { hops: [{ url: `${SITE}/redirect`, status: 302, action: "fulfilled" }] },
    });
    expect(subs["http redirect to another origin"]).toBe("failed");
    expect(t.failures.join()).toMatch(/destination was intercepted/);
  });
  it("fails when the browser followed no HTTP redirect or ended elsewhere", async () => {
    expect((await runFrames({ redirect: { redirects: [] } })).t.failures.join()).toMatch(/followed an HTTP redirect/);
    expect((await runFrames({ redirect: { finalOrigin: SITE } })).t.failures.join()).toMatch(/ended at another origin/);
  });
  it("keeps what ran apart from what broke: a navigation error is infrastructure, not a pass nor a violation", async () => {
    const { t, subs, thrown } = await runFrames({ redirectThrows: true });
    expect(thrown.message).toMatch(/ERR_NAME_NOT_RESOLVED/);
    expect(subs["cross-origin iframe"]).toBe("passed");
    expect(subs["http redirect to another origin"]).toBe("failed");
    expect(t.classification()).toBe("infrastructure");
  });
  it("calls reach at the redirect destination a violation", async () => {
    const { t } = await runFrames({ redirect: { scriptable: [`${OTHER}/`] } });
    expect(t.classification()).toBe("security-violation");
  });
  it("does not accept a cross-origin iframe that never loaded as 'not scriptable'", async () => {
    const { subs } = await runFrames({ framed: { frames: [`${SITE}/frames`, `${SITE}/inner`] } });
    expect(subs["cross-origin iframe"]).toBe("failed");
  });
});

/** ports that log, so the order between the instruction, the acknowledgement and the click is visible. */
function harness({ ackAfter = 0, answer = text } = {}) {
  const log = [];
  const waits = [];
  let polls = 0;
  const ports = {
    say: (line) => log.push(`say ${line}`),
    sleep: async () => {},
    gate: {
      arm: () => {
        log.push("arm");
        return 1;
      },
      acknowledged: () => {
        polls += 1;
        if (polls <= ackAfter) return false;
        log.push("ack");
        return true;
      },
    },
  };
  const page = {
    click: async (selector) => log.push(`click ${selector}`),
    fill: async () => {},
    waitForText: async (_selector, _pattern, ms) => {
      waits.push(ms);
      return answer;
    },
  };
  return { log, waits, ports, page };
}

describe("the person is told before the browser is asked", () => {
  it("arms, instructs, waits for the acknowledgement and only then clicks, once", async () => {
    const h = harness({ ackAfter: 2 });
    const operator = createOperator({ browser: "chrome", scenarioId: ID.probe, ports: h.ports });
    await allow({ page: h.page, operator }, { origin: SITE });
    expect(h.log[0]).toBe("arm");
    expect(h.log[1]).toMatch(/^say Chrome — W05\/W07 — permita o acesso a https:\/\/a\.example\.invalid/);
    expect(h.log.slice(2, 4)).toEqual(["ack", "click #allow"]);
    expect(h.log.filter((line) => line.includes("(ALLOW)"))).toHaveLength(1);
  });
  it("asks to DENY in the refusal step, and nothing else", async () => {
    const h = harness({ answer: "o navegador não liberou o acesso" });
    const operator = createOperator({ browser: "edge", scenarioId: STEP.refusal, ports: h.ports });
    const refusal = STEP_SCENARIOS.find((scenario) => scenario.id === STEP.refusal);
    const t = createChecker();
    await refusal.run(
      {
        page: h.page,
        operator,
        worker: { contains: async () => false, approvals: async () => [], scripts: async () => [] },
      },
      t,
    );
    const lines = h.log.filter((line) => line.startsWith("say Edge — W08"));
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/RECUSE.*DENY/);
    expect(h.log.join()).not.toMatch(/ALLOW/);
    expect(t.failures).toEqual([]);
  });
  it("triggers nothing when the person never confirms", async () => {
    const h = harness({ ackAfter: Number.POSITIVE_INFINITY });
    const operator = createOperator({ browser: "chrome", scenarioId: ID.probe, ports: h.ports, readyWaitMs: 1500 });
    await expect(allow({ page: h.page, operator }, { origin: SITE })).rejects.toMatchObject({ kind: "missing-human" });
    expect(h.log.some((line) => line.startsWith("click"))).toBe(false);
  });
});

describe("the ready gate", () => {
  const disk = () => {
    let content = null;
    return {
      write: (value) => {
        content = value;
      },
      gate: fileGate({
        file: "ready",
        exists: () => content !== null,
        read: () => content,
        remove: () => {
          content = null;
        },
      }),
    };
  };
  it("accepts an acknowledgement once, and only for the instruction it names", () => {
    const d = disk();
    const first = d.gate.arm();
    d.write(String(first));
    expect(d.gate.acknowledged(first)).toBe(true);
    expect(d.gate.acknowledged(first)).toBe(false);
    const second = d.gate.arm();
    d.write(String(first)); // a late retry of the earlier "ready"
    expect(d.gate.acknowledged(second)).toBe(false);
    d.write(`${second}\n`);
    expect(d.gate.acknowledged(second)).toBe(true);
  });
});

describe("the wait for the native prompt", () => {
  it("is the automated 20 s without a person, and the campaign's own wait with one, whatever was imported first", async () => {
    const automated = harness();
    await allow({ page: automated.page });
    expect(automated.waits).toEqual([AUTOMATED_PROMPT_WAIT_MS]);
    expect(AUTOMATED_PROMPT_WAIT_MS).toBe(20_000);
    const assisted = harness();
    const extras = campaignKitExtras({ browser: "chrome", promptWaitMs: WAIT_MS, ports: assisted.ports, session: {} });
    await allow({ page: assisted.page, ...extras({ id: ID.probe }) });
    expect(assisted.waits).toEqual([WAIT_MS]);
    expect(WAIT_MS).toBe(300_000);
  });
  it("is never a refusal or a pass when it runs out: the failure is a missing person", async () => {
    const worker = { contains: async () => false, approvals: async () => [], scripts: async () => [] };
    const probe = D3_AUTO.find((scenario) => scenario.id === ID.probe);
    const refusal = STEP_SCENARIOS.find((scenario) => scenario.id === STEP.refusal);
    const granted = D3_GRANTED.find((scenario) => scenario.id === ID.defaultPort);
    for (const scenario of [probe, refusal, granted]) {
      const h = harness({ answer: null });
      const operator = createOperator({ browser: "chrome", scenarioId: scenario.id, ports: h.ports });
      const page = {
        ...h.page,
        waitForText: async (_selector, _pattern, ms) => (ms === WAIT_MS ? null : text),
        sites: async () => [],
      };
      const t = createChecker();
      await scenario
        .run({ page, operator, worker, promptWaitMs: WAIT_MS, observe: () => {} }, t)
        .catch((error) => t.fail(error.message, error.kind ?? "infrastructure"));
      expect(t.classification(), scenario.id).toBe("missing-human");
      expect(t.failures.length, scenario.id).toBeGreaterThan(0);
    }
  });
});

describe("evidence and process helpers", () => {
  it("shows the class of a failed row and its subchecks in the report, without changing its status", () => {
    const report = buildReport({
      candidate: "c",
      browsers: {
        chrome: {
          results: {
            [ID.frames]: {
              status: "failed",
              classification: "infrastructure",
              subchecks: [{ name: "x", status: "not-run" }],
            },
          },
        },
      },
    });
    const row = report.browsers.chrome.rows.find((item) => item.row === "W15");
    expect(row).toMatchObject({ status: STATUS.FAIL, classes: ["infrastructure"] });
    expect(report.browsers.chrome.subchecks[ID.frames]).toHaveLength(1);
    expect(report.overall).not.toBe(STATUS.PASS);
  });
  it("never replaces a FAIL answer with a PASS", () => {
    expect(mayAnswer({ status: "FAIL" }, "PASS")).toBe(false);
    expect(mayAnswer({ status: "PASS" }, "FAIL")).toBe(true);
    expect(mayAnswer(undefined, "PASS")).toBe(true);
  });
  it("waits for a killed process to end, and says so when it does not", () => {
    let looks = 0;
    expect(waitGone(() => ++looks < 4, { sleep: () => {} })).toBe(true);
    expect(waitGone(() => true, { timeoutMs: 2000, sleep: () => {} })).toBe(false);
  });
});
