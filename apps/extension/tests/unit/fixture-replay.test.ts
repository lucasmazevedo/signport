// SPDX-License-Identifier: GPL-3.0-or-later
// NODE-level coverage of the browser fixture scenarios (review B-01). Every scenario the browser runner would
// replay is driven here through the real transport code with a fake native API, and compared with the
// expectation derived from the canonical schemas. This is NOT browser coverage: no browser is involved.
import { describe, expect, it } from "vitest";
import { runDiagnostics } from "../../src/lib/popup";
import { diagnose, readCapabilities } from "../../src/lib/transport";
import { buildScenarios, counts, EMPTY, fixtureDigests, simulate } from "../browser/fixtures.mjs";
import { adapt, CAPABILITIES, VERSION } from "../host/host.mjs";
import { FakeApi, type Request } from "./fake";

type Step = { default: true } | { respond: unknown };
const plan = buildScenarios();

function answerFor(step: Step | undefined, request: Request): unknown {
  if (!step || "default" in step) {
    const result = request.action === "getVersion" ? VERSION : CAPABILITIES;
    return { protocol: 1, requestId: request.requestId, success: true, result };
  }
  return adapt(step.respond, request.requestId);
}

/** The real popup flow (runDiagnostics) over the real transport, with a fake native API. */
async function drive(processes: Step[][]) {
  const api = new FakeApi();
  const traces: string[][] = [];
  const oneshot: string[] = [];
  traces.push(oneshot);
  api.send = async (message) => {
    oneshot.push(message.action);
    return answerFor(processes[0]?.[0], message);
  };
  let index = 0;
  const port: string[] = [];
  api.port.answer = (message, p) => {
    if (!traces.includes(port)) traces.push(port);
    port.push(message.action);
    p.emit(answerFor(processes[1]?.[index++], message));
  };
  const transport = { api, host: "org.signport.extensiontest" };
  const shown: Record<string, string> = Object.fromEntries(EMPTY.concat(["error", "source"]).map((id) => [id, "—"]));
  const sent: string[] = [];
  await runDiagnostics(
    async (message) => {
      sent.push(message.type);
      return message.type === "diagnose" ? diagnose(transport) : readCapabilities(transport);
    },
    (id, text) => {
      shown[id] = text;
    },
  );
  return { shown, traces, sent };
}

describe("fixture scenarios of the browser runner, driven in Node", () => {
  it("plans the counted fixtures", () => {
    const { bySource, scenarios } = counts(plan);
    expect(bySource["response.cases.json"]).toEqual({ cases: 12, applicable: 12, excluded: 0 });
    expect(bySource["result-get-version.cases.json"]).toEqual({ cases: 7, applicable: 7, excluded: 0 });
    expect(bySource["result-get-capabilities.cases.json"]).toEqual({ cases: 3, applicable: 3, excluded: 0 });
    expect(bySource["responses.jsonl"]).toEqual({ cases: 9, applicable: 6, excluded: 3 });
    expect(scenarios).toBeGreaterThan(60);
  });
  it("excludes by reason, every excluded case has one", () => {
    for (const row of plan.matrix) if (row.d1 === "excluded") expect(row.reason).toMatch(/\S/);
    expect(
      plan.matrix
        .filter((row) => row.d1 === "excluded")
        .every((row) => /^(request|result-(list|read|sign)|responses)/.test(row.source)),
    ).toBe(true);
  });
  it("records a digest for every fixture source", () => {
    expect(Object.keys(fixtureDigests())).toHaveLength(8);
  });
  it.each(plan.scenarios.map((scenario) => [scenario.id, scenario] as const))("%s", async (_id, scenario) => {
    const driven = await drive(scenario.processes as unknown as Step[][]);
    // Everything the popup shows, including the source of a failure, against the canonical-schema oracle.
    for (const [id, pattern] of Object.entries(scenario.texts)) {
      expect(driven.shown[id], `#${id}`).toMatch(new RegExp(pattern as string));
    }
    // A failed diagnose ends the run; fields that must stay empty did.
    for (const id of scenario.empty) expect(driven.shown[id]).toBe("—");
    if ((scenario.texts.status as string) === "^Not available$") expect(driven.sent).toEqual(["diagnose"]);
    // No retry, no other operation, and the sequence of the specified flow.
    expect(driven.traces).toEqual(scenario.trace);
    expect(
      simulate(
        scenario.processes.map((steps: unknown[]) =>
          steps.map((step) => ("default" in (step as object) ? "default" : (step as { respond: unknown }).respond)),
        ),
      ).trace,
    ).toEqual(scenario.trace);
  });
});
