// SPDX-License-Identifier: GPL-3.0-or-later
// NODE-level coverage of the browser fixture scenarios (review B-01). Every scenario the browser runner would
// replay is driven here through the real transport code with a fake native API, and compared with the
// expectation derived from the canonical schemas. This is NOT browser coverage: no browser is involved.
import { describe, expect, it } from "vitest";
import { selectVersion } from "../../src/lib/protocol";
import { diagnose, readCapabilities } from "../../src/lib/transport";
import { buildScenarios, counts, fixtureDigests, simulate } from "../browser/fixtures.mjs";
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

/** The popup's flow over the real transport: diagnose, then the port when the diagnostic succeeded. */
async function drive(processes: Step[][]) {
  const api = new FakeApi();
  const traces: string[][] = [];
  const oneshot: string[] = [];
  traces.push(oneshot);
  api.send = async (message) => {
    oneshot.push(message.action);
    return answerFor(processes[0]?.[0], message);
  };
  const first = await diagnose({ api, host: "org.signport.extensiontest" });
  if (!first.ok) return { code: first.code, traces };
  if (!selectVersion(first.value.supportedProtocolVersions).ok) return { code: "VERSION_UNSUPPORTED", traces };
  const port: string[] = [];
  traces.push(port);
  let index = 0;
  api.port.answer = (message, p) => {
    port.push(message.action);
    p.emit(answerFor(processes[1]?.[index++], message));
  };
  const second = await readCapabilities({ api, host: "org.signport.extensiontest" });
  return { code: second.ok ? null : second.code, traces, protocol: second.ok ? second.value.protocolVersion : null };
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
    const error = scenario.texts.error as string;
    if (error === "^—$") {
      expect(driven.code).toBeNull();
      expect(driven.protocol).toBe(1);
    } else {
      const expected = /^\^([A-Z_]+):/.exec(error)?.[1];
      expect(driven.code).toBe(expected);
    }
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
