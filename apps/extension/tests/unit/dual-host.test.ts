// SPDX-License-Identifier: GPL-3.0-or-later
// Compatibility of the P3-D1 client with a dual-version host (plan P3 §6.5, "existing client, dual-version
// host"). The answers are the exact bytes of the host's golden files (apps/desktop/tests/golden), which the
// Desktop tests reproduce from the host and tools validate against the protocol schemas, so this is the D1
// client reading what the host really sends. Node only: no browser, no real host.
import { describe, expect, it } from "vitest";
import { diagnose, readCapabilities } from "../../src/lib/transport";
import { type GoldenLine, goldenLines } from "../host/golden.mjs";
import { FakeApi, type Request } from "./fake";

type Line = GoldenLine;
const lines = goldenLines;

const single = lines("responses.jsonl");
const dual = lines("responses.protocol-2.jsonl");
const ID = "01936f3c-0000-7000-8000-00000000000b";
const named = (all: Line[], name: string): unknown => {
  const found = all.filter((line) => line.name === name);
  expect(found).toHaveLength(1);
  return found[0]?.response;
};

/** A port whose host answers each request in turn with the given golden responses. */
function host(...answers: unknown[]): { api: FakeApi; sent: Request[] } {
  const api = new FakeApi();
  let index = 0;
  api.port.answer = (_request, port) => port.emit(answers[index++]);
  return { api, sent: api.port.sent };
}

const options = (api: FakeApi) => ({ api, host: "org.signport.extensiontest", requestId: () => ID });

describe("the D1 client against the golden answers of a dual-version host", () => {
  it("negotiates protocol 1 and reads the protocol 1 capabilities, exactly as from a protocol 1 host", async () => {
    const { api, sent } = host(named(dual, "getVersion"), named(single, "getCapabilities"));

    const outcome = await readCapabilities(options(api));

    expect(outcome.ok).toBe(true);
    if (!outcome.ok) return;
    expect(outcome.value.protocolVersion).toBe(1);
    expect(outcome.value.capabilities).toEqual((named(single, "getCapabilities") as Line["response"]).result);
    expect(sent.map((request) => [request.protocol, request.action])).toEqual([
      [1, "getVersion"],
      [1, "getCapabilities"],
    ]);
  });

  it("reads the one-shot diagnostic of a dual-version host as compatible", async () => {
    const api = new FakeApi();
    api.send = async () => named(dual, "getVersion");

    const outcome = await diagnose(options(api));

    expect(outcome.ok).toBe(true);
    if (outcome.ok) expect(outcome.value.supportedProtocolVersions).toEqual([1, 2]);
  });

  it("never accepts a protocol 2 answer: it is an invalid response, not a result", async () => {
    const selection = lines("responses.selection.jsonl");
    expect(selection).toMatchObject([
      {
        name: "selectCertificateUnavailable",
        response: { protocol: 2, success: false, error: { code: "DRIVER_UNAVAILABLE" } },
      },
    ]);
    const second = [...dual, ...selection].filter((line) => line.response.protocol === 2);
    // Guards the loop below: the golden files have exactly these protocol 2 answers, successes and refusals.
    const identifiers = second.map((line) => {
      const response = line.response as Line["response"] & { error?: { code: string } };
      if (!response.success) return `${line.name}:${response.error?.code}`;
      const trusted = (response.result as { trusted?: boolean } | undefined)?.trusted;
      return trusted === undefined ? `${line.name}:ok` : `${line.name}:ok:trusted=${trusted}`;
    });
    expect(identifiers.sort()).toEqual(
      [
        "getCapabilities:ok",
        "getTrustStatus:ok:trusted=true",
        "getTrustStatus:ok:trusted=false",
        "removeTrust:INSTANCE_UNTRUSTED",
        "removeTrust:CONSENT_DECLINED",
        "removeTrust:ok",
        "getTrustStatus:ok:trusted=false",
        "removeTrust:INSTANCE_UNTRUSTED",
        "listCertificates:DRIVER_UNAVAILABLE",
        "signHash:DRIVER_UNAVAILABLE",
        "getVersionInProtocol2:INVALID_MESSAGE",
        "unknownAction:INVALID_MESSAGE",
        "keyInRemoval:INVALID_MESSAGE",
        "selectCertificateUnavailable:DRIVER_UNAVAILABLE",
      ].sort(),
    );
    expect(second.some((line) => line.response.success)).toBe(true);
    expect(second.some((line) => !line.response.success)).toBe(true);
    for (const line of second) {
      const { api } = host(named(dual, "getVersion"), line.response);

      const outcome = await readCapabilities(options(api));

      expect(outcome.ok, line.name).toBe(false);
      if (!outcome.ok) {
        expect(outcome.code, line.name).toBe("INVALID_MESSAGE");
        expect(outcome.source, line.name).toBe("extension");
      }
    }
  });

  it("reports the host's protocol 1 version refusal with both lists", async () => {
    const { api } = host(named(dual, "versionUnsupported"));

    const outcome = await readCapabilities(options(api));

    expect(outcome.ok).toBe(false);
    if (outcome.ok) return;
    expect(outcome.code).toBe("VERSION_UNSUPPORTED");
    expect(outcome.source).toBe("host");
    expect(outcome.versions).toEqual({ client: [1], host: [1, 2] });
  });
});
