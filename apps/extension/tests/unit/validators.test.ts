// SPDX-License-Identifier: GPL-3.0-or-later
// Every canonical native fixture and every golden host response through the generated validators.
import { describe, expect, it } from "vitest";
import golden from "../../../desktop/tests/golden/responses.jsonl?raw";
import * as validators from "../generated/validators.js";

interface Operation {
  op: "add" | "remove" | "replace";
  path: string;
  value?: unknown;
}
interface Suite {
  schema: string;
  valid: { name: string; data: unknown }[];
  invalid: { name: string; data?: unknown; base?: number; patch?: Operation[] }[];
}

const suites = import.meta.glob<Suite>("../../../../packages/protocol/fixtures/v1/native/*.cases.json", {
  eager: true,
  import: "default",
});
const BY_SCHEMA: Record<string, (data: unknown) => boolean> = {
  "request.schema.json": validators.validateRequest,
  "response.schema.json": validators.validateResponse,
  GetVersionResult: validators.validateGetVersionResult,
  GetCapabilitiesResult: validators.validateGetCapabilitiesResult,
  ListCertificatesResult: validators.validateListCertificatesResult,
  ReadCertificateResult: validators.validateReadCertificateResult,
  SignHashResult: validators.validateSignHashResult,
};

function patched(document: unknown, operations: Operation[]): unknown {
  let out = structuredClone(document) as Record<string, unknown>;
  for (const { op, path, value } of operations) {
    const tokens = path
      .split("/")
      .slice(1)
      .map((token) => token.replaceAll("~1", "/").replaceAll("~0", "~"));
    const last = tokens.pop();
    if (last === undefined) {
      out = structuredClone(value) as Record<string, unknown>;
      continue;
    }
    let parent = out;
    for (const token of tokens) parent = parent[token] as Record<string, unknown>;
    if (Array.isArray(parent)) {
      const index = last === "-" ? parent.length : Number(last);
      if (op === "add") parent.splice(index, 0, structuredClone(value));
      else if (op === "replace") parent[index] = structuredClone(value);
      else parent.splice(index, 1);
    } else if (op === "remove") delete parent[last];
    else parent[last] = structuredClone(value);
  }
  return out;
}

describe("canonical native fixtures", () => {
  it("covers all seven case files", () => {
    expect(Object.keys(suites)).toHaveLength(7);
  });

  for (const [file, suite] of Object.entries(suites)) {
    const key = suite.schema.split(/\/\$defs\/|\/native\//).pop() as string;
    describe(file.split("/").pop() as string, () => {
      const validate = BY_SCHEMA[key] as (data: unknown) => boolean;
      it.each(suite.valid)("accepts $name", ({ data }) => {
        expect(validate(data)).toBe(true);
      });
      it.each(suite.invalid)("rejects $name", ({ data, base, patch }) => {
        const bad = data !== undefined ? data : patched(suite.valid[base as number]?.data, patch ?? []);
        expect(validate(bad)).toBe(false);
      });
    });
  }
});

describe("golden responses of the Desktop host", () => {
  const lines = golden.trimEnd().split("\n");
  it("has the recorded lines", () => {
    expect(lines).toHaveLength(9);
  });
  it.each(lines.map((line) => JSON.parse(line)))("$name", ({ name, response }) => {
    expect(validators.validateResponse(response)).toBe(true);
    if (name === "getVersion") expect(validators.validateGetVersionResult(response.result)).toBe(true);
    if (name === "getCapabilities") expect(validators.validateGetCapabilitiesResult(response.result)).toBe(true);
  });
});
