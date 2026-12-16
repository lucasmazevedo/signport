// SPDX-License-Identifier: GPL-3.0-or-later
// Canonical native fixtures as browser scenarios (plan P3 §7, review B-01), and the applicability matrix.
//
// The fixtures are read from packages/protocol/fixtures/v1/native and the Desktop golden responses, applied
// exactly as the Node tests apply them (the same JSON Patch), and replayed by the synthetic host through the
// two approved diagnostic paths only: a one-shot getVersion and the port (getVersion, then getCapabilities).
// No fixture is repaired: the host changes nothing but a top-level request id equal to the fixture id.
// What each scenario must show in the popup is derived from the canonical schemas, not from the extension.
//
// Nothing here runs a browser. A scenario list is a plan until the authorized run executes it.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import * as validators from "../generated/validators.js";
import { adapt, CAPABILITIES, FIXTURE_ID, VERSION } from "../host/host.mjs";

const root = fileURLToPath(new URL("../../../../", import.meta.url));
const NATIVE = "packages/protocol/fixtures/v1/native/";
const GOLDEN = "apps/desktop/tests/golden/responses.jsonl";
/** Stands for the id of the request the host receives, in the expectations only. A valid UUID. */
export const REQUEST_ID = "01936f3c-0000-7000-8000-0000000000ee";
export const EMPTY = ["application", "protocol", "platform", "algorithms", "providers"];

const readJson = (path) => JSON.parse(readFileSync(root + path, "utf8"));
const sha256 = (path) =>
  createHash("sha256")
    .update(readFileSync(root + path))
    .digest("hex");

export function applyPatch(document, operations) {
  let out = structuredClone(document);
  for (const { op, path, value } of operations) {
    const tokens = path
      .split("/")
      .slice(1)
      .map((token) => token.replaceAll("~1", "/").replaceAll("~0", "~"));
    const last = tokens.pop();
    if (last === undefined) {
      out = structuredClone(value);
      continue;
    }
    let parent = out;
    for (const token of tokens) parent = parent[token];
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

/** The fixture cases of one file as {id, data, valid}, patches applied. */
function cases(file) {
  const suite = readJson(NATIVE + file);
  return [
    ...suite.valid.map((entry, i) => ({ id: `${file}#valid[${i}] ${entry.name}`, data: entry.data, valid: true })),
    ...suite.invalid.map((entry, i) => ({
      id: `${file}#invalid[${i}] ${entry.name}`,
      data: entry.patch ? applyPatch(suite.valid[entry.base].data, entry.patch) : entry.data,
      valid: false,
    })),
  ];
}

const defaultResponse = (action) => ({
  protocol: 1,
  requestId: REQUEST_ID,
  success: true,
  result: action === "getVersion" ? VERSION : CAPABILITIES,
});
const adapted = (step, action) => (step === "default" ? defaultResponse(action) : adapt(step, REQUEST_ID));

/** What the popup must show for a response to one operation: a failure code, or the result. */
function outcome(response, operation) {
  // `source` is what the popup must show: "host" only for an error of a valid, correlated host response.
  if (!validators.validateResponse(response)) return { code: "INVALID_MESSAGE", source: "extension" };
  if (response.requestId !== REQUEST_ID) return { code: "INVALID_MESSAGE", source: "extension" };
  if (!response.success) {
    const { code, supportedProtocolVersions } = response.error;
    return { code, host: code === "VERSION_UNSUPPORTED" ? supportedProtocolVersions : undefined, source: "host" };
  }
  const valid =
    operation === "getVersion" ? validators.validateGetVersionResult : validators.validateGetCapabilitiesResult;
  return valid(response.result) ? { result: response.result } : { code: "INVALID_MESSAGE", source: "extension" };
}

const failureText = ({ code, host }) =>
  host ? `^${code}: .* Extension: 1\\. Host: ${host.join(", ") || "none"}\\.$` : `^${code}:`;

/** Walks the popup the way the extension is specified to, over resolved responses. */
export function simulate(processes) {
  const trace = [];
  const first = outcome(adapted(processes[0][0], "getVersion"), "getVersion");
  trace.push(["getVersion"]);
  if (first.code || !first.result.supportedProtocolVersions.includes(1)) {
    const failed = first.code
      ? first
      : { code: "VERSION_UNSUPPORTED", host: first.result.supportedProtocolVersions, source: "extension" };
    return {
      texts: {
        status: "^Not available$",
        error: failureText(failed),
        source: `^${failed.source}$`,
        ...Object.fromEntries(EMPTY.map((id) => [id, "^—$"])),
      },
      trace,
      empty: EMPTY,
    };
  }
  const shown = {
    status: "^Connected$",
    application: `^${escapeText(first.result.applicationVersion)}$`,
    platform: `^${escapeText(first.result.platform)}$`,
  };
  const port = [["getVersion"]];
  trace.push(port[0]);
  const version = outcome(adapted(processes[1][0], "getVersion"), "getVersion");
  const needsCapability = !version.code && version.result.supportedProtocolVersions.includes(1);
  let failed = version.code
    ? version
    : needsCapability
      ? null
      : { code: "VERSION_UNSUPPORTED", host: version.result.supportedProtocolVersions, source: "extension" };
  if (!failed && !version.result.capabilities.includes("getCapabilities"))
    failed = { code: "DRIVER_UNAVAILABLE", source: "extension" };
  if (!failed) {
    port[0].push("getCapabilities");
    const capabilities = outcome(adapted(processes[1][1], "getCapabilities"), "getCapabilities");
    if (capabilities.code) failed = capabilities;
    else {
      const { digestAlgorithms, signatureAlgorithms, keyProviders } = capabilities.result;
      return {
        texts: {
          ...shown,
          protocol: "^1$",
          algorithms: `^${escapeText([...digestAlgorithms, ...signatureAlgorithms].join(", "))}$`,
          providers: `^${escapeText(keyProviders.join(", ") || "none")}$`,
          error: "^—$",
          source: "^—$",
        },
        trace,
        empty: [],
      };
    }
  }
  return {
    texts: {
      ...shown,
      error: failureText(failed),
      source: `^${failed.source}$`,
      protocol: "^—$",
      algorithms: "^—$",
      providers: "^—$",
    },
    trace,
    empty: ["protocol", "algorithms", "providers"],
  };
}
const escapeText = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const POSITIONS = {
  // One-shot sendNativeMessage: the answer to the first getVersion. A success continues to the port.
  oneshot: (r) => [[r], [r, "default"]],
  // The first getVersion on the port, after a plain one-shot success.
  "port-getVersion": (r) => [["default"], [r, "default"]],
  // The getCapabilities on the port, after plain successes.
  "port-getCapabilities": (r) => [["default"], ["default", r]],
};

function scenario(source, id, response, position) {
  const processes = POSITIONS[position](response === "default" ? "default" : response);
  const wire = processes.map((steps) =>
    steps.map((step) => (step === "default" ? { default: true } : { respond: step })),
  );
  const expected = simulate(processes);
  return {
    id: `${id} @ ${position}`,
    source,
    position,
    processes: wire,
    texts: expected.texts,
    empty: expected.empty,
    trace: expected.trace,
  };
}

/** [scenarios, matrix rows]. The matrix lists every fixture case of every source, used or excluded, with its reason. */
export function buildScenarios() {
  const scenarios = [];
  const matrix = [];
  const use = (source, entry, positions, why) => {
    for (const position of positions) scenarios.push(scenario(source, entry.id, entry.data, position));
    matrix.push({ source, case: entry.id, d1: "applicable", paths: positions, expected: why });
  };
  const skip = (source, entry, reason) => matrix.push({ source, case: entry.id, d1: "excluded", paths: [], reason });

  for (const entry of cases("response.cases.json")) {
    use(
      "response.cases.json",
      entry,
      Object.keys(POSITIONS),
      entry.valid ? "envelope valid: the result or code is read by position" : "INVALID_MESSAGE, no data shown",
    );
  }
  for (const entry of cases("result-get-version.cases.json")) {
    const response = { protocol: 1, requestId: FIXTURE_ID, success: true, result: entry.data };
    use(
      "result-get-version.cases.json",
      { ...entry, data: response },
      ["oneshot", "port-getVersion"],
      entry.valid
        ? "valid getVersion result; the port refuses it (no getCapabilities capability)"
        : "INVALID_MESSAGE, no data shown",
    );
  }
  for (const entry of cases("result-get-capabilities.cases.json")) {
    const response = { protocol: 1, requestId: FIXTURE_ID, success: true, result: entry.data };
    use(
      "result-get-capabilities.cases.json",
      { ...entry, data: response },
      ["port-getCapabilities"],
      entry.valid ? "valid getCapabilities result shown" : "INVALID_MESSAGE, no data shown",
    );
  }
  for (const entry of cases("request.cases.json")) {
    skip(
      "request.cases.json",
      entry,
      "request: produced by the extension; every request the browser sends is validated by the synthetic host and traced, and the Node suite covers these cases",
    );
  }
  for (const file of ["result-list-certificates", "result-read-certificate", "result-sign-hash"]) {
    for (const entry of cases(`${file}.cases.json`))
      skip(`${file}.cases.json`, entry, "result of an operation D1 does not send (later stage)");
  }
  const golden = readFileSync(root + GOLDEN, "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  golden.forEach(({ name, response }, i) => {
    const entry = { id: `responses.jsonl#${i + 1} ${name}`, data: response };
    if (name === "listCertificates" || name === "readCertificate" || name === "signHash") {
      skip("responses.jsonl", entry, "response to an operation D1 does not send (later stage)");
    } else if (name === "getVersion") use("responses.jsonl", entry, ["oneshot", "port-getVersion"], "plain success");
    else if (name === "getCapabilities") use("responses.jsonl", entry, ["port-getCapabilities"], "plain success");
    else use("responses.jsonl", entry, Object.keys(POSITIONS), "error envelope read by position");
  });
  return { scenarios, matrix };
}

/** Counts of the fixtures read, for the report. Node-validated and browser-planned are separate numbers. */
export function counts({ scenarios, matrix }) {
  const bySource = {};
  for (const row of matrix) {
    bySource[row.source] ??= { cases: 0, applicable: 0, excluded: 0 };
    bySource[row.source].cases += 1;
    bySource[row.source][row.d1] += 1;
  }
  return { scenarios: scenarios.length, cases: matrix.length, bySource };
}

/** SHA-256 of the fixture sources, recorded with the run so it is known which fixtures were replayed. */
export function fixtureDigests() {
  const files = [
    GOLDEN,
    ...[
      "request",
      "response",
      "result-get-version",
      "result-get-capabilities",
      "result-list-certificates",
      "result-read-certificate",
      "result-sign-hash",
    ].map((name) => `${NATIVE}${name}.cases.json`),
  ];
  return Object.fromEntries(files.map((file) => [file, sha256(file)]));
}
