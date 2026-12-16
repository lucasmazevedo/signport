// SPDX-License-Identifier: GPL-3.0-or-later
// Synthetic native messaging host, org.signport.extensiontest (plan P3 §7, D1). Test only and never shipped:
// it answers canonical fixtures and touches no certificate, key, trust store, Hub, Engine or network.
//
// Behaviour comes from a scenario file (JSON), read once at start:
//   { "processes": [ [step, ...], ... ] }     one list of steps per host process, in the order they start
// A step answers one request: { "default": true [, "requestId": id] [, "versions": [n]] } the plain fixture
// result; { "respond": value } a fixture replayed as it is, except that a top-level requestId equal to the
// fixture id takes the id of the request (and null stays null); { "silent": true } no answer;
// { "exit": true } ends the process. Beyond its list a process answers with the plain fixture result.
//
// Every request is appended to the trace (JSONL) named by the third argument: process ordinal, action and
// request id only. Nothing else is recorded and nothing is ever logged: the only diagnostics are fixed
// strings on stderr, never any part of what was received.
import { appendFileSync, closeSync, openSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { validateRequest } from "../generated/validators.js";

export const FIXTURE_ID = "01936f3c-0000-7000-8000-00000000000b";
export const VERSION = {
  applicationVersion: "0.0.0-synthetic",
  supportedProtocolVersions: [1],
  capabilities: ["getVersion", "getCapabilities"],
  platform: "windows-x64",
};
export const CAPABILITIES = {
  digestAlgorithms: ["SHA-256"],
  signatureAlgorithms: ["RSA_PKCS1_V1_5"],
  keyProviders: [],
  maxMessageBytes: 262_144,
};
export const LIMIT = 262_144;
/** The operations of D1. Anything else, signing included, is refused and never performed. */
const SUPPORTED = new Set(["getVersion", "getCapabilities"]);
/** Canonical error responses (the Desktop golden responses "unknownAction" and "unparsable"). */
const UNKNOWN_ACTION = { code: "INVALID_MESSAGE", message: "The message is not valid.", retryable: false };

export const STDERR = Object.freeze({
  oversized: "synthetic host: frame over the limit\n",
  truncated: "synthetic host: incomplete frame\n",
});

export function frame(message) {
  const body = Buffer.from(JSON.stringify(message), "utf8");
  const header = Buffer.alloc(4);
  header.writeUInt32LE(body.length);
  return Buffer.concat([header, body]);
}

const failure = (requestId, error) => ({ protocol: 1, requestId, success: false, error });

/** The fixture response with the id of the request where it carried the fixture id. Nothing else is changed. */
export function adapt(response, requestId) {
  if (response && typeof response === "object" && !Array.isArray(response) && response.requestId === FIXTURE_ID) {
    return { ...response, requestId };
  }
  return response;
}

/**
 * What to write for one request: a Buffer, an empty Buffer for silence, or null to end the process.
 * `step` is the scenario step for this request, or undefined for the plain answer.
 */
export function answer(step, request) {
  if (!validateRequest(request)) return frame(failure(null, UNKNOWN_ACTION));
  const { requestId, action } = request;
  if (!SUPPORTED.has(action)) return frame(failure(requestId, UNKNOWN_ACTION));
  const result = action === "getVersion" ? VERSION : CAPABILITIES;
  if (step?.exit) return null;
  if (step?.silent) return Buffer.alloc(0);
  if (step && "respond" in step) return frame(adapt(step.respond, requestId));
  const versions = step?.versions ? { supportedProtocolVersions: step.versions } : {};
  const body = action === "getVersion" ? { ...result, ...versions } : result;
  return frame({ protocol: 1, requestId: step?.requestId ?? requestId, success: true, result: body });
}

/** Parses one frame body. Anything that is not a JSON value is `undefined`; the payload is never reported. */
export function parse(body) {
  try {
    return JSON.parse(body.toString("utf8"));
  } catch {
    return undefined;
  }
}

/** The ordinal of this process: the first `process-N` marker that can be created exclusively. */
function ordinal(stateDirectory) {
  for (let n = 1; n < 1000; n += 1) {
    try {
      closeSync(openSync(join(stateDirectory, `process-${n}`), "wx", 0o600));
      return n;
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
    }
  }
  throw new Error("too many processes");
}

function main(scenarioFile, traceFile) {
  const scenario = scenarioFile ? JSON.parse(readFileSync(scenarioFile, "utf8")) : { processes: [] };
  const process_ = scenarioFile && traceFile ? ordinal(join(traceFile, "..")) : 1;
  const steps = scenario.processes?.[process_ - 1] ?? [];
  let handled = 0;
  let buffered = Buffer.alloc(0);
  process.stdin.on("data", (chunk) => {
    buffered = Buffer.concat([buffered, chunk]);
    while (buffered.length >= 4) {
      const length = buffered.readUInt32LE(0);
      if (length > LIMIT) {
        process.stderr.write(STDERR.oversized);
        process.exit(1);
      }
      if (buffered.length < 4 + length) return;
      const request = parse(buffered.subarray(4, 4 + length));
      buffered = buffered.subarray(4 + length);
      if (traceFile && request && typeof request === "object") {
        const { action, requestId } = request;
        const line = { process: process_, action: typeof action === "string" ? action.slice(0, 40) : null };
        line.requestId = typeof requestId === "string" ? requestId.slice(0, 40) : null;
        // Bounded synthetic metadata only: the action and requestId (each cut to 40 characters) and whether the
        // request passed the canonical request schema. No payload, and never a raw invalid request, is recorded.
        line.valid = validateRequest(request) === true;
        appendFileSync(traceFile, `${JSON.stringify(line)}\n`);
      }
      const reply = answer(steps[handled], request);
      handled += 1;
      if (reply === null) process.exit(0);
      process.stdout.write(reply);
    }
  });
  process.stdin.on("end", () => {
    if (buffered.length > 0) {
      process.stderr.write(STDERR.truncated);
      process.exit(1);
    }
    process.exit(0);
  });
}

// The registered wrapper passes this flag, so importing the module in a test starts nothing.
if (process.argv[2] === "--serve") main(process.argv[3], process.argv[4]);
