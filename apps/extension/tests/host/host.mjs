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
// Protocol 2 (P3-D3 campaign): a scenario may add "dual": true (getVersion lists [1, 2]) and "trust": { issuer:
// instanceId } (the issuers this synthetic host "trusts"). Steps of the two trust actions additionally take
// { "status": "trusted" | "untrusted" } (getTrustStatus answers that, whatever the registry says),
// { "remove": "confirmed" | "declined" | "changed" } (removeTrust: the person confirms, declines, or the registry
// was changed by someone else in the meantime), { "error": CODE } (a canonical failure), and
// { "capabilities": [...] } (what getCapabilities of protocol 2 lists). The registry is synthetic data in the state
// directory (`trust.json`), shared by the processes of one scenario; it is never a real trust store.
//
// Every request is appended to the trace (JSONL) named by the third argument: process ordinal, action, protocol 2 marker, the schema verdict, the issuer of a protocol 2 trust action (synthetic) and
// request id only. Nothing else is recorded and nothing is ever logged: the only diagnostics are fixed
// strings on stderr, never any part of what was received.
import { appendFileSync, closeSync, openSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { validateRequest, validateRequest2 } from "../generated/validators.js";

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
export const VERSION_DUAL = { ...VERSION, supportedProtocolVersions: [1, 2] };
export const CAPABILITIES_2 = { ...CAPABILITIES, capabilities: ["getCapabilities", "getTrustStatus", "removeTrust"] };
/** The synthetic failures of protocol 2: code, message and retryable exactly as the Desktop golden answers carry them. */
const FAILURES_2 = {
  INSTANCE_UNTRUSTED: ["The installation is not trusted on this computer.", false],
  CONSENT_DECLINED: ["The removal was not approved.", false],
  INTERNAL_ERROR: ["An internal error occurred.", false],
  INVALID_MESSAGE: ["The message is not valid.", false],
  AUTHORIZATION_INVALID: ["The authorization is not valid.", false],
  AUTHORIZATION_EXPIRED: ["The authorization has expired.", false],
  ORIGIN_DENIED: ["The origin is not allowed.", false],
  CERT_NOT_FOUND: ["No certificate is available.", false],
};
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
export function answer(step, request, world = { dual: false, trust: {} }) {
  if (world.dual && request && typeof request === "object" && request.protocol === 2)
    return answer2(step, request, world);
  if (!validateRequest(request)) return frame(failure(null, UNKNOWN_ACTION));
  const { requestId, action } = request;
  if (!SUPPORTED.has(action)) return frame(failure(requestId, UNKNOWN_ACTION));
  const result = action === "getVersion" ? (world.dual ? VERSION_DUAL : VERSION) : CAPABILITIES;
  if (step?.exit) return null;
  if (step?.silent) return Buffer.alloc(0);
  if (step && "respond" in step) return frame(adapt(step.respond, requestId));
  const versions = step?.versions ? { supportedProtocolVersions: step.versions } : {};
  const body = action === "getVersion" ? { ...result, ...versions } : result;
  return frame({ protocol: 1, requestId: step?.requestId ?? requestId, success: true, result: body });
}

const failure2 = (requestId, code) => ({
  protocol: 2,
  requestId,
  success: false,
  error: { code, message: FAILURES_2[code][0], retryable: FAILURES_2[code][1] },
});

/**
 * Protocol 2 (getCapabilities, getTrustStatus, removeTrust). `world` is the synthetic registry of this scenario:
 * { dual, trust: { issuer: instanceId }, changed: boolean }. A host that is not dual never reaches this: it answers a
 * protocol 2 request exactly as the host of D1 did (the canonical unparsable response). `changed` is set when removeTrust altered it, and the
 * caller persists it. Nothing here touches a real trust store, certificate or key.
 */
export function answer2(step, request, world) {
  if (!validateRequest2(request)) return frame(failure2(null, "INVALID_MESSAGE"));
  const { requestId, action, payload } = request;
  // The synthetic host serves these three and nothing else: certificates and signing are valid actions of the
  // contract, and are refused here, never performed (not even as a canned success).
  if (!["getCapabilities", "getTrustStatus", "removeTrust", "selectCertificate"].includes(action)) {
    return frame(failure2(requestId, "INVALID_MESSAGE"));
  }
  if (step?.exit) return null;
  if (step?.silent) return Buffer.alloc(0);
  if (step && "respond" in step) return frame(adapt(step.respond, requestId));
  const replyId = step?.requestId ?? requestId;
  if (step?.error) return frame(failure2(replyId, step.error));
  const ok = (result) => frame({ protocol: 2, requestId: replyId, success: true, result });
  if (action === "getCapabilities") {
    return ok(step?.capabilities ? { ...CAPABILITIES_2, capabilities: step.capabilities } : CAPABILITIES_2);
  }
  if (action === "selectCertificate") {
    // Listed only when a scenario says so (step.capabilities): the dual-host golden, a host without the selection service, does not list it.
    // The scripted outcome of the person at the window. Trust is by issuer, as the Desktop requires origin == issuer.
    // Declined, expired and the rest are `error` steps, above. Nothing here is a certificate, a key or a PIN.
    if (world.trust[payload.origin] === undefined) return frame(failure2(replyId, "INSTANCE_UNTRUSTED"));
    return ok(payload.purpose === "identify" ? IDENTIFY_RESULT : SIGNING_RESULT);
  }
  const held = world.trust[payload.issuer];
  if (action === "getTrustStatus") {
    const trusted = step?.status ? step.status === "trusted" : held !== undefined;
    return ok(
      trusted
        ? { trusted: true, instanceId: held ?? Object.values(world.trust)[0] ?? ID_FALLBACK }
        : { trusted: false },
    );
  }
  // removeTrust: only the instance the host pinned for this issuer, and only with the person's confirmation.
  if (step?.remove === "changed") {
    delete world.trust[payload.issuer];
    world.changed = true;
    return frame(failure2(replyId, "INSTANCE_UNTRUSTED"));
  }
  if (held === undefined || held !== payload.instanceId) return frame(failure2(replyId, "INSTANCE_UNTRUSTED"));
  if (step?.remove === "declined") return frame(failure2(replyId, "CONSENT_DECLINED"));
  delete world.trust[payload.issuer];
  world.changed = true;
  return ok({ removed: true });
}
export const IDENTIFY_RESULT = {
  selectionId: "01936f3c-0000-7000-8000-0000000000bb",
  keyAlgorithm: "RSA",
  expiresOn: "2099-01-01",
  label: "CERTIFICADO SINTÉTICO",
};
/** A DER sequence holding the number 1: well formed for the schema, deliberately not a certificate. */
export const SIGNING_RESULT = {
  selectionId: "01936f3c-0000-7000-8000-0000000000cc",
  certificateDerB64: "MAMCAQE=",
  chainDerB64: [],
};
const ID_FALLBACK = "01936f3c-0000-7000-8000-0000000000aa";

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
  // The synthetic registry of protocol 2: the scenario's initial state, or what an earlier process of this scenario
  // left in the state directory.
  const registryFile = traceFile ? join(traceFile, "..", "trust.json") : null;
  const world = { dual: scenario.dual === true, trust: { ...(scenario.trust ?? {}) }, changed: false };
  if (registryFile) {
    try {
      world.trust = JSON.parse(readFileSync(registryFile, "utf8"));
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
  }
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
        if (request.protocol === 2) line.protocol = 2;
        line.valid = (request.protocol === 2 ? validateRequest2(request) : validateRequest(request)) === true;
        if (line.valid && request.protocol === 2 && typeof request.payload?.issuer === "string") {
          line.issuer = request.payload.issuer.slice(0, 120);
        }
        appendFileSync(traceFile, `${JSON.stringify(line)}\n`);
      }
      const reply = answer(steps[handled], request, world);
      handled += 1;
      if (world.changed && registryFile) {
        writeFileSync(registryFile, JSON.stringify(world.trust));
        world.changed = false;
      }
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
