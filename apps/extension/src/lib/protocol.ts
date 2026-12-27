// SPDX-License-Identifier: GPL-3.0-or-later
// Protocol 1 requests and the only reading of a host response. Nothing in a response is used before the
// envelope, the correlation and the result schema have all passed.

import {
  validateGetCapabilitiesResult,
  validateGetCapabilitiesResult2,
  validateGetTrustStatusResult2,
  validateGetVersionResult,
  validateRemoveTrustResult2,
  validateRequest,
  validateRequest2,
  validateResponse,
  validateResponse2,
  validateSelectCertificateResult2,
  validateSelectSigningCertificateResult2,
  validateSignHashResult2,
} from "../generated/validators.js";
import { CLIENT_PROTOCOL_VERSIONS, MAX_MESSAGE_BYTES } from "./config";
import { type Failure, failure } from "./errors";

/** The closed list of native operations of this stage. */
export type Operation = "getVersion" | "getCapabilities";

export interface VersionResult {
  applicationVersion: string;
  supportedProtocolVersions: number[];
  capabilities: string[];
  platform: string;
}

export interface CapabilitiesResult {
  digestAlgorithms: string[];
  signatureAlgorithms: string[];
  keyProviders: string[];
  maxMessageBytes: number;
}

export interface Results {
  getVersion: VersionResult;
  getCapabilities: CapabilitiesResult;
}

export type Outcome<T> = { ok: true; value: T } | Failure;

export interface NativeRequest {
  protocol: 1;
  requestId: string;
  action: Operation;
  payload: Record<string, never>;
}

const RESULT_VALIDATORS: Record<Operation, (data: unknown) => boolean> = {
  getVersion: validateGetVersionResult,
  getCapabilities: validateGetCapabilitiesResult,
};

export function buildRequest(action: Operation, requestId: string): NativeRequest {
  const request: NativeRequest = { protocol: 1, requestId, action, payload: {} };
  if (!validateRequest(request)) throw new Error("request does not match the protocol schema");
  return request;
}

/**
 * Whether a message delivered by the browser exceeds the protocol limit (SPEC §8.4). What is measured is the
 * UTF-8 length of the message RE-SERIALIZED here with JSON.stringify, not the bytes of the native frame: the
 * browser API hands over a parsed value and exposes no frame length. It is total: a value that cannot be
 * serialized (nesting deep enough to overflow the stack, a cycle, a BigInt) is treated as too large, never
 * thrown. It is a guard that runs before any schema validator (a deeply nested value costs the validators
 * nothing), not a proof of the frame size; the browser enforces its own larger frame limit.
 */
export function tooLarge(response: unknown): boolean {
  let text: string | undefined;
  try {
    text = JSON.stringify(response);
  } catch {
    return true;
  }
  return text === undefined || new TextEncoder().encode(text).length > MAX_MESSAGE_BYTES;
}

export function interpret<K extends Operation>(
  operation: K,
  requestId: string,
  response: unknown,
): Outcome<Results[K]> {
  // The size guard runs first, so an oversized value never reaches a schema validator.
  if (tooLarge(response)) return failure("INVALID_MESSAGE");
  try {
    return readEnvelope(operation, requestId, response);
  } catch {
    // Total over untrusted input: a response that makes validation itself throw is an invalid response.
    return failure("INVALID_MESSAGE");
  }
}

function readEnvelope<K extends Operation>(operation: K, requestId: string, response: unknown): Outcome<Results[K]> {
  if (!validateResponse(response)) return failure("INVALID_MESSAGE");
  const envelope = response as {
    requestId: string | null;
    success: boolean;
    result?: unknown;
    error?: { code: string; supportedProtocolVersions?: number[] };
  };
  // A null requestId means the host could not read a request: it answers no pending one.
  if (envelope.requestId !== requestId) return failure("INVALID_MESSAGE");
  if (!envelope.success) {
    const error = envelope.error as { code: string; supportedProtocolVersions?: number[] };
    if (error.code === "VERSION_UNSUPPORTED") {
      return failure(
        error.code,
        { client: CLIENT_PROTOCOL_VERSIONS, host: error.supportedProtocolVersions ?? [] },
        "host",
      );
    }
    // The only place a failure is attributed to the host: the envelope passed the schema and the correlation.
    return failure(error.code, undefined, "host");
  }
  if (!RESULT_VALIDATORS[operation](envelope.result)) return failure("INVALID_MESSAGE");
  return { ok: true, value: envelope.result as Results[K] };
}

/** The highest version both sides implement (SPEC §8.4). */
export function selectVersion(
  host: readonly number[],
  client: readonly number[] = CLIENT_PROTOCOL_VERSIONS,
): Outcome<number> {
  const common = host.filter((version) => client.includes(version));
  if (common.length === 0) return failure("VERSION_UNSUPPORTED", { client, host });
  return { ok: true, value: Math.max(...common) };
}

// ---- Protocol 2 (P3-D2 contracts): the two trust actions, and nothing else of it ---------------------------------

/** What a host that lists protocol 2 answers to getCapabilities of protocol 2. */
export interface Capabilities2Result extends CapabilitiesResult {
  capabilities: string[];
}

/** The status of one issuer: trusted with the instance id the host pinned, or not trusted. Never keys or a list. */
export type TrustStatusResult = { trusted: false } | { trusted: true; instanceId: string };

export interface RemoveTrustResult {
  removed: true;
}

export type TrustAction = "getTrustStatus" | "removeTrust";

export interface NativeRequest2 {
  protocol: 2;
  requestId: string;
  action: "getCapabilities" | TrustAction | "selectCertificate" | "signHash";
  payload: Record<string, string>;
}

/** Builds a protocol 2 request and refuses one that the canonical schema would not accept (a malformed issuer included). */
export function buildRequest2(
  action: NativeRequest2["action"],
  requestId: string,
  payload: Record<string, string> = {},
): NativeRequest2 {
  const request: NativeRequest2 = { protocol: 2, requestId, action, payload };
  if (!validateRequest2(request)) throw new Error("request does not match the protocol 2 schema");
  return request;
}

const RESULT_VALIDATORS_2: Record<NativeRequest2["action"], (data: unknown) => boolean> = {
  getCapabilities: validateGetCapabilitiesResult2,
  getTrustStatus: validateGetTrustStatusResult2,
  removeTrust: validateRemoveTrustResult2,
  // Two closed shapes with disjoint members: which one is read follows what was asked, never what was answered.
  selectCertificate: validateSelectCertificateResult2,
  signHash: validateSignHashResult2,
};

/** What a selection is for. An authorization is present exactly in a signing selection (ADR-0022). */
export type SelectionPurpose = "identify" | "select-signing-certificate";

interface Envelope2 {
  requestId: string | null;
  success: boolean;
  result?: unknown;
  error?: { code: string; supportedProtocolVersions?: number[] };
}

/**
 * The only reading of a protocol 2 answer. A host that cannot serve protocol 2 answers a protocol 2 request with the
 * protocol 1 failure VERSION_UNSUPPORTED (plan P3 §6.5): that, and only that, is read from a protocol 1 envelope.
 */
export function interpret2<T>(
  action: NativeRequest2["action"],
  requestId: string,
  response: unknown,
  client: readonly number[],
  purpose: SelectionPurpose = "identify",
): Outcome<T> {
  const validResult =
    action === "selectCertificate" && purpose === "select-signing-certificate"
      ? validateSelectSigningCertificateResult2
      : RESULT_VALIDATORS_2[action];
  if (tooLarge(response)) return failure("INVALID_MESSAGE");
  try {
    if (!validateResponse2(response)) {
      if (validateResponse(response)) {
        const refusal = response as Envelope2;
        if (refusal.requestId === requestId && !refusal.success && refusal.error?.code === "VERSION_UNSUPPORTED") {
          return failure(
            "VERSION_UNSUPPORTED",
            { client, host: refusal.error.supportedProtocolVersions ?? [] },
            "host",
          );
        }
      }
      return failure("INVALID_MESSAGE");
    }
    const envelope = response as Envelope2;
    if (envelope.requestId !== requestId) return failure("INVALID_MESSAGE");
    if (!envelope.success) return failure((envelope.error as { code: string }).code, undefined, "host");
    if (!validResult(envelope.result)) return failure("INVALID_MESSAGE");
    return { ok: true, value: envelope.result as T };
  } catch {
    return failure("INVALID_MESSAGE");
  }
}
