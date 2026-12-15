// SPDX-License-Identifier: GPL-3.0-or-later
// Fixed messages for the codes of packages/protocol/errors/registry.json and for the local results of the
// popup-to-worker channel. Browser and host text never leaves this module's callers (plan P3 §4).
//
// The `Failure` below is an extension-local diagnostic result. It is NOT a Native Messaging `NativeError`
// (it has no `retryable`) and the channel it travels on is not one of the registry's declared surfaces
// (native, hub, engine). Two of its codes are therefore local uses: RATE_LIMITED (a local refusal; the registry
// declares it only for hub and engine, and the native schema excludes it) and INTERNAL_ERROR when `source` is
// "extension" (the registry lists the host as its native origin). `source` tells them apart from the same code
// sent by the host. Nothing here may be forwarded to a page bridge without the contract decision of P3-D2.

export const ERROR_MESSAGES = {
  HOST_MISSING: "The SignPort host is not installed or not registered for this browser.",
  ORIGIN_DENIED: "The SignPort host does not allow this extension.",
  NATIVE_DISCONNECTED: "The connection to the SignPort host was closed.",
  INVALID_MESSAGE: "The SignPort host sent a response that is not valid.",
  VERSION_UNSUPPORTED: "The SignPort host and this extension have no protocol version in common.",
  DRIVER_UNAVAILABLE: "The SignPort host does not offer this operation.",
  TIMEOUT: "The SignPort host did not answer in time.",
  // Also the fixed answer for an unexpected failure inside the extension: no raw error text is ever shown.
  INTERNAL_ERROR: "The request failed with an internal error.",
  // Local refusal only: an excess diagnostic caller, or a call while an earlier native call is unresolved.
  RATE_LIMITED: "A diagnostic request is still in progress. Try again later.",
} as const;

export type ErrorCode = keyof typeof ERROR_MESSAGES;

export function isKnownCode(code: unknown): code is ErrorCode {
  return typeof code === "string" && Object.hasOwn(ERROR_MESSAGES, code);
}

/**
 * Where a failure came from, decided by this extension at the point it is created: "host" only for an error that
 * a native response delivered AND that passed the response schema and the request correlation; "extension" for
 * everything else (browser API failures, local timeouts, rejected responses, internal exceptions, refusals).
 * A `source` that a response or a message carries is never read.
 */
export type FailureSource = "host" | "extension";

export interface Failure {
  ok: false;
  code: string;
  message: string;
  source: FailureSource;
  /** Only with VERSION_UNSUPPORTED: both lists, so the incompatibility can be diagnosed (SPEC §8.4). */
  versions?: { client: readonly number[]; host: readonly number[] };
}

/** A code of the registry that this client does not list keeps its code and gets a fixed, generic text. */
export function failure(code: string, versions?: Failure["versions"], source: FailureSource = "extension"): Failure {
  const message = isKnownCode(code) ? ERROR_MESSAGES[code] : "The SignPort host refused the request.";
  return versions ? { ok: false, code, message, source, versions } : { ok: false, code, message, source };
}

/**
 * Chrome's error strings are not a contract: two are recognized exactly, anything else, a new wording
 * included, is a disconnection.
 */
export function browserErrorCode(text: string | undefined): ErrorCode {
  if (text === "Specified native messaging host not found.") return "HOST_MISSING";
  if (text === "Access to the specified native messaging host is forbidden.") return "ORIGIN_DENIED";
  return "NATIVE_DISCONNECTED";
}
