// SPDX-License-Identifier: GPL-3.0-or-later
// Codes of packages/protocol/errors/registry.json with fixed messages. Browser and host text never leaves
// this module's callers (plan P3 §4).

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
  // Internal refusal of an excess diagnostic caller, or of a call while an earlier native call is unresolved.
  RATE_LIMITED: "Too many diagnostic requests are in progress. Try again later.",
} as const;

export type ErrorCode = keyof typeof ERROR_MESSAGES;

export function isKnownCode(code: unknown): code is ErrorCode {
  return typeof code === "string" && Object.hasOwn(ERROR_MESSAGES, code);
}

export interface Failure {
  ok: false;
  code: string;
  message: string;
  /** Only with VERSION_UNSUPPORTED: both lists, so the incompatibility can be diagnosed (SPEC §8.4). */
  versions?: { client: readonly number[]; host: readonly number[] };
}

/** A code of the registry that this client does not list keeps its code and gets a fixed, generic text. */
export function failure(code: string, versions?: Failure["versions"]): Failure {
  const message = isKnownCode(code) ? ERROR_MESSAGES[code] : "The SignPort host refused the request.";
  return versions ? { ok: false, code, message, versions } : { ok: false, code, message };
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
