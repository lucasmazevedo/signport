// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

// The `detect` operation of the page bridge (packages/protocol, bridge envelope version 1), and nothing else. Pure:
// it sends nothing, and it reads every reply as untrusted. A valid reply says that something answered, not that it can
// be trusted.

export type DetectRequest = {
  channel: "signport";
  version: 1;
  direction: "request";
  requestId: string;
  operation: "detect";
  payload: Record<string, never>;
};

/** Carries one request and resolves with whatever came back. It must give up when the signal aborts. */
export type DetectTransport = (request: DetectRequest, signal: AbortSignal) => Promise<unknown>;

export type DetectOutcome =
  | { kind: "available"; extensionVersion: string; applicationVersion: string; protocolVersion: number }
  | { kind: "hostMissing"; extensionVersion: string }
  | { kind: "refused" }
  | { kind: "invalid" };

const CODES = new Set([
  "HOST_MISSING",
  "VERSION_UNSUPPORTED",
  "ORIGIN_DENIED",
  "INSTANCE_UNTRUSTED",
  "INVALID_MESSAGE",
  "AUTHORIZATION_INVALID",
  "AUTHORIZATION_EXPIRED",
  "AUTHORIZATION_REVOKED",
  "REPLAY",
  "AUTHORIZATION_CONSUME_FAILED",
  "CONSENT_DECLINED",
  "CERT_NOT_FOUND",
  "TOKEN_REMOVED",
  "PIN_CANCELLED",
  "PIN_BLOCKED",
  "DRIVER_UNAVAILABLE",
  "UNSUPPORTED_ALGORITHM",
  "NATIVE_DISCONNECTED",
  "TIMEOUT",
  "RATE_LIMITED",
  "INTERNAL_ERROR",
]);

const SEMVER = /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

export function createDetectRequest(): DetectRequest {
  return {
    channel: "signport",
    version: 1,
    direction: "request",
    requestId: crypto.randomUUID(),
    operation: "detect",
    payload: {},
  };
}

/** The object, only if it has every required member and no member outside the two lists. */
export function closed(value: unknown, required: string[], optional: string[] = []): Record<string, unknown> | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const keys = Reflect.ownKeys(value);
  const fits =
    required.every((key) => keys.includes(key)) &&
    keys.every((key) => typeof key === "string" && (required.includes(key) || optional.includes(key)));
  return fits ? (value as Record<string, unknown>) : null;
}

const semver = (value: unknown): value is string =>
  typeof value === "string" && value.length <= 64 && SEMVER.test(value);

const versionNumber = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 1000;

function displayText(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const points = Array.from(value, (character) => character.codePointAt(0) ?? 0);
  return points.length >= 1 && points.length <= 500 && points.every((point) => point > 31 && point !== 127);
}

const INVALID = { kind: "invalid" } as const;

/** A reply whose envelope holds; the result itself is still unread. */
export type BridgeReply = { kind: "result"; result: unknown } | { kind: "refused"; code: string } | { kind: "invalid" };

function readError(value: unknown, operation: unknown): BridgeReply {
  const error = closed(value, ["code", "message", "retryable"], ["supportedVersions"]);
  if (!error || typeof error.code !== "string" || !CODES.has(error.code)) return INVALID;
  if (!displayText(error.message) || typeof error.retryable !== "boolean") return INVALID;
  const unsupported = error.code === "VERSION_UNSUPPORTED";
  const versions = error.supportedVersions;
  if (unsupported !== Object.hasOwn(error, "supportedVersions")) return INVALID;
  if (
    unsupported &&
    !(
      Array.isArray(versions) &&
      versions.length >= 1 &&
      versions.length <= 8 &&
      versions.every(versionNumber) &&
      new Set(versions).size === versions.length
    )
  )
    return INVALID;
  // Only a refusal of the message itself may leave the operation out.
  if (operation === undefined && !unsupported && error.code !== "INVALID_MESSAGE") return INVALID;
  return { kind: "refused", code: error.code };
}

function readResult(value: unknown): DetectOutcome {
  const result = closed(value, ["extensionVersion", "host"]);
  if (!result || !semver(result.extensionVersion)) return INVALID;
  const extensionVersion = result.extensionVersion;
  const host = closed(result.host, ["available"], ["applicationVersion", "protocolVersion"]);
  if (host?.available === false) {
    return closed(host, ["available"]) ? { kind: "hostMissing", extensionVersion } : INVALID;
  }
  if (host?.available !== true || !semver(host.applicationVersion) || !versionNumber(host.protocolVersion)) {
    return INVALID;
  }
  const { applicationVersion, protocolVersion } = host;
  return { kind: "available", extensionVersion, applicationVersion, protocolVersion };
}

export function readBridgeReply(
  value: unknown,
  requestId: string,
  operation: "detect" | "selectCertificate" | "signHash",
): BridgeReply {
  const envelope = closed(
    value,
    ["channel", "version", "direction", "requestId", "success"],
    ["operation", "result", "error"],
  );
  if (envelope?.channel !== "signport" || envelope.version !== 1) return INVALID;
  if (envelope.direction !== "response" || envelope.requestId !== requestId) return INVALID;
  if (Object.hasOwn(envelope, "operation") && envelope.operation !== operation) return INVALID;
  const hasResult = Object.hasOwn(envelope, "result");
  const hasError = Object.hasOwn(envelope, "error");
  if (envelope.success === true && hasResult && !hasError && envelope.operation === operation) {
    return { kind: "result", result: envelope.result };
  }
  if (envelope.success === false && hasError && !hasResult) return readError(envelope.error, envelope.operation);
  return INVALID;
}

export function readDetectResponse(value: unknown, requestId: string): DetectOutcome {
  const reply = readBridgeReply(value, requestId, "detect");
  if (reply.kind === "result") return readResult(reply.result);
  return reply.kind === "refused" ? { kind: "refused" } : INVALID;
}
