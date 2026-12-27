// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

// The page side of the bridge (envelope version 1) for `detect` and the signing selection (ADR-0022). The page posts
// to its own exact origin and listens only while one request is pending. Nothing here is logged or stored.

import { closed, type DetectRequest, readBridgeReply } from "@/signatures/extension-detect";

export type SelectRequest = {
  channel: "signport";
  version: 1;
  direction: "request";
  requestId: string;
  operation: "selectCertificate";
  payload: { authorization: string };
};

export type SignInputs = {
  attemptId: string;
  signedAttributesDigestB64: string;
  digestAlgorithm: string;
  signatureAlgorithm: string;
  certificateSha256: string;
  authorization: string;
};

export type SignRequest = {
  channel: "signport";
  version: 1;
  direction: "request";
  requestId: string;
  operation: "signHash";
  payload: SignInputs;
};

export type RawSignature = { certificateSha256: string; signatureAlgorithm: string; signatureB64: string };

export type SignOutcome =
  | { kind: "signed"; signature: RawSignature }
  | { kind: "refused"; code: string }
  | { kind: "invalid" };

export type SelectionMaterial = { certificateDerB64: string; chainDerB64: string[] };

export type SelectOutcome =
  | { kind: "selected"; material: SelectionMaterial }
  | { kind: "refused"; code: string }
  | { kind: "invalid" };

/** The part of a Window the bridge uses. */
export type BridgeWindow = {
  readonly location: { readonly origin: string };
  readonly top: unknown;
  postMessage(message: unknown, targetOrigin: string): void;
  addEventListener(type: "message", listener: (event: MessageEvent) => void): void;
  removeEventListener(type: "message", listener: (event: MessageEvent) => void): void;
};

/**
 * Only the App, on canonical HTTPS, as the top document, with a Console on another host. The addresses the server
 * reports can only forbid: the target origin is always the one the browser gives.
 */
export function mayUseBridge(target: BridgeWindow, urls: { app: string; console: string }): boolean {
  try {
    const origin = target.location.origin;
    if (target.top !== target || urls.app !== origin) return false;
    const app = new URL(origin);
    const operators = new URL(urls.console);
    return (
      app.protocol === "https:" &&
      app.origin === origin &&
      operators.protocol === "https:" &&
      operators.hostname !== app.hostname
    );
  } catch {
    return false;
  }
}

function answers(data: unknown, requestId: string): boolean {
  if (typeof data !== "object" || data === null) return false;
  const message = data as Record<string, unknown>;
  // The page also receives what it posted: only a response to this very request counts.
  return message.channel === "signport" && message.direction === "response" && message.requestId === requestId;
}

/** Posts one request and resolves with the unread reply to it. The listener lives only until then or the abort. */
export function createWindowBridge(target: BridgeWindow) {
  return (request: DetectRequest | SelectRequest | SignRequest, signal: AbortSignal): Promise<unknown> =>
    new Promise((resolve, reject) => {
      if (signal.aborted) {
        reject(new Error("aborted"));
        return;
      }
      const origin = target.location.origin;
      const stop = () => {
        target.removeEventListener("message", receive);
        signal.removeEventListener("abort", abort);
      };
      const receive = (event: MessageEvent) => {
        if ((event.source as unknown) !== target || event.origin !== origin) return;
        const data: unknown = event.data;
        if (!answers(data, request.requestId)) return;
        stop();
        resolve(data);
      };
      const abort = () => {
        stop();
        reject(new Error("aborted"));
      };
      target.addEventListener("message", receive);
      signal.addEventListener("abort", abort, { once: true });
      try {
        target.postMessage(request, origin);
      } catch (failure) {
        stop();
        reject(failure);
      }
    });
}

const COMPACT_JWS = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const BASE64 = /^M[A-Za-z0-9+/]{3}(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export function createSelectRequest(authorization: unknown): SelectRequest | null {
  if (typeof authorization !== "string" || authorization.length < 16 || authorization.length > 8192) return null;
  if (!COMPACT_JWS.test(authorization)) return null;
  return {
    channel: "signport",
    version: 1,
    direction: "request",
    requestId: crypto.randomUUID(),
    operation: "selectCertificate",
    payload: { authorization },
  };
}

/** Canonical Base64 of one DER SEQUENCE of exactly its declared length, within the Hub's bound. No X.509 parsing. */
function der(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 16384 || !BASE64.test(value)) return false;
  const bytes = atob(value);
  if (btoa(bytes) !== value || bytes.length < 4 || bytes.length > 12288 || bytes.charCodeAt(0) !== 0x30) return false;
  const first = bytes.charCodeAt(1);
  if (first < 128) return bytes.length === 2 + first;
  const count = first - 128;
  if (count < 1 || count > 2 || bytes.length < 2 + count) return false;
  let length = 0;
  for (let index = 0; index < count; index++) length = length * 256 + bytes.charCodeAt(2 + index);
  return length >= 128 && (count === 1 || bytes.charCodeAt(2) !== 0) && bytes.length === 2 + count + length;
}

/** Only the signing result: an identification result, or anything else, is invalid. */
export function readSelectResponse(value: unknown, requestId: string): SelectOutcome {
  const reply = readBridgeReply(value, requestId, "selectCertificate");
  if (reply.kind !== "result") return reply;
  const result = closed(reply.result, ["selectionId", "certificateDerB64", "chainDerB64"]);
  if (!result || typeof result.selectionId !== "string" || !UUID.test(result.selectionId)) return { kind: "invalid" };
  const { certificateDerB64, chainDerB64 } = result;
  if (!der(certificateDerB64) || !Array.isArray(chainDerB64) || chainDerB64.length > 10) return { kind: "invalid" };
  const chain: unknown[] = [...chainDerB64];
  if (!chain.every(der)) return { kind: "invalid" };
  return { kind: "selected", material: { certificateDerB64, chainDerB64: chain } };
}

export function createSignRequest(payload: SignInputs): SignRequest {
  return {
    channel: "signport",
    version: 1,
    direction: "request",
    requestId: crypto.randomUUID(),
    operation: "signHash",
    payload,
  };
}

/** An RSA signature of 2048 to 4096 bits in canonical Base64. */
const SIGNATURE = /^(?:[A-Za-z0-9+/]{4}){85,170}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/** Only the signature of the very attempt, certificate and algorithm that were asked. The bytes stay untrusted. */
export function readSignResponse(value: unknown, requestId: string, asked: SignInputs): SignOutcome {
  const reply = readBridgeReply(value, requestId, "signHash");
  if (reply.kind !== "result") return reply;
  const result = closed(reply.result, ["attemptId", "certificateSha256", "signatureAlgorithm", "signatureB64"]);
  if (!result || result.attemptId !== asked.attemptId) return { kind: "invalid" };
  const { certificateSha256, signatureAlgorithm, signatureB64 } = result;
  if (certificateSha256 !== asked.certificateSha256 || signatureAlgorithm !== asked.signatureAlgorithm) {
    return { kind: "invalid" };
  }
  if (typeof signatureB64 !== "string" || !SIGNATURE.test(signatureB64)) return { kind: "invalid" };
  return { kind: "signed", signature: { certificateSha256, signatureAlgorithm, signatureB64 } };
}
