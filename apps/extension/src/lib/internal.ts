// SPDX-License-Identifier: GPL-3.0-or-later
// The only internal boundary of this stage: the diagnostic popup asks the service worker. The sender is what
// the browser says it is; the message selects one of two fixed operations and carries nothing else.

import { type Failure, failure } from "./errors";

export type InternalOperation = "diagnose" | "capabilities";

export interface Sender {
  id?: string | undefined;
  url?: string | undefined;
  origin?: string | undefined;
  frameId?: number | undefined;
}

export interface Own {
  id: string;
  popupUrl: string;
  /** The page that manages sites (plan P3 §5: the only one that may ask for trust and approval requests). */
  optionsUrl?: string;
  /** The extension's own origin, `chrome-extension://<id>`. */
  origin?: string;
}

/** What the options page may ask. The origin is always text that the worker checks again; nothing else is carried. */
export type Management = { type: "host" } | { type: "list" } | { type: "check" | "approve" | "revoke"; origin: string };

const MAX_ORIGIN_TEXT = 512;

/**
 * A request of the options page, or null. Accepted only from the extension's own options page, in its top frame, with
 * the browser's own sender fields (plan P3 §5): a content script, another extension, a page or any other extension page
 * is ignored without an answer. The message carries a type and, for three of them, one text; any other member rejects it.
 */
export function managementOperation(message: unknown, sender: Sender, own: Own): Management | null {
  if (own.optionsUrl === undefined || own.origin === undefined) return null;
  if (sender.id !== own.id || sender.origin !== own.origin || sender.url !== own.optionsUrl) return null;
  if (sender.frameId !== 0) return null;
  if (typeof message !== "object" || message === null || Array.isArray(message)) return null;
  const keys = Object.keys(message).sort().join();
  const { type, origin } = message as { type?: unknown; origin?: unknown };
  if (type === "host" || type === "list") return keys === "type" ? { type } : null;
  if (type === "check" || type === "approve" || type === "revoke") {
    if (keys !== "origin,type" || typeof origin !== "string" || origin.length > MAX_ORIGIN_TEXT) return null;
    return { type, origin };
  }
  return null;
}

export function internalOperation(message: unknown, sender: Sender, own: Own): InternalOperation | null {
  if (sender.id !== own.id || sender.url !== own.popupUrl) return null;
  if (sender.frameId !== undefined && sender.frameId !== 0) return null;
  if (typeof message !== "object" || message === null || Object.keys(message).join() !== "type") return null;
  const { type } = message as { type: unknown };
  return type === "diagnose" || type === "capabilities" ? type : null;
}

/** Callers that may share one exchange of one operation, the first included. Further callers are refused. */
export const MAX_CALLERS = 4;

/**
 * Bounded sharing of a PARAMETERLESS diagnostic exchange (plan P3 §4, maintainer decision of P3-D1
 * remediation): callers of the same operation arriving while it runs share its outcome. Each operation owns
 * its own state, nothing settled is reused, and nothing is queued or retried. Beyond MAX_CALLERS the call
 * is refused (null). Never use it for an operation with parameters, consent or a signature.
 *
 * This bounds the callers and the exchanges the extension starts for one operation. It does not bound host
 * processes: see Outstanding in transport.ts for the one-shot call that outlives its deadline.
 */
export function coalesce<T>(run: () => Promise<T>, limit = MAX_CALLERS): () => Promise<T> | null {
  let running: Promise<T> | null = null;
  let callers = 0;
  return () => {
    if (running) {
      if (callers >= limit) return null;
      callers += 1;
      return running;
    }
    callers = 1;
    running = new Promise<T>((resolve) => resolve(run())).finally(() => {
      running = null;
      callers = 0;
    });
    return running;
  };
}

/** Replies to one caller exactly once: with the outcome, a refusal, or a fixed error if the exchange throws. */
export function serve<T>(start: () => Promise<T> | null, reply: (value: T | Failure) => void): void {
  let replied = false;
  const once = (value: T | Failure): void => {
    if (replied) return;
    replied = true;
    try {
      reply(value);
    } catch {
      // The caller (the popup) is gone and there is nobody left to inform; nothing else depends on the reply.
    }
  };
  const pending = start();
  if (pending === null) {
    once(failure("RATE_LIMITED"));
    return;
  }
  pending.then(once, () => once(failure("INTERNAL_ERROR")));
}
