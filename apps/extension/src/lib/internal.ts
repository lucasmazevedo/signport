// SPDX-License-Identifier: GPL-3.0-or-later
// The only internal boundary of this stage: the diagnostic popup asks the service worker. The sender is what
// the browser says it is; the message selects one of two fixed operations and carries nothing else.

export type InternalOperation = "diagnose" | "capabilities";

export interface Sender {
  id?: string | undefined;
  url?: string | undefined;
  frameId?: number | undefined;
}

export interface Own {
  id: string;
  popupUrl: string;
}

export function internalOperation(message: unknown, sender: Sender, own: Own): InternalOperation | null {
  if (sender.id !== own.id || sender.url !== own.popupUrl) return null;
  if (sender.frameId !== undefined && sender.frameId !== 0) return null;
  if (typeof message !== "object" || message === null || Object.keys(message).join() !== "type") return null;
  const { type } = message as { type: unknown };
  return type === "diagnose" || type === "capabilities" ? type : null;
}

/**
 * At most one native exchange per operation: callers arriving while it runs share its outcome. So at most two
 * host processes exist at a time, with no queue and no retry.
 */
export function coalesce<T>(run: () => Promise<T>): () => Promise<T> {
  let running: Promise<T> | null = null;
  return () => {
    running ??= run().finally(() => {
      running = null;
    });
    return running;
  };
}
