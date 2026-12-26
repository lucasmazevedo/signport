// SPDX-License-Identifier: GPL-3.0-or-later
// The page side of the carrier (plan P3 §5). One request, one port, one answer. The port is closed when the document
// goes away, which is how the worker learns that nobody waits any more.

export interface CarrierPort {
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: { addListener(listener: (message: unknown) => void): void };
  onDisconnect: { addListener(listener: () => void): void };
}

/** The part of a Window that is used. */
export interface CarrierWindow {
  readonly location: { readonly origin: string };
  readonly top: unknown;
  postMessage(message: unknown, targetOrigin: string): void;
  addEventListener(type: "message", listener: (event: MessageEvent) => void): void;
  addEventListener(type: "pagehide", listener: () => void): void;
}

/** Above the worker's own bound on requests: a page that floods opens no more ports than this. */
export const MAX_PORTS = 8;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function carry(page: CarrierWindow, connect: () => CarrierPort): void {
  if (page.top !== page) return;
  /** Each open port, with what tells the page that it will get no other answer. */
  const open = new Map<CarrierPort, () => void>();

  const fail = (requestId: string, operation: unknown, code: string, message: string): void => {
    const known = operation === "detect" || operation === "selectCertificate" || operation === "signHash";
    page.postMessage(
      {
        channel: "signport",
        version: 1,
        direction: "response",
        requestId,
        ...(known ? { operation } : {}),
        success: false,
        error: { code, message, retryable: code === "RATE_LIMITED" },
      },
      page.location.origin,
    );
  };

  page.addEventListener("message", (event) => {
    if ((event.source as unknown) !== page || event.origin !== page.location.origin) return;
    const data = event.data as Record<string, unknown> | null;
    if (typeof data !== "object" || data === null) return;
    const { channel, direction, requestId, operation } = data;
    if (channel !== "signport" || direction !== "request") return;
    if (typeof requestId !== "string" || !UUID.test(requestId)) return;
    if (open.size >= MAX_PORTS) {
      fail(requestId, operation, "RATE_LIMITED", "Há uma solicitação em andamento. Aguarde e tente de novo.");
      return;
    }
    let port: CarrierPort;
    let answered = false;
    const lost = (): void => {
      if (answered) return;
      answered = true;
      fail(requestId, operation, "NATIVE_DISCONNECTED", "A conexão com a extensão foi interrompida.");
    };
    try {
      port = connect();
    } catch {
      // The extension was reloaded or removed and this script is what is left of it.
      lost();
      return;
    }
    open.set(port, lost);
    port.onMessage.addListener((reply) => {
      if (answered) return;
      answered = true;
      open.delete(port);
      page.postMessage(reply, page.location.origin);
      port.disconnect();
    });
    port.onDisconnect.addListener(() => {
      open.delete(port);
      lost();
    });
    try {
      port.postMessage(data);
    } catch {
      // What the browser cannot serialize is not a request.
      answered = true;
      open.delete(port);
      port.disconnect();
      fail(requestId, operation, "INVALID_MESSAGE", "A solicitação não é válida.");
    }
  });

  page.addEventListener("pagehide", () => {
    // Closing a port does not fire its own onDisconnect: a page restored from the back cache is told here.
    for (const [port, lost] of open) {
      port.disconnect();
      lost();
    }
    open.clear();
  });
}
