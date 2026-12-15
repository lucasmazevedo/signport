// SPDX-License-Identifier: GPL-3.0-or-later
// Native transport (SPEC §8.3, plan P3 §4). Every request is settled exactly once: by its response, by a
// disconnection or by its deadline. Nothing is retried and nothing outlives the worker.

import { REQUEST_TIMEOUT_MS } from "./config";
import { browserErrorCode, failure } from "./errors";
import { buildRequest, interpret, type Operation, type Outcome, type Results, selectVersion } from "./protocol";

interface Event<L> {
  addListener(listener: L): void;
  removeListener(listener: L): void;
}

export interface NativePort {
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: Event<(message: unknown) => void>;
  onDisconnect: Event<() => void>;
}

export interface NativeApi {
  connectNative(host: string): NativePort;
  sendNativeMessage(host: string, message: unknown): Promise<unknown>;
  lastError(): string | undefined;
}

/**
 * Whether a one-shot sendNativeMessage call is still unresolved. A deadline settles the CALLER, not the
 * browser call: sendNativeMessage cannot be cancelled and the host process lives as long as the browser keeps
 * it. While `busy`, no further one-shot call is started, so timed-out calls cannot accumulate.
 */
export interface Outstanding {
  busy: boolean;
}

export interface TransportOptions {
  api: NativeApi;
  host: string;
  requestId?: () => string;
  timeoutMs?: number;
  outstanding?: Outstanding;
}

function options(
  given: TransportOptions,
): Required<Omit<TransportOptions, "outstanding">> & Pick<TransportOptions, "outstanding"> {
  return { requestId: () => crypto.randomUUID(), timeoutMs: REQUEST_TIMEOUT_MS, ...given };
}

/** A short diagnostic without negotiation state: one getVersion with sendNativeMessage. */
export async function diagnose(given: TransportOptions): Promise<Outcome<Results["getVersion"]>> {
  const { api, host, requestId, timeoutMs, outstanding } = options(given);
  if (outstanding?.busy) return failure("RATE_LIMITED");
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const request = buildRequest("getVersion", requestId());
    let sent: Promise<unknown>;
    try {
      sent = api.sendNativeMessage(host, request);
    } catch {
      return failure("NATIVE_DISCONNECTED");
    }
    if (outstanding) outstanding.busy = true;
    // Settles when the browser call settles, whatever the deadline did. Both branches are handled here, so a
    // rejection after the deadline is never left unhandled and the outstanding flag is always released.
    const answer: Promise<Outcome<Results["getVersion"]>> = Promise.resolve(sent)
      .then(
        (response) => interpret("getVersion", request.requestId, response),
        (error: unknown) => failure(browserErrorCode(error instanceof Error ? error.message : undefined)),
      )
      .catch(() => failure("INTERNAL_ERROR"))
      .finally(() => {
        if (outstanding) outstanding.busy = false;
      });
    const deadline = new Promise<Outcome<Results["getVersion"]>>((resolve) => {
      timer = setTimeout(() => resolve(failure("TIMEOUT")), timeoutMs);
    });
    const outcome = await Promise.race([answer, deadline]);
    if (!outcome.ok) return outcome;
    const version = selectVersion(outcome.value.supportedProtocolVersions);
    return version.ok ? outcome : version;
  } catch {
    return failure("INTERNAL_ERROR");
  } finally {
    clearTimeout(timer);
  }
}

/** One port, one message in flight. Any unexpected message ends the session. */
class Session {
  private pending: { settle: (event: { message: unknown } | { failed: string }) => void } | null = null;
  private closed: string | null = null;

  constructor(
    private readonly api: NativeApi,
    private readonly port: NativePort,
    private readonly timeoutMs: number,
  ) {
    port.onMessage.addListener(this.onMessage);
    port.onDisconnect.addListener(this.onDisconnect);
  }

  private readonly onMessage = (message: unknown): void => {
    if (this.pending) this.pending.settle({ message });
    else this.close("INVALID_MESSAGE");
  };

  private readonly onDisconnect = (): void => {
    const code = browserErrorCode(this.api.lastError());
    this.pending?.settle({ failed: code });
    this.close(code);
  };

  close(reason = "NATIVE_DISCONNECTED"): void {
    if (this.closed !== null) return;
    this.closed = reason;
    this.port.onMessage.removeListener(this.onMessage);
    this.port.onDisconnect.removeListener(this.onDisconnect);
    this.port.disconnect();
  }

  async request<K extends Operation>(operation: K, requestId: string): Promise<Outcome<Results[K]>> {
    if (this.closed !== null) return failure(this.closed);
    const request = buildRequest(operation, requestId);
    const event = await new Promise<{ message: unknown } | { failed: string }>((resolve) => {
      const settle = (result: { message: unknown } | { failed: string }): void => {
        if (!this.pending) return;
        this.pending = null;
        clearTimeout(timer);
        resolve(result);
      };
      const timer = setTimeout(() => settle({ failed: "TIMEOUT" }), this.timeoutMs);
      this.pending = { settle };
      try {
        this.port.postMessage(request);
      } catch {
        settle({ failed: "NATIVE_DISCONNECTED" });
      }
    });
    const outcome: Outcome<Results[K]> =
      "failed" in event ? failure(event.failed) : interpret(operation, request.requestId, event.message);
    if (!outcome.ok) this.close(outcome.code);
    return outcome;
  }
}

export interface Capabilities {
  applicationVersion: string;
  protocolVersion: number;
  platform: string;
  capabilities: Results["getCapabilities"];
}

/** One port per operation: getVersion, the selected version, the operation, then disconnect. */
export async function readCapabilities(given: TransportOptions): Promise<Outcome<Capabilities>> {
  const { api, host, requestId, timeoutMs } = options(given);
  let session: Session;
  try {
    session = new Session(api, api.connectNative(host), timeoutMs);
  } catch {
    return failure("NATIVE_DISCONNECTED");
  }
  try {
    const version = await session.request("getVersion", requestId());
    if (!version.ok) return version;
    const selected = selectVersion(version.value.supportedProtocolVersions);
    if (!selected.ok) return selected;
    if (!version.value.capabilities.includes("getCapabilities")) return failure("DRIVER_UNAVAILABLE");
    const capabilities = await session.request("getCapabilities", requestId());
    if (!capabilities.ok) return capabilities;
    return {
      ok: true,
      value: {
        applicationVersion: version.value.applicationVersion,
        protocolVersion: selected.value,
        platform: version.value.platform,
        capabilities: capabilities.value,
      },
    };
  } catch {
    return failure("INTERNAL_ERROR");
  } finally {
    session.close();
  }
}
