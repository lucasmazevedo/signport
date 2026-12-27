// SPDX-License-Identifier: GPL-3.0-or-later
// Native transport (SPEC §8.3, plan P3 §4). Every request is settled exactly once: by its response, by a
// disconnection or by its deadline. Nothing is retried and nothing outlives the worker.

import {
  REMOVE_TRUST_TIMEOUT_MS,
  REQUEST_TIMEOUT_MS,
  SELECT_TIMEOUT_MS,
  SIGN_TIMEOUT_MS,
  TRUST_PROTOCOL_VERSIONS,
} from "./config";
import { browserErrorCode, failure } from "./errors";
import {
  buildRequest,
  buildRequest2,
  type Capabilities2Result,
  interpret,
  interpret2,
  type NativeRequest2,
  type Operation,
  type Outcome,
  type RemoveTrustResult,
  type Results,
  type SelectionPurpose,
  selectVersion,
  type TrustAction,
  type TrustStatusResult,
} from "./protocol";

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

  /** The caller gave up (the page is gone): whatever is pending ends now and the port closes, so the host cancels. */
  abort(): void {
    this.pending?.settle({ failed: "NATIVE_DISCONNECTED" });
    this.close();
  }

  close(reason = "NATIVE_DISCONNECTED"): void {
    if (this.closed !== null) return;
    this.closed = reason;
    this.port.onMessage.removeListener(this.onMessage);
    this.port.onDisconnect.removeListener(this.onDisconnect);
    this.port.disconnect();
  }

  async request<K extends Operation>(operation: K, requestId: string): Promise<Outcome<Results[K]>> {
    const request = buildRequest(operation, requestId);
    return this.exchange(request, (message) => interpret(operation, request.requestId, message));
  }

  /**
   * One request and its one answer on this port. `read` is the only reading of the answer. The deadline is per
   * message: the removal of trust waits for a person and so gets a longer one than the diagnostics (plan P3 §4).
   */
  async exchange<T>(
    request: object,
    read: (message: unknown) => Outcome<T>,
    timeoutMs: number = this.timeoutMs,
  ): Promise<Outcome<T>> {
    if (this.closed !== null) return failure(this.closed);
    const event = await new Promise<{ message: unknown } | { failed: string }>((resolve) => {
      const settle = (result: { message: unknown } | { failed: string }): void => {
        if (!this.pending) return;
        this.pending = null;
        clearTimeout(timer);
        resolve(result);
      };
      const timer = setTimeout(() => settle({ failed: "TIMEOUT" }), timeoutMs);
      this.pending = { settle };
      try {
        this.port.postMessage(request);
      } catch {
        settle({ failed: "NATIVE_DISCONNECTED" });
      }
    });
    const outcome: Outcome<T> = "failed" in event ? failure(event.failed) : read(event.message);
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

// ---- Trust actions (protocol 2): one port per operation, negotiated on that port ---------------------------------

/** A well-formed identifier that is only used to check a payload before a port is opened; it is never sent. */
const PROBE_ID = "00000000-0000-4000-8000-000000000000";

/**
 * Negotiates protocol 2 on a fresh port (plan P3 §4, §6.5) and sends one trust action. The order is fixed: the
 * protocol 1 getVersion, the highest protocol both sides implement, getCapabilities of protocol 2, and only an
 * action that the host lists and this client implements is sent. A host that speaks protocol 1 only answers
 * DRIVER_UNAVAILABLE: the action is never emulated. Nothing is retried.
 */
async function negotiatedExchange<T>(
  given: TransportOptions,
  action: TrustAction | "selectCertificate" | "signHash",
  payload: Record<string, string>,
  actionTimeoutMs: number,
  signal?: AbortSignal,
  purpose: SelectionPurpose = "identify",
): Promise<Outcome<T>> {
  const { api, host, requestId, timeoutMs } = options(given);
  // A payload that the schema would refuse never opens a port: nothing is sent for it, and no host process starts.
  try {
    buildRequest2(action, PROBE_ID, payload);
  } catch {
    return failure("INVALID_MESSAGE");
  }
  if (signal?.aborted) return failure("NATIVE_DISCONNECTED");
  let session: Session;
  try {
    session = new Session(api, api.connectNative(host), timeoutMs);
  } catch {
    return failure("NATIVE_DISCONNECTED");
  }
  const abort = (): void => session.abort();
  signal?.addEventListener("abort", abort, { once: true });
  try {
    const version = await session.request("getVersion", requestId());
    if (!version.ok) return version;
    const selected = selectVersion(version.value.supportedProtocolVersions, TRUST_PROTOCOL_VERSIONS);
    if (!selected.ok) return selected;
    if (selected.value < 2) return failure("DRIVER_UNAVAILABLE");
    const listed = buildRequest2("getCapabilities", requestId());
    const capabilities = await session.exchange<Capabilities2Result>(listed, (message) =>
      interpret2("getCapabilities", listed.requestId, message, TRUST_PROTOCOL_VERSIONS),
    );
    if (!capabilities.ok) return capabilities;
    if (!capabilities.value.capabilities.includes(action)) return failure("DRIVER_UNAVAILABLE");
    const request: NativeRequest2 = buildRequest2(action, requestId(), payload);
    return await session.exchange<T>(
      request,
      (message) => interpret2(action, request.requestId, message, TRUST_PROTOCOL_VERSIONS, purpose),
      actionTimeoutMs,
    );
  } catch {
    return failure("INTERNAL_ERROR");
  } finally {
    signal?.removeEventListener("abort", abort);
    session.close();
  }
}

/** Whether the host trusts this issuer, and with which instance. Reads nothing else and changes nothing. */
export function getTrustStatus(given: TransportOptions, issuer: string): Promise<Outcome<TrustStatusResult>> {
  return negotiatedExchange<TrustStatusResult>(given, "getTrustStatus", { issuer }, options(given).timeoutMs);
}

/** Asks the host to remove one installation. The host shows its own window; this waits for the person. */
export function removeTrust(
  given: TransportOptions,
  issuer: string,
  instanceId: string,
): Promise<Outcome<RemoveTrustResult>> {
  return negotiatedExchange<RemoveTrustResult>(given, "removeTrust", { issuer, instanceId }, REMOVE_TRUST_TIMEOUT_MS);
}

/**
 * Asks the host to show its selection window (ADR-0021, ADR-0022) and waits for the person. `origin` is the one the
 * browser reported for the page; the authorization is forwarded unchanged and never read here. Aborting closes the
 * port, which cancels the window.
 */
export function selectCertificate(
  given: TransportOptions,
  origin: string,
  authorization: string | undefined,
  signal: AbortSignal,
): Promise<Outcome<object>> {
  const purpose: SelectionPurpose = authorization === undefined ? "identify" : "select-signing-certificate";
  const payload: Record<string, string> =
    authorization === undefined ? { origin, purpose } : { origin, purpose, authorization };
  return negotiatedExchange<object>(given, "selectCertificate", payload, SELECT_TIMEOUT_MS, signal, purpose);
}

/** What a page presents for one signature: the Hub's authorization and the fields the host checks against it. */
export interface SignInputs {
  attemptId: string;
  signedAttributesDigestB64: string;
  digestAlgorithm: string;
  signatureAlgorithm: string;
  certificateSha256: string;
  authorization: string;
}

/**
 * Asks the host to sign one authorized digest (ADR-0023). The host verifies the authorization, shows the consent and
 * consumes it; nothing here decides or reads it. `origin` is the browser's. Aborting closes the port, which cancels.
 * A failure after the request was sent leaves the result unknown: nothing is sent again.
 */
export function signHash(
  given: TransportOptions,
  origin: string,
  inputs: SignInputs,
  signal: AbortSignal,
): Promise<Outcome<object>> {
  return negotiatedExchange<object>(given, "signHash", { origin, ...inputs }, SIGN_TIMEOUT_MS, signal);
}
