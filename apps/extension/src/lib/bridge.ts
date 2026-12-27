// SPDX-License-Identifier: GPL-3.0-or-later
// The worker side of the page bridge (plan P3 §5, ADR-0021, ADR-0022). The page is untrusted, also on an approved
// origin. The origin, tab and frame come from the browser; the page chooses an operation and, for a signing selection,
// presents the Hub's authorization, which is forwarded unchanged and never read, stored or logged here. Every bound
// refuses at once: nothing is queued or retried. All state is in memory and dies with the worker.

import { validateBridgeRequest } from "../generated/validators.js";
import { MAX_BRIDGE_REQUESTS, MAX_ORIGIN_REQUESTS, SELECT_COOLDOWN_MS } from "./config";
import { failure } from "./errors";
import type { Outcome, VersionResult } from "./protocol";
import { tooLarge } from "./protocol";
import type { SignInputs } from "./transport";

const PAGE_MESSAGES = {
  HOST_MISSING: "O SignPort Desktop não está disponível neste computador.",
  VERSION_UNSUPPORTED: "A versão desta página não é compatível com a extensão.",
  ORIGIN_DENIED: "Este site não está autorizado a usar o SignPort.",
  INSTANCE_UNTRUSTED: "O SignPort Desktop não reconhece este site.",
  INVALID_MESSAGE: "A solicitação não é válida.",
  AUTHORIZATION_INVALID: "A autorização não é válida.",
  AUTHORIZATION_EXPIRED: "A autorização expirou.",
  AUTHORIZATION_REVOKED: "A autorização foi revogada.",
  REPLAY: "A autorização já foi usada.",
  AUTHORIZATION_CONSUME_FAILED: "Não foi possível confirmar a autorização.",
  CONSENT_DECLINED: "A solicitação não foi aprovada.",
  CERT_NOT_FOUND: "Nenhum certificado disponível.",
  TOKEN_REMOVED: "O dispositivo do certificado foi removido.",
  PIN_CANCELLED: "A digitação do PIN foi cancelada.",
  PIN_BLOCKED: "O PIN está bloqueado.",
  DRIVER_UNAVAILABLE: "Esta operação não está disponível.",
  UNSUPPORTED_ALGORITHM: "O algoritmo não é suportado.",
  NATIVE_DISCONNECTED: "A conexão com o SignPort Desktop foi interrompida.",
  TIMEOUT: "O SignPort Desktop não respondeu a tempo.",
  RATE_LIMITED: "Há uma solicitação em andamento. Aguarde e tente de novo.",
  INTERNAL_ERROR: "Ocorreu um erro inesperado.",
} as const;

export type BridgeCode = keyof typeof PAGE_MESSAGES;

const PAGE_OPERATIONS = new Set(["detect", "selectCertificate", "signHash"]);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

/** The fields of `runtime.MessageSender` that are used. All of them are the browser's, none is the page's. */
export interface PageSender {
  id?: string | undefined;
  origin?: string | undefined;
  url?: string | undefined;
  frameId?: number | undefined;
  tab?: { id?: number | undefined } | undefined;
  documentLifecycle?: string | undefined;
}

export interface BridgeDeps {
  extensionId: string;
  extensionVersion: string;
  approved(origin: string): Promise<boolean>;
  /** The shared diagnostic of the host; null when too many callers already wait for it. */
  host(): Promise<Outcome<VersionResult>> | null;
  select(origin: string, authorization: string | undefined, signal: AbortSignal): Promise<Outcome<object>>;
  sign(origin: string, inputs: SignInputs, signal: AbortSignal): Promise<Outcome<object>>;
  now(): number;
}

export interface BridgeResponse {
  channel: "signport";
  version: 1;
  direction: "response";
  requestId: string;
  operation?: string;
  success: boolean;
  result?: object;
  error?: { code: BridgeCode; message: string; retryable: boolean; supportedVersions?: number[] };
}

/** The page of a request, or null: our own content script, in the top frame of a live tab, on the sender's origin. */
export function pageOf(sender: PageSender, extensionId: string): { origin: string; tab: number } | null {
  if (sender.id !== extensionId || sender.frameId !== 0) return null;
  if (sender.documentLifecycle !== undefined && sender.documentLifecycle !== "active") return null;
  const tab = sender.tab?.id;
  const { origin, url } = sender;
  if (tab === undefined || origin === undefined || url === undefined) return null;
  try {
    // A sandboxed or opaque document reports "null" or another origin than its URL: neither is a page of this origin.
    return new URL(url).origin === origin && new URL(origin).origin === origin ? { origin, tab } : null;
  } catch {
    return null;
  }
}

export function refusalFor(requestId: string, code: BridgeCode, operation?: string): BridgeResponse {
  const error: NonNullable<BridgeResponse["error"]> = {
    code,
    message: PAGE_MESSAGES[code],
    retryable: code === "RATE_LIMITED",
  };
  if (code === "VERSION_UNSUPPORTED") error.supportedVersions = [1];
  const response: BridgeResponse = {
    channel: "signport",
    version: 1,
    direction: "response",
    requestId,
    success: false,
    error,
  };
  if (operation !== undefined) response.operation = operation;
  return response;
}

function success(requestId: string, operation: string, result: object): BridgeResponse {
  return { channel: "signport", version: 1, direction: "response", requestId, operation, success: true, result };
}

/** What a page may learn of a failure. A host without a common protocol is told apart from no host by nothing. */
function pageCode(code: string): BridgeCode {
  if (code === "VERSION_UNSUPPORTED") return "HOST_MISSING";
  return Object.hasOwn(PAGE_MESSAGES, code) ? (code as BridgeCode) : "INTERNAL_ERROR";
}

/** One request being served, so that the worker can end it: a revoked site, or a person who just said no. */
interface Running {
  origin: string;
  controller: AbortController;
  /** A signature already asked of the host: the authorization may be spent, so only the site or the page ends it. */
  signing?: boolean;
  ended?: "ORIGIN_DENIED" | "RATE_LIMITED";
}

export class Bridge {
  private readonly running = new Set<Running>();
  /** One native window, selection or signature, at a time per origin and tab. */
  private readonly asking = new Set<string>();
  /** Per origin, over all tabs: when the next window may be asked for. */
  private readonly quietUntil = new Map<string, number>();

  constructor(private readonly deps: BridgeDeps) {}

  /** Ends everything served for an origin that is no longer approved: the port closes and the host cancels. */
  close(origin: string): void {
    this.end(origin, "ORIGIN_DENIED");
  }

  private end(origin: string, reason: NonNullable<Running["ended"]>, except?: Running): void {
    for (const entry of this.running) {
      if (entry === except || entry.origin !== origin) continue;
      if (reason === "RATE_LIMITED" && entry.signing) continue;
      entry.ended = reason;
      entry.controller.abort();
    }
  }

  /** The one answer to one posted message, or null when it gets none (not ours, or the page is gone). */
  async handle(message: unknown, sender: PageSender, gone: AbortSignal): Promise<BridgeResponse | null> {
    const page = pageOf(sender, this.deps.extensionId);
    if (page === null || typeof message !== "object" || message === null) return null;
    const { channel, direction, requestId, version, operation } = message as Record<string, unknown>;
    if (channel !== "signport" || direction !== "request") return null;
    if (typeof requestId !== "string" || !UUID.test(requestId)) return null;
    // Size first: an oversized value never reaches the schema validator.
    if (tooLarge(message)) return refusalFor(requestId, "INVALID_MESSAGE");
    if (version !== 1) return refusalFor(requestId, "VERSION_UNSUPPORTED");
    const named = typeof operation === "string" && PAGE_OPERATIONS.has(operation) ? operation : undefined;
    if (!validateBridgeRequest(message) || named === undefined) {
      return refusalFor(requestId, "INVALID_MESSAGE", named);
    }
    const sameOrigin = [...this.running].filter((entry) => entry.origin === page.origin).length;
    if (this.running.size >= MAX_BRIDGE_REQUESTS || sameOrigin >= MAX_ORIGIN_REQUESTS) {
      return refusalFor(requestId, "RATE_LIMITED", named);
    }
    // Taken before anything is awaited, so that a revocation from here on ends this request.
    const entry: Running = { origin: page.origin, controller: new AbortController() };
    this.running.add(entry);
    try {
      if (!(await this.deps.approved(page.origin))) return refusalFor(requestId, "ORIGIN_DENIED", named);
      if (entry.ended !== undefined) return refusalFor(requestId, entry.ended, named);
      if (named === "detect") return await this.detect(requestId);
      if (named === "signHash") {
        const { payload } = message as { payload: SignInputs };
        const sign = async (signal: AbortSignal): Promise<Outcome<object>> => {
          entry.signing = true;
          const outcome = await this.deps.sign(page.origin, payload, signal);
          if (!outcome.ok) return outcome;
          // The host is trusted to answer what was asked; a result for anything else is not handed to the page.
          const signed = outcome.value as Partial<SignInputs>;
          return signed.attemptId === payload.attemptId &&
            signed.certificateSha256 === payload.certificateSha256 &&
            signed.signatureAlgorithm === payload.signatureAlgorithm
            ? outcome
            : failure("INVALID_MESSAGE");
        };
        return await this.ask(requestId, named, page, sign, gone, entry);
      }
      const { payload } = message as { payload: { authorization?: string } };
      const select = (signal: AbortSignal) => this.deps.select(page.origin, payload.authorization, signal);
      return await this.ask(requestId, "selectCertificate", page, select, gone, entry);
    } catch {
      return refusalFor(requestId, "INTERNAL_ERROR", named);
    } finally {
      this.running.delete(entry);
    }
  }

  private async detect(requestId: string): Promise<BridgeResponse> {
    const pending = this.deps.host();
    if (pending === null) return refusalFor(requestId, "RATE_LIMITED", "detect");
    const outcome = await pending;
    if (!outcome.ok && outcome.code === "RATE_LIMITED") return refusalFor(requestId, "RATE_LIMITED", "detect");
    const extensionVersion = this.deps.extensionVersion;
    if (!outcome.ok) return success(requestId, "detect", { extensionVersion, host: { available: false } });
    const protocolVersion = Math.max(...outcome.value.supportedProtocolVersions.filter((v) => v === 1 || v === 2));
    const { applicationVersion } = outcome.value;
    return success(requestId, "detect", {
      extensionVersion,
      host: { available: true, applicationVersion, protocolVersion },
    });
  }

  /** One operation in which a person answers a native window, with the same bounds for every such operation. */
  private async ask(
    requestId: string,
    operation: "selectCertificate" | "signHash",
    page: { origin: string; tab: number },
    work: (signal: AbortSignal) => Promise<Outcome<object>>,
    gone: AbortSignal,
    entry: Running,
  ): Promise<BridgeResponse | null> {
    if (gone.aborted) return null;
    const key = `${page.tab} ${page.origin}`;
    // Checked and taken without an await in between, so two calls cannot both pass.
    if (this.asking.has(key) || this.deps.now() < (this.quietUntil.get(page.origin) ?? 0)) {
      return refusalFor(requestId, "RATE_LIMITED", operation);
    }
    this.asking.add(key);
    const leave = (): void => entry.controller.abort();
    gone.addEventListener("abort", leave, { once: true });
    try {
      const outcome = await work(entry.controller.signal);
      // Ended by the worker: whatever the host answered is not delivered, and it starts no cooldown of its own.
      if (entry.ended !== undefined) return gone.aborted ? null : refusalFor(requestId, entry.ended, operation);
      const refused = !outcome.ok && ["CONSENT_DECLINED", "PIN_CANCELLED", "TIMEOUT"].includes(outcome.code);
      if (gone.aborted || refused) this.quietUntil.set(page.origin, this.deps.now() + SELECT_COOLDOWN_MS);
      // A window queued behind the one just refused must not appear at once.
      if (refused) this.end(page.origin, "RATE_LIMITED", entry);
      if (gone.aborted) return null;
      if (!outcome.ok) return refusalFor(requestId, pageCode(outcome.code), operation);
      // The site may have been removed while the window was open: then nothing is delivered.
      if (!(await this.deps.approved(page.origin))) return refusalFor(requestId, "ORIGIN_DENIED", operation);
      if (entry.ended !== undefined) return refusalFor(requestId, entry.ended, operation);
      return gone.aborted ? null : success(requestId, operation, outcome.value);
    } finally {
      gone.removeEventListener("abort", leave);
      this.asking.delete(key);
    }
  }
}
