// SPDX-License-Identifier: GPL-3.0-or-later
// A native port and API that the tests drive by hand. Synthetic only.
import type { NativeApi, NativePort } from "../../src/lib/transport";

class Listeners<L extends (...args: never[]) => void> {
  readonly set = new Set<L>();
  addListener = (listener: L): void => {
    this.set.add(listener);
  };
  removeListener = (listener: L): void => {
    this.set.delete(listener);
  };
}

export type Request = { protocol: number; requestId: string; action: string; payload: object };

export class FakePort implements NativePort {
  readonly sent: Request[] = [];
  disconnects = 0;
  onMessage = new Listeners<(message: unknown) => void>();
  onDisconnect = new Listeners<() => void>();
  /** Called for each posted request, after the caller has returned to the event loop. */
  answer: (request: Request, port: FakePort) => void = () => {};

  postMessage(message: unknown): void {
    this.sent.push(message as Request);
    queueMicrotask(() => this.answer(message as Request, this));
  }
  disconnect(): void {
    this.disconnects += 1;
  }
  emit(message: unknown): void {
    for (const listener of [...this.onMessage.set]) listener(message);
  }
  drop(): void {
    for (const listener of [...this.onDisconnect.set]) listener();
  }
  get listeners(): number {
    return this.onMessage.set.size + this.onDisconnect.set.size;
  }
}

export class FakeApi implements NativeApi {
  port = new FakePort();
  hosts: string[] = [];
  error: string | undefined;
  send: (message: Request) => Promise<unknown> = () => new Promise(() => {});

  connectNative(host: string): NativePort {
    this.hosts.push(host);
    return this.port;
  }
  sendNativeMessage(host: string, message: unknown): Promise<unknown> {
    this.hosts.push(host);
    return this.send(message as Request);
  }
  lastError(): string | undefined {
    return this.error;
  }
}

export const VERSION = {
  applicationVersion: "0.1.0",
  supportedProtocolVersions: [1],
  capabilities: ["getVersion", "getCapabilities"],
  platform: "windows-x64",
};
export const CAPABILITIES = {
  digestAlgorithms: ["SHA-256"],
  signatureAlgorithms: ["RSA_PKCS1_V1_5"],
  keyProviders: [],
  maxMessageBytes: 262_144,
};

export const ok = (request: Request, result: unknown) => ({
  protocol: 1,
  requestId: request.requestId,
  success: true,
  result,
});
export const refused = (request: Request, code: string, extra: object = {}) => ({
  protocol: 1,
  requestId: request.requestId,
  success: false,
  error: { code, message: "host text that must never be forwarded", retryable: false, ...extra },
});
export const resultFor = (request: Request) => (request.action === "getVersion" ? VERSION : CAPABILITIES);
