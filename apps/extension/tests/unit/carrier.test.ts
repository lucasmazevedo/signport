// SPDX-License-Identifier: GPL-3.0-or-later
// The page side of the bridge, with a window and ports driven by hand.
import { describe, expect, it } from "vitest";
import { type CarrierPort, type CarrierWindow, carry, MAX_PORTS } from "../../src/lib/carrier";

const ORIGIN = "https://app.example";

class Port implements CarrierPort {
  sent: unknown[] = [];
  closed = 0;
  private messages: ((message: unknown) => void)[] = [];
  private drops: (() => void)[] = [];
  onMessage = { addListener: (listener: (message: unknown) => void) => void this.messages.push(listener) };
  onDisconnect = { addListener: (listener: () => void) => void this.drops.push(listener) };
  postMessage(message: unknown): void {
    this.sent.push(message);
  }
  disconnect(): void {
    this.closed += 1;
  }
  emit(message: unknown): void {
    for (const listener of this.messages) listener(message);
  }
  drop(): void {
    for (const listener of this.drops) listener();
  }
}

function page(top = true) {
  const posted: { message: Record<string, unknown>; target: string }[] = [];
  const listeners: Record<string, ((event: MessageEvent) => void)[]> = {};
  const window: CarrierWindow = {
    location: { origin: ORIGIN },
    top: undefined,
    postMessage: (message: unknown, target: string) =>
      void posted.push({ message: message as Record<string, unknown>, target }),
    addEventListener: (type: string, listener: (event: MessageEvent) => void) => {
      const list = listeners[type] ?? [];
      list.push(listener);
      listeners[type] = list;
    },
  };
  (window as { top: unknown }).top = top ? window : {};
  const ports: Port[] = [];
  carry(window, () => {
    const port = new Port();
    ports.push(port);
    return port;
  });
  const send = (data: unknown, more: { source?: unknown; origin?: string } = {}) => {
    for (const listener of listeners.message ?? []) {
      listener({ data, source: window, origin: ORIGIN, ...more } as unknown as MessageEvent);
    }
  };
  const hide = () => {
    for (const listener of listeners.pagehide ?? []) listener({} as MessageEvent);
  };
  return { posted, ports, send, hide, listeners };
}

const request = (n = 1) => ({
  channel: "signport",
  version: 1,
  direction: "request",
  requestId: `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`,
  operation: "detect",
  payload: {},
});

describe("carrier", () => {
  it("does nothing in a frame", () => {
    expect(page(false).listeners).toEqual({});
  });
  it.each<[string, unknown, { source?: unknown; origin?: string }]>([
    ["another window", request(), { source: {} }],
    ["no source", request(), { source: null }],
    ["another origin", request(), { origin: "https://evil.example" }],
    ["another channel", { ...request(), channel: "x" }, {}],
    ["a response", { ...request(), direction: "response" }, {}],
    ["a bad requestId", { ...request(), requestId: "x" }, {}],
    ["null", null, {}],
    ["a string", "signport", {}],
  ])("ignores a message of %s", (_name, data, more) => {
    const world = page();
    world.send(data, more);
    expect(world.ports).toEqual([]);
    expect(world.posted).toEqual([]);
  });
  it("hands a request to its own port and posts one answer to the exact origin", () => {
    const world = page();
    world.send(request());
    const port = world.ports[0] as Port;
    expect(port.sent).toEqual([request()]);
    port.emit({ answer: 1 });
    port.emit({ answer: 2 });
    port.drop();
    expect(world.posted).toEqual([{ message: { answer: 1 }, target: ORIGIN }]);
    expect(port.closed).toBe(1);
  });
  it("tells the page when the worker is gone", () => {
    const world = page();
    world.send(request());
    world.ports[0]?.drop();
    expect(world.posted[0]?.message).toMatchObject({
      success: false,
      operation: "detect",
      error: { code: "NATIVE_DISCONNECTED" },
    });
    expect(world.posted[0]?.target).toBe(ORIGIN);
  });
  it("opens no more than the bound of ports", () => {
    const world = page();
    for (let n = 1; n <= MAX_PORTS + 1; n += 1) world.send(request(n));
    expect(world.ports).toHaveLength(MAX_PORTS);
    expect(world.posted[0]?.message).toMatchObject({ error: { code: "RATE_LIMITED", retryable: true } });
    world.ports[0]?.emit({});
    world.send(request(99));
    expect(world.ports).toHaveLength(MAX_PORTS + 1);
  });
  it("closes every open port when the document goes away", () => {
    const world = page();
    world.send(request(1));
    world.send(request(2));
    world.hide();
    expect(world.ports.map((port) => port.closed)).toEqual([1, 1]);
    // A page that comes back from the back cache is not left waiting.
    expect(world.posted.map((sent) => (sent.message.error as { code: string }).code)).toEqual([
      "NATIVE_DISCONNECTED",
      "NATIVE_DISCONNECTED",
    ]);
  });
});
