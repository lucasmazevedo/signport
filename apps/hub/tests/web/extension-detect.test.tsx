// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SignatureRow } from "@/documents/types";
import type { SharedProps } from "@/lib/types";
import type { DetectRequest, DetectTransport } from "@/signatures/extension-detect";

let shared: SharedProps;

vi.mock("@inertiajs/react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@inertiajs/react")>();
  return {
    ...actual,
    usePage: () => ({ props: shared, url: "/assinaturas" }),
    Head: () => null,
    router: { visit: () => {}, post: () => {}, get: () => {} },
  };
});
vi.mock("@/documents/pdf-viewer", () => ({ PdfViewer: () => <div /> }));

const { default: Show } = await import("@/pages/app/signatures/show");
const { LabDetectTransport, DETECT_TIMEOUT_MS } = await import("@/signatures/extension-check");

const row = (over: Partial<SignatureRow> = {}): SignatureRow => ({
  id: "0190a000-0000-7000-8000-0000000000aa",
  name: "sintetico.pdf",
  version: 1,
  sizeBytes: 2048,
  purpose: "Assinatura de documento",
  status: "open",
  own: true,
  versionAt: "2026-12-19T12:00:00Z",
  expiresAt: null,
  attempt: null,
  attemptId: null,
  resultReceived: false,
  returnUrl: null,
  resultState: "awaiting_signature",
  ...over,
});

type Call = {
  request: DetectRequest;
  signal: AbortSignal;
  reply: (value: unknown) => void;
  fail: (reason: Error) => void;
};

function laboratory() {
  const calls: Call[] = [];
  const transport: DetectTransport = (request, signal) =>
    new Promise((reply, fail) => {
      calls.push({ request, signal, reply, fail });
    });
  const call = (index: number): Call => {
    const found = calls[index];
    if (!found) throw new Error(`no call ${index}`);
    return found;
  };
  const page = (request: SignatureRow) => (
    <LabDetectTransport.Provider value={transport}>
      <Show request={request} timeline={[]} />
    </LabDetectTransport.Provider>
  );
  return { calls, call, page };
}

const answer = (requestId: string, over: Record<string, unknown> = {}) => ({
  channel: "signport",
  version: 1,
  direction: "response",
  requestId,
  operation: "detect",
  success: true,
  result: {
    extensionVersion: "0.1.0",
    host: { available: true, applicationVersion: "0.2.0", protocolVersion: 2 },
  },
  ...over,
});

const button = () => screen.getByRole("button", { name: "Verificar conexão" });
const shown = () => screen.getByTestId("extension-check-result").textContent;
const settle = (action: () => void) => act(async () => action());
const wait = (ms: number) => act(async () => void (await vi.advanceTimersByTimeAsync(ms)));

beforeEach(() => {
  vi.useFakeTimers();
  shared = {
    surface: "app",
    basePath: "",
    development: true,
    urls: { app: "https://a.test", console: "https://c.test" },
    auth: { user: { name: "Pessoa Sintética", email: "pessoa@example.test" } },
    workspace: { name: "Espaço pessoal", kind: "personal" },
    flash: { status: null },
  } as unknown as SharedProps;
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("laboratory connection check", () => {
  it("does not exist without an injected transport, whatever the server sends", () => {
    const extra = { detect: () => Promise.resolve(), labDetectTransport: true } as object;
    render(<Show request={row()} timeline={[]} {...extra} />);
    expect(screen.queryByRole("button", { name: "Verificar conexão" })).toBeNull();
    expect(screen.queryByText("Ambiente de laboratório")).toBeNull();
  });

  it("is provided by no production source", () => {
    const sources = import.meta.glob<string>("../../resources/js/**/*.{ts,tsx}", {
      query: "?raw",
      import: "default",
      eager: true,
    });
    const providing = Object.entries(sources).filter(([, code]) => /<LabDetectTransport\b/.test(code));
    expect(Object.keys(sources).length).toBeGreaterThan(0);
    expect(providing).toEqual([]);
  });

  it.each([
    ["cancelled", row({ status: "cancelled" })],
    ["with an attempt", row({ attempt: "preparing", attemptId: "0190a000-0000-7000-8000-0000000000bb" })],
  ])("is not offered for a request %s", (_, request) => {
    render(laboratory().page(request));
    expect(screen.queryByRole("button", { name: "Verificar conexão" })).toBeNull();
  });

  it("sends only the canonical envelope, on request, and never posts or listens", async () => {
    const post = vi.spyOn(window, "postMessage");
    const listen = vi.spyOn(window, "addEventListener");
    const lab = laboratory();
    render(lab.page(row()));
    expect(lab.calls).toHaveLength(0);
    fireEvent.click(button());
    fireEvent.click(button());
    expect(lab.calls).toHaveLength(1);
    expect(lab.call(0).request).toStrictEqual({
      channel: "signport",
      version: 1,
      direction: "request",
      requestId: expect.stringMatching(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/),
      operation: "detect",
      payload: {},
    });
    expect(button()).toHaveAttribute("aria-disabled", "true");
    await settle(() => lab.call(0).reply(answer(lab.call(0).request.requestId)));
    expect(shown()).toContain("versão 0.1.0");
    expect(shown()).toContain("não confirma que são confiáveis");
    expect(post).not.toHaveBeenCalled();
    expect(listen.mock.calls.filter(([type]) => type === "message")).toEqual([]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("says when only the extension answered, and when it refused, without showing its text", async () => {
    const lab = laboratory();
    render(lab.page(row()));
    fireEvent.click(button());
    await settle(() =>
      lab.call(0).reply(
        answer(lab.call(0).request.requestId, {
          result: { extensionVersion: "0.1.0", host: { available: false } },
        }),
      ),
    );
    expect(shown()).toContain("não foi encontrado");
    fireEvent.click(button());
    const { result: _, ...refusal } = answer(lab.call(1).request.requestId, {
      success: false,
      error: { code: "ORIGIN_DENIED", message: "texto externo", retryable: false },
    });
    await settle(() => lab.call(1).reply(refusal));
    expect(shown()).toBe("A extensão recusou a verificação.");
    expect(screen.queryByText(/texto externo/)).toBeNull();
  });

  const host = { available: true, applicationVersion: "0.2.0", protocolVersion: 2 };
  it.each<[string, Record<string, unknown>]>([
    ["another channel", { channel: "other" }],
    ["another envelope version", { version: 2 }],
    ["the request direction", { direction: "request" }],
    ["another id", { requestId: "0190a000-0000-7000-8000-0000000000cc" }],
    ["another operation", { operation: "signHash" }],
    ["an extra member", { origin: "https://x.test" }],
    ["result and error", { error: { code: "TIMEOUT", message: "x", retryable: false } }],
    ["a bad version", { result: { extensionVersion: "1", host } }],
    ["an extra host member", { result: { extensionVersion: "0.1.0", host: { ...host, trusted: true } } }],
    ["protocol zero", { result: { extensionVersion: "0.1.0", host: { ...host, protocolVersion: 0 } } }],
    ["versions without a host", { result: { extensionVersion: "0.1.0", host: { ...host, available: false } } }],
  ])("ignores a reply with %s", async (_, over) => {
    const lab = laboratory();
    render(lab.page(row()));
    fireEvent.click(button());
    await settle(() => lab.call(0).reply(answer(lab.call(0).request.requestId, over)));
    expect(shown()).toBe("A resposta recebida não é válida e foi ignorada.");
  });

  it("refuses the replay of an earlier reply", async () => {
    const lab = laboratory();
    render(lab.page(row()));
    fireEvent.click(button());
    const first = answer(lab.call(0).request.requestId);
    await settle(() => lab.call(0).reply(first));
    fireEvent.click(button());
    expect(lab.call(1).request.requestId).not.toBe(lab.call(0).request.requestId);
    await settle(() => lab.call(1).reply(first));
    expect(shown()).toContain("não é válida");
  });

  it("times out, ignores the late reply and reports a transport failure", async () => {
    const lab = laboratory();
    render(lab.page(row()));
    fireEvent.click(button());
    await wait(DETECT_TIMEOUT_MS);
    expect(shown()).toContain("Sem resposta");
    expect(lab.call(0).signal.aborted).toBe(true);
    await settle(() => lab.call(0).reply(answer(lab.call(0).request.requestId)));
    expect(shown()).toContain("Sem resposta");
    fireEvent.click(button());
    await settle(() => lab.call(1).fail(new Error("synthetic")));
    expect(shown()).toContain("Não foi possível verificar");
    expect(vi.getTimerCount()).toBe(0);
  });

  it("cancels, returns the focus and ignores the late reply", async () => {
    const lab = laboratory();
    render(lab.page(row()));
    fireEvent.click(button());
    fireEvent.click(screen.getByRole("button", { name: "Cancelar verificação" }));
    expect(lab.call(0).signal.aborted).toBe(true);
    expect(button()).toHaveFocus();
    await wait(0);
    await settle(() => lab.call(0).reply(answer(lab.call(0).request.requestId)));
    expect(shown()).toBe("Verificação cancelada.");
    expect(vi.getTimerCount()).toBe(0);
  });

  it("gives up on unmount and when the request changes", async () => {
    const lab = laboratory();
    const view = render(lab.page(row()));
    fireEvent.click(button());
    view.rerender(lab.page(row({ id: "0190a000-0000-7000-8000-0000000000dd" })));
    expect(lab.call(0).signal.aborted).toBe(true);
    await settle(() => lab.call(0).reply(answer(lab.call(0).request.requestId)));
    expect(shown()).toBe("");
    fireEvent.click(button());
    view.unmount();
    expect(lab.call(1).signal.aborted).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
  });
});
