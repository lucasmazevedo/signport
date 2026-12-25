import { act, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ResultView } from "@/documents/types";
import type { SharedProps } from "@/lib/types";

const reloads: unknown[] = [];
let shared: SharedProps;

vi.mock("@inertiajs/react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@inertiajs/react")>();
  return {
    ...actual,
    usePage: () => ({ props: shared, url: "/assinaturas/x/resultado" }),
    Head: () => null,
    router: { visit: () => {}, reload: (o: unknown) => reloads.push(o) },
  };
});
vi.mock("@/documents/pdf-viewer", () => ({
  PdfViewer: ({ previewHref }: { previewHref: string }) => <div data-testid="viewer" data-preview={previewHref} />,
}));

const { default: Result } = await import("@/pages/app/signatures/result");

const ID = "0190a000-0000-7000-8000-0000000000aa";
const result = (over: Partial<ResultView> = {}): ResultView => ({
  id: ID,
  documentId: "0190a000-0000-7000-8000-0000000000bb",
  name: "contrato.pdf",
  version: 1,
  purpose: "Assinatura de documento",
  state: "awaiting_signature",
  expiresAt: null,
  signedAvailable: false,
  signedSize: null,
  publishedAt: null,
  validation: null,
  timeline: [],
  environment: "sandbox",
  moving: false,
  party: "signer",
  ...over,
});

let calls: string[];
let answers: { state: string; moving: boolean; signedAvailable: boolean }[];

beforeEach(() => {
  vi.useFakeTimers();
  reloads.length = 0;
  calls = [];
  answers = [];
  shared = {
    surface: "app",
    basePath: "",
    development: true,
    urls: { app: "https://a.test", console: "https://c.test" },
    auth: { user: { name: "Ana Sintética", email: "ana@example.test" } },
    workspace: { name: "Espaço pessoal", kind: "personal" },
    flash: { status: null },
  } as unknown as SharedProps;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit) => {
      calls.push(`${init.method} ${url}`);
      const next = answers.shift() ?? { state: "processing", moving: true, signedAvailable: false };
      return new Response(JSON.stringify(next), { status: 200, headers: { "Content-Type": "application/json" } });
    }),
  );
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  document.body.innerHTML = "";
});

describe("signature result", () => {
  it.each([
    ["awaiting_signature", "Aguardando assinatura"],
    ["received", "Assinatura recebida"],
    ["processing", "Processando documento"],
    ["validating", "Validando assinatura"],
    ["signed", "Assinado e validado"],
    ["invalid", "Assinatura inválida"],
    ["not_confirmed", "Validação não confirmada"],
    ["reconciliation", "Aguardando reconciliação"],
    ["cancelled", "Cancelado"],
    ["expired", "Expirado"],
  ])("says %s in words, inside a live region", (state, label) => {
    render(<Result result={result({ state })} />);
    const live = screen.getByText(label, { selector: "span" }).closest("[aria-live]");
    expect(live).toHaveAttribute("aria-live", "polite");
  });

  it("always says it is a development result and never claims legal value", () => {
    render(<Result result={result({ state: "signed", signedAvailable: true, signedSize: 4096 })} />);
    expect(screen.getByText("Ambiente de desenvolvimento")).toBeInTheDocument();
    expect(screen.getByText(/não tem valor legal/i)).toBeInTheDocument();
  });

  it("offers the signed file only when it is published, and keeps the original apart", () => {
    const { unmount } = render(<Result result={result({ state: "invalid" })} />);
    expect(screen.queryByTestId("viewer")).toBeNull();
    expect(screen.queryByRole("link", { name: /baixar documento assinado/i })).toBeNull();
    expect(screen.getByText("Documento assinado indisponível")).toBeInTheDocument();
    unmount();
    render(<Result result={result({ state: "signed", signedAvailable: true, signedSize: 4096 })} />);
    expect(screen.getByTestId("viewer")).toHaveAttribute("data-preview", `/assinaturas/${ID}/assinado?preview=1`);
    expect(screen.getByRole("link", { name: /baixar documento assinado/i })).toHaveAttribute(
      "href",
      `/assinaturas/${ID}/assinado`,
    );
    expect(screen.getByRole("link", { name: "Ver documento original" })).toBeInTheDocument();
  });

  it("shows only what the validation recorded, never an internal code", () => {
    render(
      <Result
        result={result({
          state: "invalid",
          validation: {
            decision: "invalid",
            executionStatus: "completed",
            validatedAt: "2026-12-20T12:00:00Z",
            signatureValid: false,
            certificateBound: true,
            policyPassed: true,
            dimensions: { integrity: "failed", signature: "passed" },
            reasonCodes: ["SOME_INTERNAL_CODE"],
          },
        })}
      />,
    );
    expect(screen.getByText("Inválida")).toBeInTheDocument();
    expect(screen.getByText("Falhou")).toBeInTheDocument();
    expect(screen.queryByText(/SOME_INTERNAL_CODE/)).toBeNull();
    expect(screen.getByText("Motivo técnico registrado")).toBeInTheDocument();
  });

  it("uses separate signature and certificate evidence without overriding explicit failures", () => {
    const validation = {
      decision: "valid",
      executionStatus: "completed",
      validatedAt: "2026-12-20T12:00:00Z",
      signatureValid: true,
      certificateBound: true,
      policyPassed: true,
      dimensions: { integrity: "passed", chain: "passed", revocation: "passed", policy: "passed" },
      reasonCodes: [],
    };
    const page = render(<Result result={result({ state: "signed", validation })} />);
    expect(screen.getAllByText("Conferido")).toHaveLength(6);
    expect(screen.queryByText("Não conferido")).toBeNull();
    const uncertain = { ...validation, decision: "indeterminate", signatureValid: false, certificateBound: false };
    page.rerender(<Result result={result({ state: "not_confirmed", validation: uncertain })} />);
    expect(screen.getAllByText("Não confirmado")).toHaveLength(2);
    const explicit = { ...validation, decision: "invalid", dimensions: { signature: "failed", certificate: "failed" } };
    page.rerender(<Result result={result({ state: "invalid", validation: explicit })} />);
    expect(screen.getAllByText("Falhou")).toHaveLength(2);
  });

  it("never presents a valid check as success before publication, nor an unavailable file as invalid", () => {
    const validation = {
      decision: "valid",
      executionStatus: "completed",
      validatedAt: "2026-12-20T12:00:00Z",
      signatureValid: true,
      certificateBound: true,
      policyPassed: true,
      dimensions: {},
      reasonCodes: [],
    };
    const { unmount } = render(<Result result={result({ state: "reconciliation", validation })} />);
    expect(screen.getByText("Conferência registrada, sem publicação")).toBeInTheDocument();
    expect(screen.queryByText("Válida")).toBeNull();
    unmount();
    render(<Result result={result({ state: "signed", validation })} />);
    expect(screen.getByText("Válida")).toBeInTheDocument();
    expect(screen.getByText("Documento assinado indisponível no momento")).toBeInTheDocument();
  });

  it("does not poll a settled result", async () => {
    render(<Result result={result({ state: "signed", moving: false, signedAvailable: true, signedSize: 10 })} />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(120_000);
    });
    expect(calls).toEqual([]);
  });

  it("polls a moving result with a read, never overlapping, backing off, and reloads when it changes", async () => {
    render(<Result result={result({ state: "processing", moving: true })} />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_100);
    });
    expect(calls).toEqual([`GET /assinaturas/${ID}/resultado/estado`]);
    expect(reloads).toEqual([]);

    answers.push({ state: "validating", moving: true, signedAvailable: false });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_000);
    });
    expect(calls.length).toBe(2);
    expect(reloads).toEqual([{ only: ["result"] }]);
    // The gaps grow: 3 s, then 4.8 s, then 7.7 s. After the second answer the third has not come 4 s later.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(4_000);
    });
    expect(calls.length).toBe(2);
  });

  it("stops asking when the answer is settled, and when the session is gone", async () => {
    answers.push({ state: "signed", moving: false, signedAvailable: true });
    render(<Result result={result({ state: "validating", moving: true })} />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_100);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(120_000);
    });
    expect(calls.length).toBe(1);
  });

  it("never sends anything but a GET", async () => {
    render(<Result result={result({ state: "received", moving: true })} />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(60_000);
    });
    expect(calls.length).toBeGreaterThan(0);
    expect(calls.every((c) => c.startsWith("GET "))).toBe(true);
  });
});
