import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SignatureRow } from "@/documents/types";
import type { SharedProps } from "@/lib/types";

const posts: { url: string }[] = [];
let shared: SharedProps;

vi.mock("@inertiajs/react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@inertiajs/react")>();
  return {
    ...actual,
    usePage: () => ({ props: shared, url: "/assinaturas" }),
    Head: () => null,
    router: { visit: () => {}, post: (url: string) => posts.push({ url }), get: () => {} },
  };
});
vi.mock("@/documents/pdf-viewer", () => ({
  PdfViewer: ({ previewHref }: { previewHref: string }) => <div data-testid="viewer" data-preview={previewHref} />,
}));

const { default: Index } = await import("@/pages/app/signatures/index");
const { default: Show } = await import("@/pages/app/signatures/show");

const ID = "0190a000-0000-7000-8000-0000000000aa";
const row = (over: Partial<SignatureRow> = {}): SignatureRow => ({
  id: ID,
  name: "contrato.pdf",
  version: 2,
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
  ...over,
});

beforeEach(() => {
  posts.length = 0;
  shared = {
    surface: "app",
    basePath: "",
    development: true,
    urls: { app: "https://a.test", console: "https://c.test" },
    auth: { user: { name: "Ana Sintética", email: "ana@example.test" } },
    workspace: { name: "Espaço pessoal", kind: "personal" },
    flash: { status: null },
  } as unknown as SharedProps;
});
afterEach(() => {
  document.body.innerHTML = "";
});

describe("signatures list", () => {
  it("says honestly that there is nothing to sign and no history", () => {
    render(<Index pending={[]} history={[]} sent={[]} />);
    expect(screen.getByText("Nada para assinar agora")).toBeInTheDocument();
    expect(screen.getByText("Ainda não há assinaturas encerradas ou canceladas.")).toBeInTheDocument();
  });

  it("offers the way to start: choosing a document", () => {
    render(<Index pending={[]} history={[]} sent={[]} />);
    expect(screen.getByRole("link", { name: "Escolher um documento para assinar" })).toHaveAttribute(
      "href",
      "/documentos",
    );
  });

  it("separates what waits for the person from the history, with the real state", () => {
    render(
      <Index
        pending={[row()]}
        history={[row({ id: "x", status: "cancelled", name: "antigo.pdf", own: false })]}
        sent={[]}
      />,
    );
    expect(screen.getByText("1 documento aguarda a sua assinatura")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /contrato\.pdf/ })).toHaveAttribute("href", `/assinaturas/${ID}`);
    expect(screen.getByText("Aguardando assinatura")).toBeInTheDocument();
    expect(screen.getByText("Cancelada")).toBeInTheDocument();
    expect(screen.getByText(/Pedido de outra pessoa/)).toBeInTheDocument();
  });
});

describe("signature page", () => {
  const timeline = [{ kind: "created", at: "2026-12-19T12:00:00Z" }];

  it("shows the bound version in the viewer and no signing method as available", () => {
    render(<Show request={row()} timeline={timeline} />);
    expect(screen.getByTestId("viewer").dataset.preview).toBe(`/assinaturas/${ID}/documento`);
    expect(screen.getByText("Certificado A1 neste computador")).toBeInTheDocument();
    expect(screen.getByText("Token ou cartão A3")).toBeInTheDocument();
    expect(screen.getAllByText("Indisponível")).toHaveLength(3);
    expect(screen.getByText(/nunca pede o arquivo do certificado, a chave privada nem o PIN/)).toBeInTheDocument();
    // Nothing offers to sign, upload a certificate or type a PIN.
    expect(screen.queryByRole("button", { name: /^Assinar/ })).toBeNull();
    expect(screen.queryByLabelText(/PIN|senha do certificado/i)).toBeNull();
  });

  it("lists only the recorded events", () => {
    render(<Show request={row()} timeline={timeline} />);
    expect(screen.getByText("Solicitação criada")).toBeInTheDocument();
    expect(screen.getByText("Só aparecem acontecimentos registrados pelo sistema.")).toBeInTheDocument();
  });

  it("asks before cancelling, then posts once", async () => {
    render(<Show request={row()} timeline={timeline} />);
    await userEvent.click(screen.getByRole("button", { name: "Cancelar este pedido" }));
    expect(posts).toEqual([]);
    expect(screen.getByRole("alertdialog")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Cancelar pedido" }));
    expect(posts).toEqual([{ url: `/assinaturas/${ID}/cancelar` }]);
  });

  it("closes the question with Escape and gives the focus back, without posting", async () => {
    render(<Show request={row()} timeline={timeline} />);
    const opener = screen.getByRole("button", { name: "Cancelar este pedido" });
    await userEvent.click(opener);
    await userEvent.keyboard("{Escape}");
    expect(screen.queryByRole("alertdialog")).toBeNull();
    await waitFor(() => expect(opener).toHaveFocus());
    expect(posts).toEqual([]);
  });

  it("drops the question once the request is no longer open, and says what happened", async () => {
    const view = render(<Show request={row()} timeline={timeline} />);
    await userEvent.click(screen.getByRole("button", { name: "Cancelar este pedido" }));
    shared = { ...shared, flash: { status: "Solicitação cancelada." } };
    view.rerender(<Show request={row({ status: "cancelled" })} timeline={timeline} />);
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(screen.getByText("Solicitação cancelada.")).toBeInTheDocument();
  });

  it("offers neither viewer, methods nor cancellation once the request is cancelled", () => {
    render(<Show request={row({ status: "cancelled" })} timeline={timeline} />);
    expect(screen.queryByTestId("viewer")).toBeNull();
    expect(screen.queryByText("Certificado A1 neste computador")).toBeNull();
    expect(screen.queryByRole("button", { name: "Cancelar este pedido" })).toBeNull();
    expect(screen.getByText(/Nenhuma assinatura foi feita/)).toBeInTheDocument();
  });
});
