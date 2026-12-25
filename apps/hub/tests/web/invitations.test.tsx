import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SentRow, SignatureRow } from "@/documents/types";
import type { SharedProps } from "@/lib/types";

const posts: { url: string; data?: unknown }[] = [];
let shared: SharedProps;

vi.mock("@inertiajs/react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@inertiajs/react")>();
  return {
    ...actual,
    usePage: () => ({ props: shared, url: "/assinaturas" }),
    Head: () => null,
    router: { visit: () => {}, post: (url: string, data?: unknown) => posts.push({ url, data }), get: () => {} },
  };
});
vi.mock("@/documents/pdf-viewer", () => ({ PdfViewer: () => <div data-testid="viewer" /> }));

const { default: Review } = await import("@/pages/sign/review");
const { default: Invite } = await import("@/pages/app/signatures/invite");
const { default: Sent } = await import("@/pages/app/signatures/sent");
const { default: Show } = await import("@/pages/app/signatures/show");

const ID = "0190a000-0000-7000-8000-0000000000aa";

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

const usable = {
  state: "usable",
  forYou: true,
  purpose: "Assinatura de documento",
  expiresAt: "2026-12-27T12:00:00Z",
} as const;
const none = { forYou: false, purpose: null, expiresAt: null };
const review = (over: Partial<Parameters<typeof Review>[0]> = {}) => (
  <Review requestId={ID} invitation={usable} account={{ email: "bia@example.test" }} registration {...over} />
);

describe("invitation page", () => {
  it("shows a visitor only how to get in", () => {
    render(review({ invitation: { state: "usable", ...none }, account: null }));
    expect(screen.getByRole("link", { name: "Entrar" })).toHaveAttribute("href", "/entrar");
    expect(screen.getByRole("link", { name: "Criar conta" })).toHaveAttribute("href", "/cadastro");
    expect(screen.queryByRole("button", { name: "Aceitar convite" })).toBeNull();
  });

  it("lets the intended account accept, once", async () => {
    render(review());
    await userEvent.click(screen.getByRole("button", { name: "Aceitar convite" }));
    expect(posts).toEqual([{ url: `/sign/${ID}/aceitar`, data: {} }]);
    expect(screen.getByText("Assinatura de documento")).toBeInTheDocument();
  });

  it("tells another account nothing about the invitation and offers to sign out", async () => {
    render(review({ invitation: { state: "usable", ...none } }));
    expect(screen.getByText(/não é para a conta em uso/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Aceitar convite" })).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Sair" }));
    expect(posts).toEqual([{ url: "/sair", data: { keepInvitation: true } }]);
  });

  it.each([
    ["missing", /Abra novamente o link/],
    ["invalid", /não é mais válido/],
    ["expired", /O prazo deste convite terminou/],
  ] as const)("says why a %s invitation does not work", (state, text) => {
    render(review({ invitation: { state, ...none }, account: null }));
    expect(screen.getByText(text)).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Entrar" })).toBeNull();
  });
});

const form = {
  document: { id: "doc", name: "contrato.pdf", archived: false },
  version: 2,
  purposes: [{ code: "document_signature", label: "Assinatura de documento" }],
  days: [1, 7, 30],
  email: "",
  errors: {},
};

describe("request form", () => {
  it("posts the address, purpose and deadline for the exact version", async () => {
    render(<Invite {...form} />);
    await userEvent.type(screen.getByLabelText("E-mail de quem vai assinar"), "bia@example.test");
    await userEvent.click(screen.getByRole("button", { name: "Enviar convite" }));
    expect(posts).toEqual([
      {
        url: "/documentos/doc/versoes/2/convite",
        data: { email: "bia@example.test", purpose: "document_signature", days: "7" },
      },
    ]);
    expect(screen.getByText(/não comprova a identidade civil/)).toBeInTheDocument();
  });

  it("offers nothing for an archived document", () => {
    render(<Invite {...form} document={{ id: "doc", name: "c.pdf", archived: true }} />);
    expect(screen.queryByRole("button", { name: "Enviar convite" })).toBeNull();
  });
});

const sent = (over: Partial<SentRow> = {}): SentRow => ({
  id: ID,
  name: "contrato.pdf",
  version: 1,
  purpose: "Assinatura de documento",
  status: "awaiting_signer",
  signerEmail: "bia@example.test",
  resultState: "awaiting_signature",
  createdAt: "2026-12-20T12:00:00Z",
  expiresAt: "2026-12-27T12:00:00Z",
  ...over,
});

describe("sent request", () => {
  it("resends and cancels while waiting", async () => {
    render(<Sent request={sent()} />);
    await userEvent.click(screen.getByRole("button", { name: "Reenviar convite" }));
    await userEvent.click(screen.getByRole("button", { name: "Cancelar este pedido" }));
    await userEvent.click(screen.getByRole("button", { name: "Cancelar pedido" }));
    expect(posts.map((p) => p.url)).toEqual([
      `/assinaturas/enviadas/${ID}/reenviar`,
      `/assinaturas/enviadas/${ID}/cancelar`,
    ]);
  });

  it.each(["cancelled", "expired"])("offers no action once %s", (status) => {
    render(<Sent request={sent({ status })} />);
    expect(screen.queryByRole("button", { name: /Reenviar|Cancelar/ })).toBeNull();
  });
});

const row = (over: Partial<SignatureRow> = {}): SignatureRow => ({
  id: ID,
  name: "contrato.pdf",
  version: 1,
  sizeBytes: 2048,
  purpose: "Assinatura de documento",
  status: "open",
  own: false,
  versionAt: "2026-12-19T12:00:00Z",
  expiresAt: "2026-12-27T12:00:00Z",
  attempt: null,
  attemptId: null,
  resultReceived: false,
  returnUrl: null,
  resultState: "awaiting_signature",
  ...over,
});

describe("signing states", () => {
  it("leads to the consent page when an attempt waits for it", () => {
    render(<Show request={row({ attempt: "awaiting_consent", attemptId: "a1" })} timeline={[]} />);
    expect(screen.getByRole("link", { name: "Revisar e consentir" })).toHaveAttribute("href", "/consent/a1");
  });

  it.each([
    [{ attempt: "signing" }, /em processamento\. Não repita/],
    [{ attempt: "signing", resultReceived: true }, /O documento ainda não está assinado/],
    [
      { attempt: "signing", resultReceived: true, resultState: "reconciliation" },
      /está em verificação e não será repetida/,
    ],
    [{ attempt: "failed", resultState: "not_confirmed" }, /validação da última assinatura não foi confirmada/],
    [{ attempt: "reconciliation_required" }, /está em verificação e não será repetida/],
    [{ attempt: "failed" }, /Nenhum documento foi assinado/],
    [{ status: "expired" }, /O prazo deste pedido terminou/],
  ])("never claims success: %o", (over, text) => {
    render(<Show request={row({ attemptId: "a1", ...over })} timeline={[]} />);
    expect(screen.getByText(text)).toBeInTheDocument();
    expect(screen.queryByText(/assinado com sucesso/i)).toBeNull();
  });

  it("offers the way back to the system that asked", () => {
    render(<Show request={row({ returnUrl: "https://erp.example.test/retorno" })} timeline={[]} />);
    expect(screen.getByRole("link", { name: /Voltar ao sistema/ })).toHaveAttribute(
      "href",
      "https://erp.example.test/retorno",
    );
  });
});
