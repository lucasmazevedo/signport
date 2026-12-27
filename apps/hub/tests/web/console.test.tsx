import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Credential } from "@/console/types";
import type { SharedProps } from "@/lib/types";

const posted: { url: string; data: unknown }[] = [];
const reloaded: unknown[] = [];
let shared: SharedProps;

vi.mock("@inertiajs/react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@inertiajs/react")>();
  return {
    ...actual,
    usePage: () => ({ props: shared, url: "/console/applications/x" }),
    Head: () => null,
    router: {
      post: (url: string, data: unknown) => posted.push({ url, data }),
      reload: (options: unknown) => reloaded.push(options),
    },
    useForm: (initial: Record<string, string>) => {
      const real = actual.useForm(initial);
      const send = (url: string) => {
        posted.push({ url, data: { ...real.data } });
      };
      return Object.assign(real, { post: send, put: send });
    },
  };
});

const { CredentialsPanel } = await import("@/console/credentials-panel");
const { SecretReveal } = await import("@/console/secret-reveal");
const { default: Activation } = await import("@/pages/console/activation");
const { default: Overview } = await import("@/pages/console/overview");
const { default: Suspended } = await import("@/pages/console/suspended");
const { default: Requests } = await import("@/pages/console/requests/index");
const { default: ShowRequest } = await import("@/pages/console/requests/show");
const { default: Applications } = await import("@/pages/console/applications/index");
const { default: NewApplication } = await import("@/pages/console/applications/new");
const { default: ShowApplication } = await import("@/pages/console/applications/show");

const TOKEN = `sp_sandbox_abcd1234efgh5678_${"X".repeat(43)}`;
const scopes = ["documents:read", "documents:write", "requests:read", "requests:write"];

function base(overrides: Partial<SharedProps> = {}): SharedProps {
  return {
    surface: "console",
    basePath: "/console",
    development: true,
    urls: { app: "https://app.example.test", console: "https://console.example.test" },
    auth: { user: { name: "Ana Sintética", email: "ana@example.test" } },
    workspace: { name: "Espaço pessoal", kind: "personal" },
    flash: {},
    developerAccess: true,
    ...overrides,
  };
}

const credential = (over: Partial<Credential> = {}): Credential => ({
  id: "0198a1c2-7b3e-7c11-8f20-5d3a9e4b6c10",
  public_id: "abcd1234efgh5678",
  label: "Servidor ERP",
  scopes: ["documents:read"],
  state: "active",
  created_at: "2026-12-19T12:00:00Z",
  expires_at: null,
  last_used_at: null,
  revoked_at: null,
  rotated_from: null,
  ...over,
});

function mockFetch(handler: (url: string, init: RequestInit) => Response | Promise<Response>) {
  const calls: { url: string; init: RequestInit }[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return handler(url, init);
    }),
  );
  return calls;
}

const created = () =>
  new Response(
    JSON.stringify({ credential: credential({ id: "0198a1c2-7b3e-7c11-8f20-5d3a9e4b6c11" }), token: TOKEN }),
    {
      status: 201,
      headers: { "Content-Type": "application/json" },
    },
  );

beforeEach(() => {
  posted.length = 0;
  reloaded.length = 0;
  shared = base();
  // biome-ignore lint/suspicious/noDocumentCookie: the code under test reads document.cookie, and jsdom has no Cookie Store
  document.cookie = "XSRF-TOKEN=csrf-synthetic; path=/";
  vi.unstubAllGlobals();
  Object.defineProperty(navigator, "clipboard", {
    value: { writeText: vi.fn(async () => undefined) },
    configurable: true,
  });
});

function panel(credentials: Credential[] = []) {
  return render(
    <CredentialsPanel
      base="/console"
      applicationId="app-1"
      credentials={credentials}
      scopes={scopes}
      usableLimit={2}
      disabled={false}
    />,
  );
}

describe("creating a credential", () => {
  it("sends the form as JSON with the CSRF header, shows the secret once and never puts it in a page prop", async () => {
    const calls = mockFetch(created);
    panel();
    const submit = screen.getByRole("button", { name: "Gerar credencial" });
    expect(submit).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Nome da credencial"), "Servidor ERP");
    await userEvent.click(screen.getByLabelText(/Criar solicitações/));
    await userEvent.selectOptions(screen.getByLabelText("Validade"), "90");
    await userEvent.click(submit);

    expect(await screen.findByTestId("secret")).toHaveTextContent(TOKEN);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe("/console/applications/app-1/credentials");
    expect(JSON.parse(String(calls[0]?.init.body))).toEqual({
      label: "Servidor ERP",
      scopes: ["requests:write"],
      expires_in_days: 90,
    });
    expect(calls[0]?.init.headers).toMatchObject({
      "X-XSRF-TOKEN": "csrf-synthetic",
      "Content-Type": "application/json",
    });
    expect(calls[0]?.init).toMatchObject({ credentials: "same-origin", redirect: "manual", cache: "no-store" });
    // The list is refreshed through Inertia without the secret in what Inertia keeps.
    expect(reloaded).toEqual([{ only: ["credentials", "application"] }]);
    expect(JSON.stringify(reloaded)).not.toContain(TOKEN);
    expect(posted).toEqual([]);
    // The secret is nowhere but the DOM of this component: not in the URL, storage or a form field.
    expect(window.location.href).not.toContain("sp_sandbox_");
    expect(JSON.stringify({ ...localStorage })).not.toContain("sp_sandbox_");
    expect(JSON.stringify({ ...sessionStorage })).not.toContain("sp_sandbox_");
    expect(document.cookie).not.toContain("sp_sandbox_");
    for (const input of document.querySelectorAll("input, textarea"))
      expect((input as HTMLInputElement).value).not.toContain("sp_sandbox_");
  });

  it("copies the secret with feedback in words, and says so when copying is refused", async () => {
    mockFetch(created);
    panel();
    await userEvent.type(screen.getByLabelText("Nome da credencial"), "x");
    await userEvent.click(screen.getByLabelText(/Ler documentos/));
    await userEvent.click(screen.getByRole("button", { name: "Gerar credencial" }));
    await screen.findByTestId("secret");
    await userEvent.click(screen.getByRole("button", { name: "Copiar credencial" }));
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith(TOKEN);
    expect(await screen.findByText("Credencial copiada.")).toBeInTheDocument();

    (navigator.clipboard.writeText as ReturnType<typeof vi.fn>).mockRejectedValueOnce(new Error("denied"));
    await userEvent.click(screen.getByRole("button", { name: "Copiar credencial" }));
    expect(await screen.findByText(/Não foi possível copiar automaticamente/)).toBeInTheDocument();
  });

  it("makes the person confirm that the secret was saved, then forgets it", async () => {
    mockFetch(created);
    panel();
    await userEvent.type(screen.getByLabelText("Nome da credencial"), "x");
    await userEvent.click(screen.getByLabelText(/Ler documentos/));
    await userEvent.click(screen.getByRole("button", { name: "Gerar credencial" }));
    await screen.findByTestId("secret");
    const done = screen.getByRole("button", { name: "Concluir" });
    expect(done).toBeDisabled();
    await userEvent.click(screen.getByLabelText("Já guardei a credencial em um local seguro"));
    await userEvent.click(done);
    expect(screen.queryByTestId("secret")).toBeNull();
    expect(document.body.textContent).not.toContain(TOKEN);
  });

  it("keeps the secret out of the document when the same page is shown again from props", () => {
    // What Inertia restores on "back" or reload is the props, which hold no secret: a fresh render shows none.
    const first = panel([credential()]);
    first.unmount();
    panel([credential()]);
    expect(screen.queryByTestId("secret")).toBeNull();
    expect(document.body.textContent).not.toContain("sp_sandbox_X");
  });

  it("shows the server's field errors and the limit, and sends a signed-out person to the sign-in", async () => {
    mockFetch(
      () =>
        new Response(
          JSON.stringify({
            errors: {
              credentials: "Cada aplicação pode ter até 2 credenciais ativas. Revogue uma antes de criar outra.",
            },
          }),
          { status: 422 },
        ),
    );
    panel();
    await userEvent.type(screen.getByLabelText("Nome da credencial"), "x");
    await userEvent.click(screen.getByLabelText(/Ler documentos/));
    await userEvent.click(screen.getByRole("button", { name: "Gerar credencial" }));
    expect(await screen.findByText(/até 2 credenciais ativas/)).toBeInTheDocument();
    expect(screen.queryByTestId("secret")).toBeNull();

    const assign = vi.fn();
    vi.stubGlobal("location", { ...window.location, assign });
    mockFetch(() => ({ type: "opaqueredirect", status: 0 }) as unknown as Response);
    await userEvent.click(screen.getByRole("button", { name: "Gerar credencial" }));
    await waitFor(() => expect(assign).toHaveBeenCalledWith("/console/entrar"));
  });

  it("tells the person to wait when the Console limits the change, without a secret", async () => {
    mockFetch(() => new Response(JSON.stringify({ error: {} }), { status: 429 }));
    panel();
    await userEvent.type(screen.getByLabelText("Nome da credencial"), "x");
    await userEvent.click(screen.getByLabelText(/Ler documentos/));
    await userEvent.click(screen.getByRole("button", { name: "Gerar credencial" }));
    expect(await screen.findByText(/Muitas tentativas/)).toBeInTheDocument();
    expect(screen.queryByTestId("secret")).toBeNull();
  });

  it("answers a failed network call with a plain message and no secret", async () => {
    mockFetch(() => {
      throw new TypeError("network");
    });
    panel();
    await userEvent.type(screen.getByLabelText("Nome da credencial"), "x");
    await userEvent.click(screen.getByLabelText(/Ler documentos/));
    await userEvent.click(screen.getByRole("button", { name: "Gerar credencial" }));
    expect(await screen.findByText("Não foi possível concluir. Tente novamente.")).toBeInTheDocument();
  });
});

describe("listing, rotating and revoking", () => {
  it("lists each credential with its state, scopes and last use, without ever showing a secret", () => {
    panel([
      credential({ last_used_at: "2026-12-19T13:00:00Z" }),
      credential({
        id: "b",
        public_id: "zzzz1234efgh5678",
        label: "Antiga",
        state: "revoked",
        scopes: ["requests:write"],
      }),
    ]);
    const rows = screen.getAllByRole("row");
    expect(rows).toHaveLength(3);
    expect(within(rows[1] as HTMLElement).getByText("Ativa")).toBeInTheDocument();
    expect(within(rows[1] as HTMLElement).getByText("Ler documentos")).toBeInTheDocument();
    expect(within(rows[2] as HTMLElement).getByText("Revogada")).toBeInTheDocument();
    expect(within(rows[2] as HTMLElement).queryByRole("button")).toBeNull();
    expect(screen.getByText("Nunca usada")).toBeInTheDocument();
  });

  it("asks before revoking, opens on the safe choice, and posts only after the confirmation", async () => {
    panel([credential()]);
    await userEvent.click(screen.getByRole("button", { name: "Revogar…" }));
    const dialog = screen.getByRole("alertdialog");
    expect(within(dialog).getByRole("button", { name: "Manter" })).toHaveFocus();
    expect(posted).toEqual([]);
    await userEvent.click(within(dialog).getByRole("button", { name: "Manter" }));
    expect(screen.queryByRole("alertdialog")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Revogar…" }));
    await userEvent.click(screen.getByRole("button", { name: "Revogar agora" }));
    expect(posted).toEqual([
      { url: "/console/applications/app-1/credentials/0198a1c2-7b3e-7c11-8f20-5d3a9e4b6c10/revoke", data: undefined },
    ]);
  });

  it("rotates through the JSON endpoint and shows the new secret once", async () => {
    const calls = mockFetch(created);
    panel([credential()]);
    await userEvent.click(screen.getByRole("button", { name: /Rotacionar/ }));
    expect(await screen.findByTestId("secret")).toHaveTextContent(TOKEN);
    expect(calls[0]?.url).toBe("/console/applications/app-1/credentials/0198a1c2-7b3e-7c11-8f20-5d3a9e4b6c10/rotate");
  });

  it("blocks creation and rotation at the limit of two, with the reason", () => {
    panel([credential(), credential({ id: "b", public_id: "bbbb1234efgh5678", label: "Segunda" })]);
    expect(screen.getAllByRole("button", { name: /Rotacionar/ })[0]).toBeDisabled();
    expect(screen.getByRole("button", { name: "Gerar credencial" })).toBeDisabled();
    expect(screen.getByText(/já tem duas credenciais ativas/)).toBeInTheDocument();
  });
});

describe("secret reveal", () => {
  it("is announced as a labelled region and names the one-time rule", () => {
    render(<SecretReveal token={TOKEN} label="Servidor" onDone={() => undefined} />);
    expect(screen.getByRole("region", { name: "Copie sua credencial agora" })).toBeInTheDocument();
    expect(screen.getByText(/único momento em que o segredo é exibido/)).toBeInTheDocument();
  });

  it("completes only after the confirmation", async () => {
    const onDone = vi.fn();
    render(<SecretReveal token={TOKEN} label="Servidor" onDone={onDone} />);
    await act(async () => undefined);
    await userEvent.click(screen.getByLabelText("Já guardei a credencial em um local seguro"));
    await userEvent.click(screen.getByRole("button", { name: "Concluir" }));
    expect(onDone).toHaveBeenCalledOnce();
  });
});

describe("console pages", () => {
  it("the activation offers the switch to the administrator, posting nothing else", async () => {
    shared = base({ developerAccess: false });
    render(<Activation mayActivate />);
    await userEvent.click(screen.getByRole("button", { name: "Ativar acesso de desenvolvedor" }));
    expect(posted).toEqual([{ url: "/console/developer-access", data: {} }]);
  });

  it("the activation offers no switch to anyone else", () => {
    shared = base({ developerAccess: false });
    render(<Activation mayActivate={false} />);
    expect(screen.queryByRole("button", { name: "Ativar acesso de desenvolvedor" })).toBeNull();
    expect(screen.getByText(/Somente o administrador/)).toBeInTheDocument();
    // Without access the navigation has nothing but the overview.
    expect(screen.queryByRole("link", { name: "Aplicações" })).toBeNull();
  });

  it("the overview shows real numbers or an honest empty state, never invented ones", () => {
    const { unmount } = render(
      <Overview
        progress={{ access: true, application: false, credential: false, firstCall: false }}
        totals={{ applications: 0, credentials: 0 }}
        recent={[]}
        recentRequests={[]}
        usage={0}
      />,
    );
    expect(screen.getByText("Nenhuma aplicação ainda")).toBeInTheDocument();
    expect(screen.queryByText("Aplicações ativas")).toBeNull();
    expect(screen.getByText("Solicitações recentes")).toBeInTheDocument();
    expect(screen.getByText(/Nenhuma solicitação ainda/)).toBeInTheDocument();
    unmount();
    render(
      <Overview
        progress={{ access: true, application: true, credential: true, firstCall: false }}
        totals={{ applications: 2, credentials: 3 }}
        recent={[{ id: "a", name: "ERP", status: "active", usable_credentials: 1 }]}
        recentRequests={[]}
        usage={0}
      />,
    );
    expect(screen.getByText("Aplicações ativas").parentElement).toHaveTextContent("2");
    expect(screen.getByText("1 credencial ativa")).toBeInTheDocument();
  });

  it("the first steps show only what really happened, with the next action", () => {
    render(
      <Overview
        progress={{ access: true, application: true, credential: false, firstCall: false }}
        totals={{ applications: 1, credentials: 0 }}
        recent={[{ id: "a1", name: "ERP", status: "active", usable_credentials: 0 }]}
        recentRequests={[]}
        usage={0}
      />,
    );
    const steps = screen.getAllByRole("listitem").filter((li) => li.textContent?.match(/concluído|pendente/));
    expect(steps).toHaveLength(4);
    expect(steps[0]).toHaveTextContent("concluído");
    expect(steps[1]).toHaveTextContent("concluído");
    expect(steps[2]).toHaveTextContent("pendente");
    expect(steps[3]).toHaveTextContent("pendente");
    expect(within(steps[2] as HTMLElement).getByRole("link", { name: "Abrir aplicação" })).toHaveAttribute(
      "href",
      "/console/applications/a1",
    );
    expect(within(steps[1] as HTMLElement).queryByRole("link")).toBeNull();
  });

  it("the list identifies the sandbox, the state and the credential count of each application", () => {
    render(
      <Applications
        applications={[
          {
            id: "a",
            name: "ERP da clínica",
            description: null,
            status: "active",
            environment: "sandbox",
            created_at: "2026-12-19T12:00:00Z",
            usable_credentials: 2,
          },
        ]}
      />,
    );
    const link = screen.getByRole("link", { name: /ERP da clínica/ });
    expect(link).toHaveAttribute("href", "/console/applications/a");
    expect(within(link).getByText("Sandbox")).toBeInTheDocument();
    expect(within(link).getByText("2 credenciais ativas")).toBeInTheDocument();
  });

  it("creating an application posts the three fields to the Console path", async () => {
    render(<NewApplication maxUrls={10} />);
    await userEvent.type(screen.getByLabelText("Nome da aplicação"), "ERP");
    await userEvent.type(screen.getByLabelText("Endereços de retorno"), "https://erp.example.test/retorno");
    await userEvent.click(screen.getByRole("button", { name: "Criar aplicação" }));
    expect(posted).toEqual([
      {
        url: "/console/applications",
        data: { name: "ERP", description: "", return_urls: "https://erp.example.test/retorno" },
      },
    ]);
  });

  it("creating shows the server's field errors in words", () => {
    render(
      <NewApplication
        maxUrls={10}
        errors={{ name: "Já existe uma aplicação com este nome.", return_urls: "Use endereços https completos." }}
      />,
    );
    expect(screen.getByText("Já existe uma aplicação com este nome.")).toBeInTheDocument();
    expect(screen.getByLabelText("Endereços de retorno")).toHaveAttribute("aria-invalid", "true");
  });

  const detail = {
    id: "0198a1c2-7b3e-7c11-8f20-5d3a9e4b6c01",
    name: "ERP da clínica",
    description: "Integração",
    status: "active" as const,
    environment: "sandbox" as const,
    created_at: "2026-12-19T12:00:00Z",
    updated_at: "2026-12-19T12:00:00Z",
    return_urls: ["https://erp.example.test/retorno"],
  };
  const quick = [
    {
      id: "whoami",
      title: "Confirmar a credencial",
      command:
        'curl -sS https://api.example.test/api/v1/application \\\n  -H "Authorization: Bearer $SIGNPORT_API_TOKEN"',
    },
  ];

  it("the detail copies the identifier, shows the sandbox and the first call without any credential in it", async () => {
    render(
      <ShowApplication
        application={detail}
        credentials={[]}
        scopes={scopes}
        limits={{ usableCredentials: 2, maxUrls: 10 }}
        quickStart={quick}
      />,
    );
    expect(screen.getByRole("heading", { level: 1, name: "ERP da clínica" })).toBeInTheDocument();
    expect(screen.getAllByText("Sandbox").length).toBeGreaterThan(0);
    await userEvent.click(screen.getByRole("button", { name: "Copiar identificador" }));
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith(detail.id);
    expect(document.body.textContent).toContain("$SIGNPORT_API_TOKEN");
    expect(document.body.textContent).not.toMatch(/sp_sandbox_[a-z0-9]{16}_/);
  });

  it("the detail saves the edited fields and confirms before it deactivates", async () => {
    render(
      <ShowApplication
        application={detail}
        credentials={[]}
        scopes={scopes}
        limits={{ usableCredentials: 2, maxUrls: 10 }}
        quickStart={quick}
      />,
    );
    await userEvent.clear(screen.getByLabelText("Nome da aplicação"));
    await userEvent.type(screen.getByLabelText("Nome da aplicação"), "Novo nome");
    await userEvent.click(screen.getByRole("button", { name: "Salvar alterações" }));
    expect(posted.at(-1)).toEqual({
      url: `/console/applications/${detail.id}`,
      data: { name: "Novo nome", description: "Integração", return_urls: "https://erp.example.test/retorno" },
    });
    posted.length = 0;
    await userEvent.click(screen.getByRole("button", { name: "Desativar aplicação…" }));
    expect(posted).toEqual([]);
    await userEvent.click(screen.getByRole("button", { name: "Desativar e revogar credenciais" }));
    expect(posted).toEqual([{ url: `/console/applications/${detail.id}/disable`, data: {} }]);
  });

  it("a disabled application offers no credential, no first call and no editing", () => {
    render(
      <ShowApplication
        application={{ ...detail, status: "disabled" }}
        credentials={[credential({ state: "revoked" })]}
        scopes={scopes}
        limits={{ usableCredentials: 2, maxUrls: 10 }}
        quickStart={quick}
      />,
    );
    expect(screen.getByText(/não pode ser reativada/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Gerar credencial" })).toBeNull();
    expect(screen.queryByText("Primeira chamada")).toBeNull();
    expect(screen.getByLabelText("Nome da aplicação")).toBeDisabled();
  });
});

const request = {
  id: "01920000-0000-7000-8000-000000000001",
  status: "awaiting_signer",
  document_id: "d",
  document_version_id: "v1",
  purpose_code: "document_signature",
  external_reference: "pedido:42",
  return_url: null,
  created_at: "2026-12-19T12:00:00Z",
  expires_at: "2026-12-26T12:00:00Z",
  cancelled_at: null,
  application_id: "a",
  application_name: "ERP",
  type_label: "Documento",
  version_number: 2,
};

describe("signing requests", () => {
  it("the list names each request and its state, or says honestly that there is none", () => {
    const { unmount } = render(<Requests requests={[]} />);
    expect(screen.getByText("Nenhuma solicitação ainda")).toBeInTheDocument();
    unmount();
    render(<Requests requests={[request]} />);
    expect(screen.getByRole("link", { name: /pedido:42/ })).toHaveAttribute("href", `/console/requests/${request.id}`);
    expect(screen.getByText("Aguardando o signatário")).toBeInTheDocument();
  });

  it("the detail shows the recorded timeline and cancels only after a confirmation", async () => {
    render(<ShowRequest request={{ ...request, timeline: [{ event: "created", at: request.created_at }] }} />);
    expect(screen.getByText("Solicitação criada")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Cancelar solicitação…" }));
    expect(posted).toEqual([]);
    await userEvent.click(screen.getByRole("button", { name: "Cancelar solicitação" }));
    expect(posted[0]?.url).toBe(`/console/requests/${request.id}/cancel`);
  });

  it("shows the result as recorded, offers no download and marks it as development", () => {
    const result = {
      state: "signed",
      signedAvailable: true,
      signedSize: 4096,
      publishedAt: "2026-12-20T12:00:00Z",
      decision: "valid",
      validatedAt: "2026-12-20T12:00:00Z",
    };
    render(<ShowRequest request={{ ...request, status: "signed", timeline: [] }} result={result} />);
    expect(screen.getByText("Assinado e validado")).toBeInTheDocument();
    expect(screen.getByText("Válida")).toBeInTheDocument();
    expect(screen.getByText("Disponível (4 KB)")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /baixar/i })).toBeNull();
    expect(screen.getByText(/sem valor legal/)).toBeInTheDocument();
  });

  it("keeps a valid check apart from publication, and an unavailable file apart from an absent one", () => {
    const result = {
      state: "reconciliation",
      signedAvailable: false,
      signedSize: null,
      publishedAt: null,
      decision: "valid",
      validatedAt: "2026-12-20T12:00:00Z",
    };
    const shown = { ...request, status: "finalizing", timeline: [] };
    const { unmount } = render(<ShowRequest request={shown} result={result} />);
    expect(screen.getByText("Conferência registrada, sem publicação")).toBeInTheDocument();
    expect(screen.queryByText("Válida")).toBeNull();
    expect(screen.getByText("Não disponível")).toBeInTheDocument();
    unmount();
    render(<ShowRequest request={{ ...shown, status: "signed" }} result={{ ...result, state: "signed" }} />);
    expect(screen.getByText("Válida")).toBeInTheDocument();
    expect(screen.getByText("Indisponível no momento")).toBeInTheDocument();
  });

  it("an ended request offers no cancellation", () => {
    render(<ShowRequest request={{ ...request, status: "expired", timeline: [] }} />);
    expect(screen.queryByRole("button", { name: /Cancelar/ })).toBeNull();
  });
});

describe("suspended workspace", () => {
  it("offers only the revocation, after a confirmation", async () => {
    render(
      <Suspended
        credentials={[{ id: "c1", public_id: "abc", label: "servidor", application_id: "a1", application_name: "ERP" }]}
      />,
    );
    expect(screen.getByText("ERP · servidor")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Revogar…" }));
    expect(posted).toEqual([]);
    await userEvent.click(screen.getByRole("button", { name: "Revogar agora" }));
    expect(posted[0]?.url).toBe("/console/applications/a1/credentials/c1/revoke");
  });
});
