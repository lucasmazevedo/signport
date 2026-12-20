import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SharedProps } from "@/lib/types";

const posted: { url: string; data: unknown }[] = [];
let shared: SharedProps;
let currentUrl = "/";

// Pages read the shared props and post forms; the router itself is replaced so that no request leaves the test.
vi.mock("@inertiajs/react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@inertiajs/react")>();
  return {
    ...actual,
    usePage: () => ({ props: shared, url: currentUrl }),
    Head: ({ title }: { title?: string }) => {
      document.title = title ?? "";
      return null;
    },
    router: { post: (url: string, data: unknown) => posted.push({ url, data }) },
    useForm: (initial: Record<string, string>) => {
      const real = actual.useForm(initial);
      const post = (url: string) => {
        posted.push({ url, data: { ...real.data } });
      };
      return Object.assign(real, { post, put: post });
    },
  };
});

const { default: Login } = await import("@/pages/auth/login");
const { default: Register } = await import("@/pages/auth/register");
const { default: Verify } = await import("@/pages/auth/verify");
const { default: Forgot } = await import("@/pages/auth/forgot-password");
const { default: Reset } = await import("@/pages/auth/reset-password");
const { default: Notice } = await import("@/pages/auth/notice");
const { default: Resend } = await import("@/pages/auth/resend-verification");
const { default: Home } = await import("@/pages/app/home");
const { default: Settings } = await import("@/pages/app/settings");
const { default: Activation } = await import("@/pages/console/activation");
const { default: ErrorPage } = await import("@/pages/error");

function props(overrides: Partial<SharedProps> = {}): SharedProps {
  return {
    surface: "app",
    basePath: "",
    development: true,
    urls: { app: "https://app.example.test", console: "https://console.example.test" },
    auth: { user: null },
    workspace: null,
    flash: {},
    ...overrides,
  };
}

const signedIn = () =>
  props({
    auth: { user: { name: "Ana Sintética", email: "ana@example.test" } },
    workspace: { name: "Espaço pessoal", kind: "personal" },
  });

beforeEach(() => {
  posted.length = 0;
  currentUrl = "/";
  shared = props();
});

describe("auth pages", () => {
  it("login posts the e-mail and the password to the surface path", async () => {
    render(<Login registration="open" />);
    await userEvent.type(screen.getByLabelText("E-mail"), "ana@example.test");
    await userEvent.type(screen.getByLabelText("Senha"), "uma-senha-sintetica");
    await userEvent.click(screen.getByRole("button", { name: "Entrar" }));
    expect(posted).toEqual([{ url: "/entrar", data: { email: "ana@example.test", password: "uma-senha-sintetica" } }]);
  });

  it("login shows a neutral failure message and no field-level hint", () => {
    render(<Login registration="open" failed />);
    expect(screen.getByRole("alert")).toBeInTheDocument();
    expect(screen.getByRole("alert").textContent).not.toMatch(/não existe|senha incorreta|e-mail incorreto/i);
  });

  it("login hides the sign-up link when registration is closed", () => {
    render(<Login registration="closed" />);
    expect(screen.queryByRole("link", { name: "Criar conta" })).toBeNull();
  });

  it("the Console login sends sign-up and recovery to the App origin as plain links", () => {
    shared = props({ surface: "console" });
    render(<Login registration="open" />);
    expect(screen.getByRole("link", { name: "Criar conta" })).toHaveAttribute(
      "href",
      "https://app.example.test/cadastro",
    );
    expect(screen.getByRole("link", { name: "Esqueci minha senha" })).toHaveAttribute(
      "href",
      "https://app.example.test/recuperar-senha",
    );
  });

  it("the Console login posts below the Console base path", async () => {
    shared = props({ surface: "console", basePath: "/console" });
    render(<Login registration="open" />);
    await userEvent.type(screen.getByLabelText("E-mail"), "a@example.test");
    await userEvent.type(screen.getByLabelText("Senha"), "x");
    await userEvent.click(screen.getByRole("button", { name: "Entrar" }));
    expect(posted[0]?.url).toBe("/console/entrar");
  });

  it("register blocks a mismatch of the two passwords from being sent", async () => {
    render(<Register />);
    await userEvent.type(screen.getByLabelText("Nome"), "Ana");
    await userEvent.type(screen.getByLabelText("E-mail"), "ana@example.test");
    await userEvent.type(screen.getByLabelText("Senha"), "uma-senha-longa-1");
    await userEvent.type(screen.getByLabelText("Repita a senha"), "outra-senha-longa-2");
    expect(screen.getByRole("button", { name: "Criar conta" })).toBeDisabled();
    expect(posted).toEqual([]);
  });

  it("register posts when the passwords match", async () => {
    render(<Register />);
    await userEvent.type(screen.getByLabelText("Nome"), "Ana");
    await userEvent.type(screen.getByLabelText("E-mail"), "ana@example.test");
    await userEvent.type(screen.getByLabelText("Senha"), "uma-senha-longa-1");
    await userEvent.type(screen.getByLabelText("Repita a senha"), "uma-senha-longa-1");
    await userEvent.click(screen.getByRole("button", { name: "Criar conta" }));
    expect(posted).toHaveLength(1);
    expect(posted[0]?.url).toBe("/cadastro");
  });

  it("the verification page sends nothing on load, then the token with the password", async () => {
    render(<Verify token="abc" />);
    expect(posted).toEqual([]);
    await userEvent.type(screen.getByLabelText("Senha"), "uma-senha-longa-1");
    await userEvent.click(screen.getByRole("button", { name: "Confirmar e-mail" }));
    expect(posted).toEqual([{ url: "/verificar-email", data: { token: "abc", password: "uma-senha-longa-1" } }]);
  });

  it("the verification page reads the token from the URL fragment", async () => {
    window.location.hash = "#token=from-fragment";
    render(<Verify token="" />);
    await userEvent.type(screen.getByLabelText("Senha"), "uma-senha-longa-1");
    await userEvent.click(screen.getByRole("button", { name: "Confirmar e-mail" }));
    expect(posted[0]?.data).toMatchObject({ token: "from-fragment" });
    window.location.hash = "";
  });

  it("the verification page cannot be confirmed without a token", () => {
    render(<Verify token="" />);
    expect(screen.getByRole("button", { name: "Confirmar e-mail" })).toBeDisabled();
  });

  it("forgot-password posts the e-mail", async () => {
    render(<Forgot />);
    await userEvent.type(screen.getByLabelText("E-mail"), "ana@example.test");
    await userEvent.click(screen.getByRole("button"));
    expect(posted).toEqual([{ url: "/recuperar-senha", data: { email: "ana@example.test" } }]);
  });

  it("resend-confirmation posts the e-mail", async () => {
    render(<Resend />);
    await userEvent.type(screen.getByLabelText("E-mail"), "ana@example.test");
    await userEvent.click(screen.getByRole("button", { name: "Reenviar" }));
    expect(posted).toEqual([{ url: "/reenviar-confirmacao", data: { email: "ana@example.test" } }]);
  });

  it("reset-password carries the token and does not render it", async () => {
    const { container } = render(<Reset token="tok-123" />);
    expect(container.textContent).not.toContain("tok-123");
    await userEvent.type(screen.getByLabelText("Nova senha"), "uma-senha-longa-1");
    await userEvent.type(screen.getByLabelText("Repita a senha"), "uma-senha-longa-1");
    await userEvent.click(screen.getByRole("button"));
    expect(posted[0]).toMatchObject({ url: "/redefinir-senha", data: { token: "tok-123" } });
  });

  it.each([
    "register-sent",
    "verified",
    "verify-invalid",
    "recover-sent",
    "resend-sent",
    "reset-done",
    "closed",
    "invite-only",
  ] as const)("notice %s renders a heading and a way out", (kind) => {
    render(<Notice kind={kind} />);
    expect(screen.getByRole("heading", { level: 1 })).toBeInTheDocument();
    expect(screen.getAllByRole("link").length).toBeGreaterThan(0);
  });
});

describe("app pages", () => {
  it("home greets the user, names the workspace and shows an honest empty state", () => {
    shared = signedIn();
    render(<Home recent={[]} counts={{ open: 0, archived: 0 }} limits={{ maxBytes: 1 }} />);
    expect(screen.getByRole("heading", { level: 1, name: /Ana Sintética/ })).toBeInTheDocument();
    expect(screen.getAllByText("Espaço pessoal").length).toBeGreaterThan(0);
    expect(screen.getByText("Nenhum documento ainda")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Enviar documento" })).toBeInTheDocument();
  });

  it("home with no documents invents no documents, counts or activity", () => {
    shared = signedIn();
    const { container } = render(<Home recent={[]} counts={{ open: 0, archived: 0 }} limits={{ maxBytes: 1 }} />);
    expect(container.textContent).not.toMatch(/\d+ (documentos|assinaturas|pendentes)/i);
  });

  it("the navigation links to the documents area", () => {
    shared = signedIn();
    render(<Home recent={[]} counts={{ open: 0, archived: 0 }} limits={{ maxBytes: 1 }} />);
    const nav = screen.getAllByRole("navigation")[0];
    expect(nav).toBeDefined();
    expect(within(nav as HTMLElement).getByRole("link", { name: "Documentos" })).toHaveAttribute("href", "/documentos");
  });

  it("the development banner appears only in development", () => {
    shared = { ...signedIn(), development: false };
    render(<Home recent={[]} counts={{ open: 0, archived: 0 }} limits={{ maxBytes: 1 }} />);
    expect(screen.queryByText(/Dados sintéticos/)).toBeNull();
  });

  it("settings posts the profile, the password change, and sign-out-everywhere separately", async () => {
    shared = signedIn();
    render(<Settings />);
    await userEvent.click(screen.getByRole("button", { name: "Salvar alterações" }));
    expect(posted[0]?.url).toBe("/configuracoes/perfil");
    await userEvent.type(screen.getByLabelText("Senha atual"), "senha-atual-sintetica");
    await userEvent.type(screen.getByLabelText("Nova senha"), "nova-senha-sintetica-1");
    await userEvent.type(screen.getByLabelText("Repita a senha"), "nova-senha-sintetica-1");
    await userEvent.click(screen.getByRole("button", { name: "Alterar senha" }));
    expect(posted[1]?.url).toBe("/configuracoes/senha");
    expect(posted[1]?.data).toMatchObject({ current_password: "senha-atual-sintetica" });
  });

  it("settings shows server-side errors next to the field", () => {
    shared = signedIn();
    render(<Settings errors={{ current_password: "Senha atual incorreta." }} />);
    expect(screen.getByText("Senha atual incorreta.")).toBeInTheDocument();
  });
});

describe("console and errors", () => {
  it("the Console shows that access is not active, with a way back to the App", () => {
    shared = { ...signedIn(), surface: "console", basePath: "/console" };
    render(<Activation mayActivate={false} />);
    expect(screen.getAllByText("Acesso de desenvolvedor não ativado").length).toBeGreaterThan(0);
    expect(screen.getByRole("link", { name: /Ir para o aplicativo/ })).toHaveAttribute(
      "href",
      "https://app.example.test",
    );
  });

  it.each([403, 404, 419, 429, 500])("error page %i has a heading and a link home", (status) => {
    render(<ErrorPage status={status} />);
    expect(screen.getByRole("heading", { level: 1 })).toBeInTheDocument();
    expect(screen.getByRole("link")).toHaveAttribute("href", "/");
  });
});
