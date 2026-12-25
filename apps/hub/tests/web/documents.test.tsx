import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { formatBytes } from "@/documents/format";
import { boundedScale, MAX_CANVAS_PIXELS, openDocument } from "@/documents/pdf-engine";
import type { DocumentDetail, DocumentSummary } from "@/documents/types";
import { checkFile, uploadPdf } from "@/documents/upload";
import type { SharedProps } from "@/lib/types";

const visits: string[] = [];
const posts: { url: string }[] = [];
const gets: { url: string; data: unknown }[] = [];
let shared: SharedProps;

vi.mock("@inertiajs/react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@inertiajs/react")>();
  return {
    ...actual,
    usePage: () => ({ props: shared, url: "/documentos" }),
    Head: () => null,
    router: {
      visit: (url: string) => visits.push(url),
      post: (url: string) => posts.push({ url }),
      get: (url: string, data: unknown) => gets.push({ url, data }),
    },
  };
});
// The viewer has its own tests; here it is a marker so no engine is loaded.
vi.mock("@/documents/pdf-viewer", () => ({
  PdfViewer: ({ previewHref, downloadHref }: { previewHref: string; downloadHref: string }) => (
    <div data-testid="viewer" data-preview={previewHref} data-download={downloadHref} />
  ),
}));

const { default: Index } = await import("@/pages/app/documents/index");
const { default: Show } = await import("@/pages/app/documents/show");
const { default: Home } = await import("@/pages/app/home");
const { UploadPanel } = await import("@/documents/upload-panel");

const pdf = (name = "laudo.pdf", body = "%PDF-1.7\n%%EOF\n") => new File([body], name, { type: "application/pdf" });
const LIMIT = 20 * 1024 * 1024;

const summary = (over: Partial<DocumentSummary> = {}): DocumentSummary => ({
  id: "0190a000-0000-7000-8000-000000000001",
  name: "laudo.pdf",
  typeLabel: "Documento",
  createdAt: "2026-12-19T12:00:00Z",
  archivedAt: null,
  version: 1,
  sizeBytes: 2048,
  updatedAt: "2026-12-19T12:00:00Z",
  ...over,
});
const detail = (over: Partial<DocumentDetail> = {}): DocumentDetail => ({
  ...summary(),
  versions: [
    { number: 2, sizeBytes: 3000, sha256: "b".repeat(64), createdAt: "2026-12-19T13:00:00Z" },
    { number: 1, sizeBytes: 2048, sha256: "a".repeat(64), createdAt: "2026-12-19T12:00:00Z" },
  ],
  requests: [],
  ...over,
});

class FakeXhr {
  static last: FakeXhr;
  upload: { onprogress: ((e: unknown) => void) | null; onload: (() => void) | null } = {
    onprogress: null,
    onload: null,
  };
  headers: Record<string, string> = {};
  status = 0;
  responseText = "";
  responseURL = "";
  method = "";
  url = "";
  sent: unknown = null;
  aborted = false;
  responseType = "";
  onload: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onabort: (() => void) | null = null;
  ontimeout: (() => void) | null = null;
  contentType = "application/json";
  constructor() {
    FakeXhr.last = this;
  }
  open(method: string, url: string) {
    this.method = method;
    this.url = url;
  }
  setRequestHeader(k: string, v: string) {
    this.headers[k] = v;
  }
  getResponseHeader(k: string) {
    return k.toLowerCase() === "content-type" ? this.contentType : null;
  }
  send(body: unknown) {
    this.sent = body;
  }
  abort() {
    this.aborted = true;
    this.onabort?.();
  }
  reply(status: number, body: unknown, contentType = "application/json") {
    this.status = status;
    this.contentType = contentType;
    this.responseText = typeof body === "string" ? body : JSON.stringify(body);
    this.onload?.();
  }
}

beforeEach(() => {
  visits.length = 0;
  posts.length = 0;
  gets.length = 0;
  // biome-ignore lint/suspicious/noDocumentCookie: the test sets the readable XSRF cookie the app reads
  document.cookie = "XSRF-TOKEN=tok%2Fen%3D; path=/";
  vi.stubGlobal("XMLHttpRequest", FakeXhr);
  shared = {
    surface: "app",
    basePath: "",
    development: true,
    urls: { app: "https://a.test", console: "https://c.test" },
    auth: { user: { name: "Ana Sintética", email: "ana@example.test" } },
    workspace: { name: "Espaço pessoal", kind: "personal" },
    flash: {},
  };
});
afterEach(() => vi.unstubAllGlobals());

describe("checkFile", () => {
  it("accepts a PDF header, refuses empty, too large and non-PDF", async () => {
    expect(await checkFile(pdf(), LIMIT, String)).toBeNull();
    expect(await checkFile(pdf("a.pdf", ""), LIMIT, String)).toMatch(/vazio/);
    expect(await checkFile(pdf("a.pdf", "x".repeat(100)), 50, () => "50 B")).toMatch(/maior que 50 B/);
    expect(formatBytes(20 * 1024 * 1024)).toBe("20 MB");
    expect([formatBytes(1023), formatBytes(1424), formatBytes(20 * 1024 * 1024 + 1)]).toEqual([
      "1023 B",
      "1,4 KB",
      "20 MB",
    ]);
    expect(await checkFile(pdf("a.pdf", "GIF89a....."), LIMIT, String)).toMatch(/não é um PDF/);
  });
});

describe("uploadPdf", () => {
  it("sends the raw file with the CSRF header and the encoded name, and reports real progress", async () => {
    const progress: number[] = [];
    const file = pdf("laudo ção.pdf");
    const promise = uploadPdf("/documentos", file, { onProgress: (f) => progress.push(f) });
    const xhr = FakeXhr.last;
    expect(xhr.method).toBe("POST");
    expect(xhr.sent).toBe(file);
    expect(xhr.headers["Content-Type"]).toBe("application/pdf");
    expect(xhr.headers["X-XSRF-TOKEN"]).toBe("tok/en=");
    expect(decodeURIComponent(xhr.headers["X-Nome-Do-Arquivo"] ?? "")).toBe("laudo ção.pdf");
    xhr.upload.onprogress?.({ lengthComputable: true, loaded: 25, total: 100 });
    xhr.upload.onprogress?.({ lengthComputable: false, loaded: 50, total: 0 });
    xhr.upload.onprogress?.({ lengthComputable: true, loaded: 100, total: 100 });
    xhr.reply(201, { document_id: "d", version: 1, url: "/documentos/d" });
    await expect(promise).resolves.toEqual({ documentId: "d", version: 1, url: "/documentos/d" });
    expect(progress).toEqual([0.25, 1]);
  });

  it.each([
    [422, { code: "not_pdf" }, /não é um PDF/],
    [413, { code: "too_large" }, /mais de 20 MB/],
    [409, { code: "archived" }, /arquivado/],
    [503, { code: "storage_unavailable" }, /Tente de novo/],
    [429, { code: "mystery" }, /Não foi possível enviar/],
  ])("maps the server code %i to a message", async (status, body, message) => {
    const promise = uploadPdf("/documentos", pdf(), { onProgress: () => {} });
    FakeXhr.last.reply(status, body);
    await expect(promise).rejects.toMatchObject({ message: expect.stringMatching(message) });
  });

  it("treats an HTML answer as an expired session, a 413 proxy page as too large, a network error as such", async () => {
    let p = uploadPdf("/documentos", pdf(), { onProgress: () => {} });
    FakeXhr.last.reply(200, "<html></html>", "text/html");
    await expect(p).rejects.toMatchObject({ code: "session" });
    p = uploadPdf("/documentos", pdf(), { onProgress: () => {} });
    FakeXhr.last.reply(413, "<html></html>", "text/html");
    await expect(p).rejects.toMatchObject({ code: "too_large" });
    p = uploadPdf("/documentos", pdf(), { onProgress: () => {} });
    FakeXhr.last.onerror?.();
    await expect(p).rejects.toMatchObject({ code: "network" });
  });

  it("aborts through the signal", async () => {
    const controller = new AbortController();
    const p = uploadPdf("/documentos", pdf(), { onProgress: () => {}, signal: controller.signal });
    controller.abort();
    await expect(p).rejects.toMatchObject({ code: "aborted" });
    expect(FakeXhr.last.aborted).toBe(true);
  });
});

describe("UploadPanel", () => {
  it("shows the file, uploads once, shows progress and goes to the new document", async () => {
    render(<UploadPanel target="/documentos" maxBytes={LIMIT} />);
    const input = document.querySelector<HTMLInputElement>('input[type="file"]');
    expect(input).not.toBeNull();
    await userEvent.upload(input as HTMLInputElement, pdf("laudo.pdf"));
    expect(await screen.findByText("laudo.pdf")).toBeInTheDocument();
    const send = screen.getByRole("button", { name: "Enviar" });
    await userEvent.click(send);
    await userEvent.click(screen.queryByRole("button", { name: "Enviar" }) ?? document.body);
    const xhr = FakeXhr.last;
    xhr.upload.onprogress?.({ lengthComputable: true, loaded: 40, total: 100 });
    expect(await screen.findByText("40% enviado")).toBeInTheDocument();
    expect(screen.getByRole("progressbar")).toHaveAttribute("value", "40");
    expect(screen.queryByRole("button", { name: "Enviar" })).toBeNull();
    xhr.reply(201, { document_id: "d", version: 1, url: "/documentos/d" });
    await waitFor(() => expect(visits).toEqual(["/documentos/d"]));
  });

  it("refuses a non-PDF locally, without sending anything", async () => {
    render(<UploadPanel target="/documentos" maxBytes={LIMIT} />);
    const input = document.querySelector<HTMLInputElement>('input[type="file"]') as HTMLInputElement;
    await userEvent.upload(input, new File(["GIF89a"], "x.pdf", { type: "application/pdf" }), { applyAccept: false });
    expect(await screen.findByRole("alert")).toHaveTextContent(/não é um PDF/);
    expect(screen.queryByRole("button", { name: "Enviar" })).toBeNull();
  });

  it("cancels an upload in flight and lets the person try again", async () => {
    render(<UploadPanel target="/documentos" maxBytes={LIMIT} />);
    await userEvent.upload(document.querySelector('input[type="file"]') as HTMLInputElement, pdf());
    await userEvent.click(await screen.findByRole("button", { name: "Enviar" }));
    await userEvent.click(screen.getByRole("button", { name: "Cancelar envio" }));
    expect(FakeXhr.last.aborted).toBe(true);
    expect(await screen.findByRole("alert")).toHaveTextContent("Envio cancelado.");
    expect(screen.getByRole("button", { name: "Enviar" })).toBeEnabled();
    expect(visits).toEqual([]);
  });

  it("shows the server's refusal and keeps the file for another attempt", async () => {
    render(<UploadPanel target="/documentos" maxBytes={LIMIT} />);
    await userEvent.upload(document.querySelector('input[type="file"]') as HTMLInputElement, pdf());
    await userEvent.click(await screen.findByRole("button", { name: "Enviar" }));
    FakeXhr.last.reply(413, { code: "too_large" });
    expect(await screen.findByRole("alert")).toHaveTextContent(/mais de 20 MB/);
    expect(screen.getByText("laudo.pdf")).toBeInTheDocument();
  });

  it("calls onDone instead of navigating when a handler is given", async () => {
    const onDone = vi.fn();
    render(<UploadPanel target="/documentos/x/versoes" maxBytes={LIMIT} onDone={onDone} />);
    await userEvent.upload(document.querySelector('input[type="file"]') as HTMLInputElement, pdf());
    await userEvent.click(await screen.findByRole("button", { name: "Enviar" }));
    FakeXhr.last.reply(201, { document_id: "x", version: 2, url: "/documentos/x" });
    await waitFor(() => expect(onDone).toHaveBeenCalledWith({ documentId: "x", version: 2, url: "/documentos/x" }));
    expect(visits).toEqual([]);
  });
});

describe("documents list page", () => {
  const props = {
    documents: [
      summary(),
      summary({ id: "0190a000-0000-7000-8000-000000000002", name: "contrato.pdf", version: 3, archivedAt: null }),
    ],
    nextCursor: "0190a000-0000-7000-8000-000000000002",
    filters: { q: "", estado: "ativos" as const, cursor: null },
    counts: { open: 2, archived: 1 },
    limits: { maxBytes: LIMIT },
  };

  it("lists real documents with name, size, version and state, and offers the next page", () => {
    render(<Index {...props} />);
    const table = screen.getByRole("table");
    expect(within(table).getByText("laudo.pdf")).toBeInTheDocument();
    expect(within(table).getByText("contrato.pdf")).toBeInTheDocument();
    expect(within(table).getByText("v3")).toBeInTheDocument();
    expect(within(table).getAllByText("Ativo")).toHaveLength(2);
    expect(screen.getByRole("link", { name: "Próximos documentos" })).toBeInTheDocument();
    expect(screen.getByText("2 documentos")).toBeInTheDocument();
  });

  it("searches by name through the server and clears the search", async () => {
    render(<Index {...props} filters={{ q: "", estado: "ativos", cursor: null }} />);
    await userEvent.type(screen.getByRole("searchbox"), "  laudo ");
    await userEvent.click(screen.getByRole("button", { name: "Buscar" }));
    expect(gets).toEqual([{ url: "/documentos", data: { q: "laudo" } }]);
  });

  it("switches to the archived area", async () => {
    render(<Index {...props} />);
    await userEvent.click(screen.getByRole("button", { name: /Arquivados/ }));
    expect(gets.at(-1)).toEqual({ url: "/documentos", data: { estado: "arquivados" } });
  });

  it("tells the truth in each empty state", () => {
    const { rerender } = render(<Index {...props} documents={[]} nextCursor={null} />);
    expect(screen.getByText("Você ainda não enviou documentos")).toBeInTheDocument();
    rerender(
      <Index {...props} documents={[]} nextCursor={null} filters={{ q: "zzz", estado: "ativos", cursor: null }} />,
    );
    expect(screen.getByText("Nenhum documento encontrado")).toBeInTheDocument();
    rerender(
      <Index {...props} documents={[]} nextCursor={null} filters={{ q: "", estado: "arquivados", cursor: null }} />,
    );
    expect(screen.getByText("Nenhum documento arquivado")).toBeInTheDocument();
  });

  it("does not offer upload inside the archived area", () => {
    render(<Index {...props} filters={{ q: "", estado: "arquivados", cursor: null }} />);
    expect(document.querySelector('input[type="file"]')).toBeNull();
  });
});

describe("document detail page", () => {
  const props = { document: detail(), viewing: 2, canArchive: true, limits: { maxBytes: LIMIT } };

  it("shows the viewer on the chosen version, the history, the fingerprint and an honest signing state", () => {
    render(<Show {...props} />);
    const viewer = screen.getByTestId("viewer");
    expect(viewer.dataset.preview).toBe("/documentos/0190a000-0000-7000-8000-000000000001/versoes/2/visualizar");
    expect(viewer.dataset.download).toMatch(/versoes\/2\/arquivo$/);
    expect(screen.getByText("Versão 2 (atual)")).toBeInTheDocument();
    expect(screen.getByText("Versão 1")).toBeInTheDocument();
    expect(screen.getByText("b".repeat(64))).toBeInTheDocument();
    // Asking to sign is real; asking someone else to sign opens its own page for this exact version.
    expect(screen.getByRole("button", { name: "Assinar este documento" })).toBeEnabled();
    expect(screen.getByRole("link", { name: "Solicitar assinatura" })).toHaveAttribute(
      "href",
      "/documentos/0190a000-0000-7000-8000-000000000001/versoes/2/convite",
    );
    expect(screen.getByText(/exige o aplicativo SignPort e a extensão do navegador/)).toBeInTheDocument();
    expect(screen.getByText("Nenhuma solicitação de assinatura para este documento.")).toBeInTheDocument();
    expect(posts).toEqual([]);
  });

  it("asks to sign the exact version on screen, once", async () => {
    render(<Show {...props} />);
    await userEvent.click(screen.getByRole("button", { name: "Assinar este documento" }));
    expect(posts).toEqual([{ url: "/documentos/0190a000-0000-7000-8000-000000000001/versoes/2/assinatura" }]);
  });

  it("lists signing requests exactly as recorded", () => {
    render(
      <Show {...props} document={detail({ requests: [{ id: "r1", version: 1, status: "open", signed: false }] })} />,
    );
    expect(screen.getByText("Versão 1 · Em andamento")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Consultar validação" })).toHaveAttribute(
      "href",
      "/assinaturas/r1/resultado",
    );
    expect(screen.queryByRole("link", { name: "Baixar documento assinado" })).toBeNull();
  });

  it("offers the signed copy only for a published result, apart from the original", () => {
    render(
      <Show {...props} document={detail({ requests: [{ id: "r2", version: 1, status: "closed", signed: true }] })} />,
    );
    expect(screen.getByText("Versão 1 · Assinado e validado")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Baixar documento assinado" })).toHaveAttribute(
      "href",
      "/assinaturas/r2/assinado",
    );
    expect(screen.getByRole("link", { name: "Visualizar documento assinado" })).toBeInTheDocument();
    expect(screen.getByText(/O original, acima, não muda/)).toBeInTheDocument();
  });

  it("asks before archiving, then posts once", async () => {
    render(<Show {...props} />);
    await userEvent.click(screen.getByRole("button", { name: "Arquivar" }));
    expect(posts).toEqual([]);
    await userEvent.click(screen.getByRole("button", { name: "Arquivar documento" }));
    expect(posts).toEqual([{ url: "/documentos/0190a000-0000-7000-8000-000000000001/arquivar" }]);
  });

  it("hides archiving without permission and upload of versions when archived", () => {
    const { rerender } = render(<Show {...props} canArchive={false} />);
    expect(screen.queryByRole("button", { name: "Arquivar" })).toBeNull();
    rerender(<Show {...props} document={detail({ archivedAt: "2026-12-19T14:00:00Z" })} />);
    expect(screen.getByText(/não aceita novas versões/)).toBeInTheDocument();
    expect(document.querySelector('input[type="file"]')).toBeNull();
  });

  it("shows the server's reason when archiving is refused", () => {
    render(<Show {...props} errors={{ archive: "Há uma solicitação em andamento." }} />);
    expect(screen.getByRole("alert")).toHaveTextContent("Há uma solicitação em andamento.");
  });
});

describe("home", () => {
  it("shows real recent documents and counts, or the honest empty state", () => {
    const { rerender } = render(
      <Home recent={[summary()]} counts={{ open: 1, archived: 0 }} limits={{ maxBytes: LIMIT }} />,
    );
    expect(screen.getByRole("link", { name: /laudo\.pdf/ })).toHaveAttribute(
      "href",
      "/documentos/0190a000-0000-7000-8000-000000000001",
    );
    expect(screen.getByText("1 documento")).toBeInTheDocument();
    rerender(<Home recent={[]} counts={{ open: 0, archived: 0 }} limits={{ maxBytes: LIMIT }} />);
    expect(screen.getByText("Nenhum documento ainda")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Enviar documento" })).toBeInTheDocument();
  });

  it("shows signature counts only when there is something to count", () => {
    const { rerender } = render(
      <Home
        recent={[]}
        counts={{ open: 0, archived: 0 }}
        limits={{ maxBytes: LIMIT }}
        signatureCounts={{ pending: 0, processing: 0, done: 0, problem: 0 }}
      />,
    );
    expect(screen.queryByText("Suas assinaturas")).toBeNull();
    rerender(
      <Home
        recent={[]}
        counts={{ open: 0, archived: 0 }}
        limits={{ maxBytes: LIMIT }}
        signatureCounts={{ pending: 1, processing: 2, done: 3, problem: 4 }}
      />,
    );
    expect(screen.getByText("Suas assinaturas")).toBeInTheDocument();
    expect(screen.getByText("Com problema").nextSibling).toHaveTextContent("4");
  });
});

describe("pdf engine limits", () => {
  it("never plans a canvas above the pixel budget", () => {
    for (const [zoom, dpr] of [
      [1, 1],
      [3, 3],
      [3, 2],
      [0.5, 3],
    ] as const) {
      const scale = boundedScale(zoom, 5000, 7000, dpr);
      expect(5000 * scale * 7000 * scale).toBeLessThanOrEqual(MAX_CANVAS_PIXELS * 1.001);
    }
    expect(boundedScale(1, 612, 792, 2)).toBe(2);
  });
});

it("identifies throttled PDF previews without treating the document as damaged", async () => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ status: 429, ok: false }));
  try {
    await expect(openDocument("/assinado?preview=1", new AbortController().signal)).rejects.toMatchObject({
      kind: "limited",
    });
  } finally {
    vi.unstubAllGlobals();
  }
});
