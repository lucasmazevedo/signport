import { ChevronLeft, ChevronRight, Download, FileWarning, Maximize2, ZoomIn, ZoomOut } from "lucide-react";
import type { PDFDocumentProxy, RenderTask } from "pdfjs-dist";
import { useEffect, useRef, useState } from "react";
import { t } from "@/i18n/pt-BR";
import { Button } from "@/ui/button";
import { boundedScale, MAX_ZOOM, MIN_ZOOM, OpenError, type OpenFailure, openDocument } from "./pdf-engine";

type State = { status: "loading" } | { status: "ready"; pages: number } | { status: "failed"; kind: OpenFailure };

const STEP = 0.25;

/**
 * Shows one version of a document on a canvas, one page at a time (so memory stays bounded whatever the page count),
 * with previous/next, page number, zoom and fit to width. If anything fails it says so and offers the download, which
 * is authorized and verified on its own. The bytes of the document are never changed.
 */
export function PdfViewer({
  previewHref,
  downloadHref,
  name,
  toolbarDownload = true,
}: {
  previewHref: string;
  downloadHref: string;
  name: string;
  /** False where the page offers the same file as its main action. */
  toolbarDownload?: boolean;
}) {
  const frame = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const pdf = useRef<PDFDocumentProxy | null>(null);
  const [state, setState] = useState<State>({ status: "loading" });
  const [page, setPage] = useState(1);
  const [pageInput, setPageInput] = useState("1");
  const [zoom, setZoom] = useState<number | "fit">("fit");
  // The scale that "fit to width" resolved to for the page on screen: shown to the reader and where zooming starts.
  const [fitted, setFitted] = useState<number | null>(null);
  const [width, setWidth] = useState(0);
  const [drawing, setDrawing] = useState(false);

  // Open the version; destroy the document and free the canvas when the version changes or the viewer goes away.
  useEffect(() => {
    const abort = new AbortController();
    setState({ status: "loading" });
    setPage(1);
    setPageInput("1");
    setZoom("fit");
    setFitted(null);
    openDocument(previewHref, abort.signal)
      .then((document) => {
        if (abort.signal.aborted) return void document.loadingTask.destroy();
        pdf.current = document;
        setState({ status: "ready", pages: document.numPages });
      })
      .catch((error: unknown) => {
        if (abort.signal.aborted) return;
        setState({ status: "failed", kind: error instanceof OpenError ? error.kind : "unreadable" });
      });
    return () => {
      abort.abort();
      const element = canvas.current;
      if (element) {
        element.width = 0;
        element.height = 0;
      }
      void pdf.current?.loadingTask.destroy();
      pdf.current = null;
    };
  }, [previewHref]);

  useEffect(() => {
    const element = frame.current;
    if (!element || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(([entry]) => setWidth(Math.floor(entry?.contentRect.width ?? 0)));
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  // Draw the current page. A newer request cancels the older one, so at most one page is ever being drawn.
  const ready = state.status === "ready";
  useEffect(() => {
    const document = pdf.current;
    const element = canvas.current;
    if (!ready || !document || !element || width === 0) return;
    let task: RenderTask | null = null;
    let cancelled = false;
    setDrawing(true);
    document
      .getPage(page)
      .then(async (current) => {
        if (cancelled) return;
        const base = current.getViewport({ scale: 1 });
        const wanted = zoom === "fit" ? Math.min(MAX_ZOOM, Math.max(0.25, (width - 2) / base.width)) : zoom;
        if (zoom === "fit") setFitted(wanted);
        const scale = boundedScale(wanted, base.width, base.height, window.devicePixelRatio || 1);
        const viewport = current.getViewport({ scale });
        element.width = Math.floor(viewport.width);
        element.height = Math.floor(viewport.height);
        // CSS size is the device-independent size; the bitmap may be denser.
        element.style.width = `${Math.floor(base.width * wanted)}px`;
        element.style.height = `${Math.floor(base.height * wanted)}px`;
        const context = element.getContext("2d");
        if (!context) throw new OpenError("unreadable");
        task = current.render({ canvasContext: context, canvas: element, viewport });
        await task.promise;
        current.cleanup();
      })
      .catch((error: unknown) => {
        if (cancelled || (error instanceof Error && error.name === "RenderingCancelledException")) return;
        setState({ status: "failed", kind: "unreadable" });
      })
      .finally(() => {
        if (!cancelled) setDrawing(false);
      });
    return () => {
      cancelled = true;
      task?.cancel();
    };
  }, [ready, page, zoom, width]);

  const pages = state.status === "ready" ? state.pages : 0;
  const go = (next: number) => {
    const bounded = Math.min(Math.max(1, next), Math.max(1, pages));
    setPage(bounded);
    setPageInput(String(bounded));
  };
  const zoomBy = (delta: number) => {
    const current = zoom === "fit" ? (fitted ?? 1) : zoom;
    setZoom(Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, Math.round((current + delta) * 100) / 100)));
  };
  const shown = zoom === "fit" ? fitted : zoom;
  const percent = shown === null ? null : Math.round(shown * 100);

  if (state.status === "failed") {
    const message =
      state.kind === "limited"
        ? [t.documents.viewer.limitedTitle, t.documents.viewer.limitedBody]
        : state.kind === "password"
          ? [t.documents.viewer.passwordTitle, t.documents.viewer.passwordBody]
          : state.kind === "unavailable"
            ? [t.documents.viewer.unavailableTitle, t.documents.viewer.unavailableBody]
            : [t.documents.viewer.failedTitle, t.documents.viewer.failedBody];
    return (
      <div
        role="alert"
        className="flex flex-col items-center rounded-panel border border-line bg-surface px-6 py-12 text-center"
      >
        <span className="mb-3 grid size-11 place-items-center rounded-full bg-notice-soft text-notice">
          <FileWarning aria-hidden className="size-5" />
        </span>
        <h2 className="text-base font-semibold">{message[0]}</h2>
        <p className="mt-1 max-w-md text-ink-muted">{message[1]}</p>
        {state.kind === "unavailable" || state.kind === "limited" ? null : (
          <Button asChild className="mt-5">
            <a href={downloadHref}>
              <Download aria-hidden className="size-4" />
              {t.documents.viewer.download}
            </a>
          </Button>
        )}
      </div>
    );
  }

  return (
    <section
      aria-label={`${t.documents.viewer.label}: ${name}`}
      className="overflow-hidden rounded-panel border border-line bg-surface"
    >
      <div className="flex flex-wrap items-center gap-1.5 border-b border-line bg-canvas px-2 py-1.5">
        <Button
          variant="ghost"
          className="size-9 px-0"
          aria-label={t.documents.viewer.previous}
          disabled={!ready || page <= 1}
          onClick={() => go(page - 1)}
        >
          <ChevronLeft aria-hidden className="size-4" />
        </Button>
        <form
          className="flex items-center gap-1.5 text-sm"
          onSubmit={(e) => {
            e.preventDefault();
            const typed = Number.parseInt(pageInput, 10);
            go(Number.isFinite(typed) ? typed : page);
          }}
        >
          <label htmlFor="pdf-page" className="sr-only">
            {t.documents.viewer.page}
          </label>
          <input
            id="pdf-page"
            inputMode="numeric"
            value={pageInput}
            disabled={!ready}
            onChange={(e) => setPageInput(e.target.value.replace(/\D/g, "").slice(0, 5))}
            onBlur={() => setPageInput(String(page))}
            className="h-9 w-14 rounded-control border border-line-strong bg-surface px-2 text-center"
          />
          <span className="text-ink-muted">{ready ? t.documents.viewer.of(pages) : ""}</span>
        </form>
        <Button
          variant="ghost"
          className="size-9 px-0"
          aria-label={t.documents.viewer.next}
          disabled={!ready || page >= pages}
          onClick={() => go(page + 1)}
        >
          <ChevronRight aria-hidden className="size-4" />
        </Button>
        <span className="mx-1 hidden h-5 w-px bg-line sm:block" aria-hidden />
        <Button
          variant="ghost"
          className="size-9 px-0"
          aria-label={t.documents.viewer.zoomOut}
          disabled={!ready}
          onClick={() => zoomBy(-STEP)}
        >
          <ZoomOut aria-hidden className="size-4" />
        </Button>
        <span className="min-w-12 text-center text-sm tabular-nums text-ink-muted" aria-live="polite">
          {percent === null ? "—" : t.documents.viewer.zoomLevel(percent)}
        </span>
        <Button
          variant="ghost"
          className="size-9 px-0"
          aria-label={t.documents.viewer.zoomIn}
          disabled={!ready}
          onClick={() => zoomBy(STEP)}
        >
          <ZoomIn aria-hidden className="size-4" />
        </Button>
        <Button
          variant="ghost"
          className="h-9 px-2.5"
          disabled={!ready}
          aria-pressed={zoom === "fit"}
          onClick={() => setZoom("fit")}
        >
          <Maximize2 aria-hidden className="size-4" />
          <span className="hidden sm:inline">{t.documents.viewer.fitWidth}</span>
          <span className="sr-only sm:hidden">{t.documents.viewer.fitWidth}</span>
        </Button>
        {toolbarDownload ? (
          <Button asChild variant="ghost" className="ml-auto h-9 px-2.5">
            <a href={downloadHref}>
              <Download aria-hidden className="size-4" />
              <span className="hidden sm:inline">{t.documents.viewer.download}</span>
              <span className="sr-only sm:hidden">{t.documents.viewer.download}</span>
            </a>
          </Button>
        ) : null}
      </div>
      <div ref={frame} className="relative max-h-[75vh] min-h-72 overflow-auto bg-ink/5 p-3 sm:p-4">
        {state.status === "loading" ? (
          <div
            role="status"
            aria-label={t.documents.viewer.loading}
            className="mx-auto aspect-[1/1.3] w-full max-w-xl animate-pulse rounded-control bg-line"
          />
        ) : null}
        <canvas
          ref={canvas}
          role="img"
          aria-label={`${name} — ${t.documents.viewer.page} ${page}`}
          className={ready ? "mx-auto block bg-white shadow-sm" : "hidden"}
        />
        {ready && drawing ? (
          <p role="status" className="sr-only">
            {t.documents.viewer.rendering}
          </p>
        ) : null}
      </div>
    </section>
  );
}
