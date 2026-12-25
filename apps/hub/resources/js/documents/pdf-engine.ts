/**
 * The only place that touches pdf.js. It is loaded when a document is opened, never with the first page of the App, and
 * it is configured to do nothing that a document could use against the reader:
 *  - the worker and every data file (standard fonts, character maps, ICC profiles, JBIG2 and JPEG 2000 fallbacks) are
 *    hosted by this server under /build/pdfjs/<version>/ (the worker is delivered by /pdfjs-worker/<version>.js, with its
 *    own Content-Security-Policy); nothing comes from a CDN;
 *  - pages are drawn on a canvas only: no text layer, no annotation layer, so a link in a document is never a link;
 *  - no document script runs (the scripting sandbox is not loaded) and XFA forms are off;
 *  - WebAssembly is off (the CSP does not allow it); glyphs are drawn as paths, which needs no font loading;
 *  - the viewer fetches nothing that the document names: it hands pdf.js bytes, not a URL.
 */
import type { PDFDocumentProxy } from "pdfjs-dist";

/** Pixels of one canvas, whatever the zoom or the screen: a page never draws more than this. */
export const MAX_CANVAS_PIXELS = 16_000_000;
/** Pixels of one decoded image inside a document; larger images are skipped by the engine. */
export const MAX_IMAGE_PIXELS = 16_000_000;
/** The document is the same size as the stored file: refuse anything larger than the upload limit plus a margin. */
export const MAX_DOCUMENT_BYTES = 21 * 1024 * 1024;
export const MIN_ZOOM = 0.5;
export const MAX_ZOOM = 3;

export type OpenFailure = "limited" | "password" | "unavailable" | "unreadable";

export class OpenError extends Error {
  constructor(readonly kind: OpenFailure) {
    super(kind);
  }
}

export type Engine = Awaited<ReturnType<typeof load>>;

async function load() {
  const pdfjs = await import("pdfjs-dist");
  // Always this origin's /build/: in development the Vite server is another origin, and a worker must be same-origin.
  const base = `/build/pdfjs/${pdfjs.version}/`;
  // The worker comes from a Hub route, not from the static files: its own response carries its security policy.
  pdfjs.GlobalWorkerOptions.workerSrc = `/pdfjs-worker/${pdfjs.version}.js`;
  return { pdfjs, base };
}

let engine: Promise<Engine> | null = null;
export function loadEngine(): Promise<Engine> {
  engine ??= load().catch((error: unknown) => {
    engine = null;
    throw error;
  });
  return engine;
}

/** Fetches the authorized bytes of a version and opens them. The caller owns the result and must destroy it. */
export async function openDocument(href: string, signal: AbortSignal): Promise<PDFDocumentProxy> {
  let response: Response;
  try {
    response = await fetch(href, {
      credentials: "same-origin",
      cache: "no-store",
      signal,
      headers: { Accept: "application/pdf" },
    });
  } catch (error) {
    if (signal.aborted) throw error;
    throw new OpenError("unavailable");
  }
  if (response.status === 429) throw new OpenError("limited");
  if (response.status === 503) throw new OpenError("unavailable");
  if (!response.ok || !/^application\/pdf/.test(response.headers.get("Content-Type") ?? ""))
    throw new OpenError("unreadable");
  const declared = Number(response.headers.get("Content-Length") ?? 0);
  if (declared > MAX_DOCUMENT_BYTES) throw new OpenError("unreadable");
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_DOCUMENT_BYTES) throw new OpenError("unreadable");
  const { pdfjs, base } = await loadEngine();
  try {
    return await pdfjs.getDocument({
      data: bytes,
      cMapUrl: `${base}cmaps/`,
      cMapPacked: true,
      standardFontDataUrl: `${base}standard_fonts/`,
      iccUrl: `${base}iccs/`,
      wasmUrl: `${base}wasm/`,
      useWorkerFetch: true,
      useWasm: false,
      useSystemFonts: false,
      disableFontFace: true,
      enableXfa: false,
      isOffscreenCanvasSupported: false,
      stopAtErrors: false,
      maxImageSize: MAX_IMAGE_PIXELS,
      canvasMaxAreaInBytes: MAX_CANVAS_PIXELS * 4,
      disableAutoFetch: true,
      disableStream: true,
      disableRange: true,
      verbosity: 0,
    }).promise;
  } catch (error) {
    if (error instanceof Error && error.name === "PasswordException") throw new OpenError("password");
    throw new OpenError("unreadable");
  }
}

/** The scale that draws a page of `width` x `height` points at `wanted`, never beyond the canvas pixel limit. */
export function boundedScale(wanted: number, width: number, height: number, devicePixelRatio: number): number {
  const ratio = Math.max(1, Math.min(3, devicePixelRatio));
  const area = width * height * (wanted * ratio) ** 2;
  return area <= MAX_CANVAS_PIXELS ? wanted * ratio : Math.sqrt(MAX_CANVAS_PIXELS / (width * height));
}
