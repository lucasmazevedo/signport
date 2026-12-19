/** Upload of one PDF as the raw request body, with the real progress of the bytes sent and the way to cancel it. */
import { t } from "@/i18n/pt-BR";

export type UploadResult = { documentId: string; version: number; url: string };
export type UploadFailure = { code: string; message: string };

const PDF_HEADER = [0x25, 0x50, 0x44, 0x46, 0x2d]; // "%PDF-"

/** The server's own words for a code it answered with; anything else is the generic text. */
export function messageFor(code: string): string {
  return t.documents.errors[code] ?? t.documents.errors.generic ?? "";
}

/** A quick look before sending: the name, the size and the first bytes. The server checks again; it is the authority. */
export async function checkFile(
  file: File,
  maxBytes: number,
  formatLimit: (n: number) => string,
): Promise<string | null> {
  if (file.size === 0) return messageFor("empty");
  if (file.size > maxBytes) return t.documents.tooLargeLocal(formatLimit(maxBytes));
  const head = new Uint8Array(await file.slice(0, PDF_HEADER.length).arrayBuffer());
  return PDF_HEADER.every((byte, i) => head[i] === byte) ? null : messageFor("not_pdf");
}

function xsrfToken(): string {
  const match = /(?:^|;\s*)XSRF-TOKEN=([^;]*)/.exec(document.cookie);
  return match?.[1] ? decodeURIComponent(match[1]) : "";
}

/**
 * POSTs the file to `url`. `onProgress` receives real bytes sent (0..1); the promise rejects with an UploadFailure.
 * XMLHttpRequest is used because fetch cannot report upload progress.
 */
export function uploadPdf(
  url: string,
  file: File,
  { onProgress, onSent, signal }: { onProgress: (fraction: number) => void; onSent?: () => void; signal?: AbortSignal },
): Promise<UploadResult> {
  return new Promise((resolve, reject) => {
    const fail = (code: string) => reject({ code, message: messageFor(code) } satisfies UploadFailure);
    if (signal?.aborted) return fail("aborted");
    const xhr = new XMLHttpRequest();
    xhr.open("POST", url);
    xhr.responseType = "text";
    xhr.setRequestHeader("Content-Type", "application/pdf");
    xhr.setRequestHeader("Accept", "application/json");
    xhr.setRequestHeader("X-Nome-Do-Arquivo", encodeURIComponent(file.name));
    xhr.setRequestHeader("X-XSRF-TOKEN", xsrfToken());
    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable && event.total > 0) onProgress(Math.min(1, event.loaded / event.total));
    };
    xhr.upload.onload = () => {
      onProgress(1);
      onSent?.();
    };
    xhr.onerror = () => fail("network");
    xhr.ontimeout = () => fail("network");
    xhr.onabort = () => fail("aborted");
    xhr.onload = () => {
      const json = /^application\/json/.test(xhr.getResponseHeader("Content-Type") ?? "")
        ? safeJson(xhr.responseText)
        : null;
      if (xhr.status === 201 && json && typeof json.document_id === "string" && typeof json.url === "string") {
        return resolve({ documentId: json.document_id, version: Number(json.version) || 1, url: json.url });
      }
      if (json && typeof json.code === "string") return fail(json.code);
      // A page that is not JSON is the sign-in (the session ended) or an error page of a proxy or of the framework.
      if (xhr.status === 413) return fail("too_large");
      if (xhr.status === 429) return fail("rate_limited");
      if (xhr.status === 403 || xhr.responseURL.includes("/entrar") || xhr.status === 200) return fail("session");
      return fail("generic");
    };
    signal?.addEventListener("abort", () => xhr.abort(), { once: true });
    xhr.send(file);
  });
}

function safeJson(text: string): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(text);
    return value && typeof value === "object" ? (value as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}
