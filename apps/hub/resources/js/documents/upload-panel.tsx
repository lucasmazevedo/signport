import { router } from "@inertiajs/react";
import { FileText, Upload, X } from "lucide-react";
import { type DragEvent, useCallback, useEffect, useId, useRef, useState } from "react";
import { t } from "@/i18n/pt-BR";
import { cn } from "@/lib/cn";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";
import { formatBytes, formatLimit } from "./format";
import { checkFile, type UploadFailure, type UploadResult, uploadPdf } from "./upload";

type Phase = "idle" | "ready" | "uploading" | "saving";

/**
 * Chooses or receives one PDF and sends it to `target` with real progress, a cancel button and a clear error. The
 * button is off while the file is in flight, so a second click cannot send it twice; leaving the page asks first.
 */
export function UploadPanel({
  target,
  maxBytes,
  onDone,
  title,
  hint,
  submitLabel = t.documents.sendFile,
}: {
  target: string;
  maxBytes: number;
  onDone?: (result: UploadResult) => void;
  title?: string;
  hint?: string;
  submitLabel?: string;
}) {
  const inputId = useId();
  const input = useRef<HTMLInputElement>(null);
  const controller = useRef<AbortController | null>(null);
  const busy = useRef(false);
  const [phase, setPhase] = useState<Phase>("idle");
  const [file, setFile] = useState<File | null>(null);
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);

  const uploading = phase === "uploading" || phase === "saving";
  useEffect(() => {
    if (!uploading) return;
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [uploading]);
  useEffect(() => () => controller.current?.abort(), []);

  const choose = useCallback(
    async (picked: File | undefined) => {
      if (!picked || busy.current) return;
      setError(null);
      const problem = await checkFile(picked, maxBytes, formatLimit);
      if (problem) {
        setFile(null);
        setPhase("idle");
        setError(problem);
        return;
      }
      setFile(picked);
      setPhase("ready");
    },
    [maxBytes],
  );

  const send = async () => {
    if (!file || busy.current) return;
    busy.current = true;
    setError(null);
    setProgress(0);
    setPhase("uploading");
    controller.current = new AbortController();
    try {
      const result = await uploadPdf(target, file, {
        onProgress: setProgress,
        onSent: () => setPhase("saving"),
        signal: controller.current.signal,
      });
      if (onDone) onDone(result);
      else router.visit(result.url);
    } catch (failure) {
      const known = failure as Partial<UploadFailure>;
      setError(known.message ?? t.documents.errors.generic ?? "");
      setPhase("ready");
      busy.current = false;
    }
  };

  const cancel = () => controller.current?.abort();
  const clear = () => {
    setFile(null);
    setError(null);
    setPhase("idle");
    if (input.current) input.current.value = "";
  };

  const onDrop = (event: DragEvent<HTMLElement>) => {
    event.preventDefault();
    setDragging(false);
    if (uploading) return;
    const files = event.dataTransfer.files;
    if (files.length > 1) {
      setError(t.documents.errors.generic ?? "");
      return;
    }
    void choose(files[0]);
  };

  const percent = Math.round(progress * 100);
  return (
    <section
      aria-label={title ?? t.documents.upload}
      onDragEnter={(e) => {
        e.preventDefault();
        if (!uploading) setDragging(true);
      }}
      onDragOver={(e) => e.preventDefault()}
      onDragLeave={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setDragging(false);
      }}
      onDrop={onDrop}
      className={cn(
        "rounded-panel border-2 border-dashed bg-surface p-5 transition-colors",
        dragging ? "border-brand bg-brand-soft" : "border-line-strong",
      )}
    >
      {title ? <h2 className="mb-1 text-base font-semibold">{title}</h2> : null}
      <p className="mb-4 text-sm text-ink-muted">
        {dragging ? t.documents.dropHere : (hint ?? t.documents.uploadHint)}
      </p>
      <input
        ref={input}
        id={inputId}
        type="file"
        accept="application/pdf,.pdf"
        className="sr-only"
        tabIndex={-1}
        aria-hidden
        disabled={uploading}
        onChange={(e) => void choose(e.target.files?.[0])}
      />
      {error ? (
        <Alert tone="danger" className="mb-4">
          {error}
        </Alert>
      ) : null}
      {file ? (
        <div className="mb-4 flex items-center gap-3 rounded-control border border-line bg-canvas px-3 py-2.5">
          <FileText aria-hidden className="size-5 shrink-0 text-brand" />
          <div className="min-w-0 flex-1">
            <p className="truncate text-sm font-medium">{file.name}</p>
            <p className="text-xs text-ink-muted">{t.documents.fileInfo(formatBytes(file.size))}</p>
          </div>
          {!uploading ? (
            <button
              type="button"
              aria-label={t.documents.removeFile}
              onClick={clear}
              className="grid size-8 place-items-center rounded-control text-ink-muted hover:bg-surface"
            >
              <X aria-hidden className="size-4" />
            </button>
          ) : null}
        </div>
      ) : null}
      {uploading ? (
        <div className="mb-4">
          <progress
            value={phase === "saving" ? undefined : percent}
            max={100}
            aria-label={t.documents.sending}
            className="h-2 w-full overflow-hidden rounded-full [&::-moz-progress-bar]:bg-brand [&::-webkit-progress-bar]:bg-line [&::-webkit-progress-value]:bg-brand"
          />
          <p role="status" aria-live="polite" className="mt-1.5 text-sm text-ink-muted">
            {phase === "saving" ? t.documents.processing : t.documents.progress(percent)}
          </p>
        </div>
      ) : null}
      <div className="flex flex-wrap gap-2">
        {uploading ? (
          <Button variant="secondary" onClick={cancel} disabled={phase === "saving"}>
            {t.documents.cancelUpload}
          </Button>
        ) : (
          <>
            <Button variant={file ? "secondary" : "primary"} onClick={() => input.current?.click()}>
              <Upload aria-hidden className="size-4" />
              {file ? t.documents.chooseAnother : t.documents.chooseFile}
            </Button>
            {file ? (
              <Button onClick={() => void send()} disabled={uploading}>
                {submitLabel}
              </Button>
            ) : null}
          </>
        )}
      </div>
    </section>
  );
}
