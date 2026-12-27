import { Link } from "@inertiajs/react";
import {
  ArrowLeft,
  CircleAlert,
  CircleCheck,
  Clock,
  Download,
  FlaskConical,
  Loader2,
  ShieldQuestion,
  XCircle,
} from "lucide-react";
import { formatBytes, formatDateTime } from "@/documents/format";
import { PdfViewer } from "@/documents/pdf-viewer";
import type { ResultView } from "@/documents/types";
import { t } from "@/i18n/pt-BR";
import { AppLayout } from "@/layouts/app-layout";
import { cn } from "@/lib/cn";
import { useBase } from "@/lib/paths";
import { useResultPoll } from "@/lib/use-result-poll";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";

type Props = { result: ResultView };

const pending = { icon: Clock, spin: false, tone: "bg-canvas text-ink-muted" };
const look: Record<string, { icon: typeof Clock; tone: string; spin?: boolean }> = {
  awaiting_signature: pending,
  received: { icon: Loader2, tone: "bg-brand-soft text-brand-strong", spin: true },
  processing: { icon: Loader2, tone: "bg-brand-soft text-brand-strong", spin: true },
  validating: { icon: Loader2, tone: "bg-brand-soft text-brand-strong", spin: true },
  signed: { icon: CircleCheck, tone: "bg-success-soft text-success" },
  invalid: { icon: XCircle, tone: "bg-danger-soft text-danger" },
  not_confirmed: { icon: ShieldQuestion, tone: "bg-notice-soft text-notice" },
  reconciliation: { icon: CircleAlert, tone: "bg-notice-soft text-notice" },
  cancelled: { icon: XCircle, tone: "bg-canvas text-ink-muted" },
  expired: { icon: Clock, tone: "bg-canvas text-ink-muted" },
};

/** The state is said in words and an icon, never by colour alone. */
export function ResultBadge({ state }: { state: string }) {
  const { icon: Icon, tone, spin } = look[state] ?? pending;
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-sm font-medium", tone)}>
      <Icon aria-hidden className={cn("size-4", spin && "motion-safe:animate-spin")} />
      {t.result.states[state] ?? state}
    </span>
  );
}

export default function SignatureResult({ result }: Props) {
  const base = useBase();
  const d = t.result;
  const path = `${base}/assinaturas/${result.id}`;
  const { status, now } = useResultPoll(`${path}/resultado/estado`, result.state, result.moving);
  const v = result.validation;
  // The Engine reports the signature decision and the certificate match separately from its checks.
  // A false flag alone cannot distinguish a failed check from an inconclusive one.
  const checks: Record<string, string> = {
    signature: v?.signatureValid ? "passed" : "indeterminate",
    certificate: v?.certificateBound ? "passed" : "indeterminate",
    ...v?.dimensions,
  };

  return (
    <AppLayout title={`${d.title} · ${result.name}`}>
      <Link
        href={`${base}/assinaturas`}
        className="mb-4 inline-flex items-center gap-1.5 text-sm text-ink-muted hover:text-ink"
      >
        <ArrowLeft aria-hidden className="size-4" />
        {d.back}
      </Link>
      <header className="mb-6 min-w-0">
        <h1 className="break-words text-2xl font-semibold tracking-tight">{result.name}</h1>
        <p className="mt-1 text-sm text-ink-muted">
          {t.documents.version(result.version)} · {result.purpose}
        </p>
      </header>

      <div aria-live="polite" aria-atomic="true" className="mb-6">
        <p className="mb-2 text-sm text-ink-muted">{d.stateLabel}</p>
        <ResultBadge state={result.state} />
        <p className="mt-2 text-sm">{d.explain[result.state]}</p>
        {status === "waiting" ? <p className="mt-1 text-xs text-ink-muted">{d.waiting}</p> : null}
        {status === "offline" ? <p className="mt-1 text-xs text-ink-muted">{d.offline}</p> : null}
      </div>
      {result.signedAvailable ? (
        <Button asChild className="mb-6">
          <a href={`${path}/assinado`} download>
            <Download aria-hidden className="size-4" />
            {d.downloadSigned}
            {result.signedSize ? ` (${formatBytes(result.signedSize)})` : ""}
          </a>
        </Button>
      ) : null}
      {status === "ended" ? (
        <Alert tone="notice" className="mb-6">
          {d.sessionEnded}{" "}
          <a className="font-medium underline underline-offset-2" href={`${base}/entrar`}>
            {d.signIn}
          </a>
        </Alert>
      ) : null}
      {result.moving && status !== "waiting" && status !== "ended" ? (
        <button
          type="button"
          onClick={now}
          className="mb-6 text-sm font-medium text-brand underline underline-offset-2"
        >
          {d.resume}
        </button>
      ) : null}

      <Alert tone="notice" className="mb-6">
        <span className="inline-flex items-center gap-1.5 font-medium">
          <FlaskConical aria-hidden className="size-4" />
          {d.sandboxTitle}
        </span>
        <span className="mt-1 block">{d.sandboxBody}</span>
      </Alert>

      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="min-w-0 space-y-6">
          {result.signedAvailable ? (
            <section aria-labelledby="assinado">
              <h2 id="assinado" className="mb-2 text-base font-semibold">
                {d.viewSigned}
              </h2>
              <PdfViewer
                previewHref={`${path}/assinado?preview=1`}
                downloadHref={`${path}/assinado`}
                name={result.name}
                toolbarDownload={false}
              />
              <p className="mt-2 text-xs text-ink-muted">{d.signedNote}</p>
            </section>
          ) : null}
          <section aria-labelledby="validacao">
            <h2 id="validacao" className="mb-2 text-base font-semibold">
              {d.validation}
            </h2>
            {v ? (
              <div className="space-y-3 rounded-panel border border-line bg-surface p-4 text-sm">
                <p>
                  <span className="text-ink-muted">{d.decisionLabel}: </span>
                  <strong className="font-medium">
                    {v.decision === "valid" && result.state !== "signed"
                      ? d.decisionUnpublished
                      : (d.decision[v.decision ?? ""] ?? d.decision.indeterminate)}
                  </strong>
                  <span className="text-ink-muted"> · {d.validationAt(formatDateTime(v.validatedAt))}</span>
                </p>
                <ul className="divide-y divide-line" aria-label={d.dimensionsTitle}>
                  {Object.entries(d.dimensions).map(([key, label]) => (
                    <li key={key} className="flex justify-between gap-3 py-1.5">
                      <span>{label}</span>
                      <span className="font-medium">
                        {d.dimensionStatus[checks[key] ?? "not_checked"] ?? d.dimensionStatus.not_checked}
                      </span>
                    </li>
                  ))}
                </ul>
                {v.reasonCodes.length ? (
                  <div>
                    <p className="font-medium">{d.reasonsTitle}</p>
                    <ul className="mt-1 list-disc pl-5 text-ink-muted">
                      {v.reasonCodes.map((code) => (
                        <li key={code}>{d.reasons[code] ?? d.reasonFallback}</li>
                      ))}
                    </ul>
                  </div>
                ) : null}
              </div>
            ) : (
              <p className="rounded-panel border border-line bg-surface p-4 text-sm text-ink-muted">
                {d.validationNone}
              </p>
            )}
          </section>
        </div>
        <aside className="space-y-6">
          <section aria-labelledby="docs">
            <h2 id="docs" className="mb-2 text-base font-semibold">
              {d.actions}
            </h2>
            <div className="flex flex-col gap-2 text-sm">
              <Link
                className="font-medium text-brand underline underline-offset-2"
                href={result.party === "signer" ? path : `${base}/documentos/${result.documentId}`}
              >
                {d.viewOriginal}
              </Link>
              {result.signedAvailable ? null : (
                <span className="text-ink-muted">
                  {result.state === "signed" ? d.signedTemporarilyUnavailable : d.signedUnavailable}
                </span>
              )}
            </div>
          </section>
          <section aria-labelledby="sobre">
            <h2 id="sobre" className="mb-2 text-base font-semibold">
              {d.info}
            </h2>
            <dl className="divide-y divide-line rounded-panel border border-line bg-surface text-sm">
              {[
                [d.document, result.name],
                [d.purpose, result.purpose],
                ...(result.expiresAt ? [[d.expiresAt, formatDateTime(result.expiresAt)]] : []),
                ...(result.publishedAt ? [[d.publishedAt, formatDateTime(result.publishedAt)]] : []),
              ].map(([k, val]) => (
                <div key={k} className="flex justify-between gap-3 px-3 py-2">
                  <dt className="text-ink-muted">{k}</dt>
                  <dd className="text-right font-medium">{val}</dd>
                </div>
              ))}
            </dl>
          </section>
          <section aria-labelledby="linha">
            <h2 id="linha" className="mb-2 text-base font-semibold">
              {d.timeline}
            </h2>
            <ol className="divide-y divide-line rounded-panel border border-line bg-surface text-sm">
              {result.timeline.map((e) => (
                <li key={`${e.kind}-${e.at}`} className="px-3 py-2">
                  <p className="font-medium">{d.events[e.kind] ?? d.events.signature_held}</p>
                  <p className="text-xs text-ink-muted">{formatDateTime(e.at)}</p>
                </li>
              ))}
            </ol>
          </section>
        </aside>
      </div>
    </AppLayout>
  );
}
