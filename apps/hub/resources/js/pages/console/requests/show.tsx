import { Link, useForm, usePage } from "@inertiajs/react";
import { useState } from "react";
import { formatDate } from "@/console/format";
import { RequestStatus } from "@/console/request-status";
import type { SigningRequest } from "@/console/types";
import { formatBytes } from "@/documents/format";
import { t } from "@/i18n/pt-BR";
import { ConsoleLayout } from "@/layouts/console-layout";
import { useBase } from "@/lib/paths";
import type { SharedProps } from "@/lib/types";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";

type Result = {
  state: string;
  signedAvailable: boolean;
  signedSize: number | null;
  publishedAt: string | null;
  decision: string | null;
  validatedAt: string | null;
};
type Props = { request: SigningRequest & { timeline: { event: string; at: string }[] }; result?: Result };

export default function ShowRequest({ request, result }: Props) {
  const base = useBase();
  const { flash } = usePage<SharedProps>().props;
  const r = t.console.requests;
  const cancel = useForm({});
  const [confirming, setConfirming] = useState(false);
  const facts: [string, string][] = [
    [r.reference, request.external_reference ?? r.noReference],
    [r.columns.application, request.application_name],
    [r.document, r.documentValue(request.type_label, request.version_number)],
    [r.versionId, request.document_version_id],
    [r.purpose, r.purposes[request.purpose_code] ?? request.purpose_code],
    [r.returnUrl, request.return_url ?? r.noReturnUrl],
    [r.created, formatDate(request.created_at)],
    [r.expires, formatDate(request.expires_at)],
  ];
  return (
    <ConsoleLayout title={r.title}>
      <Link href={`${base}/requests`} className="text-sm font-medium text-brand hover:underline">
        {r.back}
      </Link>
      <div className="mb-6 mt-3 flex flex-wrap items-center gap-3">
        <h1 className="break-all font-mono text-xl font-semibold">{request.id}</h1>
        <RequestStatus status={request.status} />
        <span className="rounded-full bg-notice-soft px-2.5 py-0.5 text-xs font-medium text-notice">
          {t.console.sandboxBadge}
        </span>
      </div>
      {flash.status ? (
        <Alert tone="success" className="mb-6">
          {flash.status}
        </Alert>
      ) : null}
      <dl className="grid gap-x-8 gap-y-4 rounded-panel border border-line bg-surface p-5 sm:grid-cols-2">
        {facts.map(([term, value]) => (
          <div key={term} className="min-w-0">
            <dt className="text-sm text-ink-muted">{term}</dt>
            <dd className="mt-0.5 break-words font-medium">{value}</dd>
          </div>
        ))}
      </dl>
      <p className="mt-3 text-sm text-ink-muted">{r.linkNote}</p>
      {result ? (
        <section aria-labelledby="resultado" className="mt-10">
          <h2 id="resultado" className="mb-3 text-lg font-semibold">
            {r.resultTitle}
          </h2>
          <dl className="grid gap-x-8 gap-y-4 rounded-panel border border-line bg-surface p-5 sm:grid-cols-2">
            <div>
              <dt className="text-sm text-ink-muted">{r.resultState}</dt>
              <dd className="mt-0.5 font-medium">{t.result.states[result.state] ?? result.state}</dd>
            </div>
            <div>
              <dt className="text-sm text-ink-muted">{r.resultDecision}</dt>
              <dd className="mt-0.5 font-medium">
                {result.decision === "valid" && result.state !== "signed"
                  ? t.result.decisionUnpublished
                  : result.decision
                    ? (t.result.decision[result.decision] ?? result.decision)
                    : r.resultNone}
              </dd>
            </div>
            <div>
              <dt className="text-sm text-ink-muted">{r.resultValidatedAt}</dt>
              <dd className="mt-0.5 font-medium">{result.validatedAt ? formatDate(result.validatedAt) : "—"}</dd>
            </div>
            <div>
              <dt className="text-sm text-ink-muted">{r.resultSigned}</dt>
              <dd className="mt-0.5 font-medium">
                {result.signedAvailable && result.signedSize
                  ? r.resultSignedYes(formatBytes(result.signedSize))
                  : result.state === "signed"
                    ? r.resultSignedUnavailable
                    : r.resultSignedNo}
              </dd>
            </div>
          </dl>
          <p className="mt-3 text-sm text-ink-muted">{r.resultApi}</p>
          <p className="mt-1 text-sm text-ink-muted">{r.resultSandbox}</p>
        </section>
      ) : null}
      <section aria-labelledby="linha-do-tempo" className="mt-10">
        <h2 id="linha-do-tempo" className="mb-3 text-lg font-semibold">
          {r.timeline}
        </h2>
        <ol className="divide-y divide-line rounded-panel border border-line bg-surface">
          {request.timeline.map((entry) => (
            <li key={`${entry.event}-${entry.at}`} className="flex flex-wrap justify-between gap-2 px-4 py-3">
              <span className="font-medium">{r.events[entry.event] ?? entry.event}</span>
              <span className="text-sm text-ink-muted">{formatDate(entry.at)}</span>
            </li>
          ))}
        </ol>
      </section>
      {request.status === "awaiting_signer" ? (
        <div className="mt-10 max-w-xl">
          {confirming ? (
            <div
              role="alertdialog"
              aria-labelledby="cancelar-titulo"
              className="space-y-3 rounded-control border border-danger/30 bg-danger-soft p-4"
            >
              <p id="cancelar-titulo" className="font-medium">
                {r.cancelTitle}
              </p>
              <p className="text-sm text-ink-muted">{r.cancelBody}</p>
              <div className="flex flex-wrap gap-2">
                {/* biome-ignore lint/a11y/noAutofocus: the confirmation opens on the safe choice */}
                <Button autoFocus variant="secondary" onClick={() => setConfirming(false)}>
                  {r.keep}
                </Button>
                <Button
                  variant="danger"
                  disabled={cancel.processing}
                  onClick={() =>
                    cancel.post(`${base}/requests/${request.id}/cancel`, { onFinish: () => setConfirming(false) })
                  }
                >
                  {r.cancelConfirm}
                </Button>
              </div>
            </div>
          ) : (
            <Button variant="danger" onClick={() => setConfirming(true)}>
              {r.cancel}
            </Button>
          )}
        </div>
      ) : null}
    </ConsoleLayout>
  );
}
