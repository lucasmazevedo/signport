import { Link, router, usePage } from "@inertiajs/react";
import { ArrowLeft, Cloud, HardDrive, KeyRound } from "lucide-react";
import { useContext, useMemo } from "react";
import { ConfirmCancel } from "@/documents/confirm-cancel";
import { formatBytes, formatDateTime } from "@/documents/format";
import { PdfViewer } from "@/documents/pdf-viewer";
import type { SignatureRow } from "@/documents/types";
import { t } from "@/i18n/pt-BR";
import { AppLayout } from "@/layouts/app-layout";
import { openPage } from "@/lib/navigate";
import { useBase } from "@/lib/paths";
import type { SharedProps } from "@/lib/types";
import { ExtensionCheck, LabDetectTransport } from "@/signatures/extension-check";
import { hubSelection } from "@/signatures/hub-selection";
import { mayUseBridge } from "@/signatures/selection-bridge";
import { LabSelectionPanel, LabSigningSelection, SignPanel } from "@/signatures/selection-flow";
import { Alert } from "@/ui/alert";
import { StatusPill } from "./index";

type Props = {
  request: SignatureRow;
  timeline: { kind: string; at: string }[];
  /** The service has the selection switched on. It can only allow: the bridge still has its own conditions. */
  selectionOpen?: boolean;
};

const methods = [
  { icon: HardDrive, title: "a1", body: "a1Body" },
  { icon: KeyRound, title: "a3", body: "a3Body" },
  { icon: Cloud, title: "cloud", body: "cloudBody" },
] as const;

export default function SignatureShow({ request, timeline, selectionOpen }: Props) {
  const base = useBase();
  const d = t.signatures.detail;
  const { flash, urls } = usePage<SharedProps>().props;
  const path = `${base}/assinaturas/${request.id}`;
  const open = request.status === "open";
  const detect = useContext(LabDetectTransport);
  const lab = useContext(LabSigningSelection);
  // An attempt that ended leaves the request open: the signer selects and prepares again.
  const ended = ["failed", "cancelled", "expired"].includes(request.attempt ?? "");
  const prepare = open && (ended || (request.attempt === null && request.attemptId === null));
  const hub = useMemo(() => (selectionOpen === true ? hubSelection(window, base) : null), [selectionOpen, base]);
  const candidate = lab ?? hub;
  const selection = candidate && mayUseBridge(candidate.window, urls) ? candidate : null;
  // Follows the click that prepared: the consent is where the signer goes next. A visit alone never moves them.
  const review = () =>
    router.reload({
      onSuccess: (page) => {
        // A session that ended meanwhile answers with the sign-in page, which has no request.
        const fresh = (page.props as unknown as Partial<Props>).request;
        if (fresh?.attempt === "awaiting_consent" && fresh.attemptId) openPage(`/consent/${fresh.attemptId}`);
      },
    });
  const showResult = () => router.visit(`${path}/resultado`);
  const attempt =
    request.attempt === "signing" && request.resultState === "reconciliation"
      ? "reconciliation_required"
      : request.attempt === "signing" && request.resultReceived
        ? "received"
        : request.attempt === "failed" && request.resultState === "not_confirmed"
          ? "not_confirmed"
          : request.attempt;
  // What can be done now: the methods are announced as unavailable only where there is no way to select.
  const unstarted = selection ? d.nextSelect : d.nextOpen;
  const next = !open
    ? request.status === "cancelled"
      ? d.nextCancelled
      : request.status === "expired"
        ? d.nextExpired
        : d.nextClosed
    : attempt
      ? (d.attempt[attempt] ?? unstarted)
      : unstarted;

  return (
    <AppLayout title={request.name}>
      <Link
        href={`${base}/assinaturas`}
        className="mb-4 inline-flex items-center gap-1.5 text-sm text-ink-muted hover:text-ink"
      >
        <ArrowLeft aria-hidden className="size-4" />
        {t.signatures.back}
      </Link>
      <header className="mb-6 flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 className="break-words text-2xl font-semibold tracking-tight">{request.name}</h1>
          <p className="mt-1 flex flex-wrap items-center gap-2 text-sm text-ink-muted">
            <StatusPill status={request.status} />
            {t.documents.version(request.version)} · {request.purpose}
          </p>
        </div>
      </header>

      {flash.status ? (
        <Alert tone="notice" className="mb-6">
          {flash.status}
        </Alert>
      ) : null}

      <Alert tone="notice" className="mb-6">
        <strong className="font-medium">{d.nextTitle}.</strong> {next}
        {request.resultReceived || request.status === "closed" ? (
          <Link className="mt-2 block font-medium text-brand underline underline-offset-2" href={`${path}/resultado`}>
            {t.result.openResult}
          </Link>
        ) : null}
        {open && request.attemptId ? (
          // Server-rendered pages outside the single-page app: a full navigation.
          <span className="mt-2 block">
            {request.attempt === "awaiting_consent" ? (
              <a className="font-medium text-brand underline underline-offset-2" href={`/consent/${request.attemptId}`}>
                {d.review}
              </a>
            ) : (
              <a
                className="font-medium text-brand underline underline-offset-2"
                href={`/attempts/${request.attemptId}`}
              >
                {d.attemptStatus}
              </a>
            )}
          </span>
        ) : null}
      </Alert>

      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="min-w-0 space-y-6">
          {prepare && selection ? (
            // Another request is another run.
            <LabSelectionPanel key={request.id} lab={selection} requestId={request.id} onStarted={review} />
          ) : prepare && detect ? (
            <ExtensionCheck key={request.id} transport={detect} />
          ) : null}
          {open && request.attempt === "awaiting_signature" && request.attemptId && selection?.signing ? (
            <SignPanel
              key={request.attemptId}
              window={selection.window}
              signing={selection.signing}
              attemptId={request.attemptId}
              onReceived={showResult}
            />
          ) : null}
          {open ? (
            <PdfViewer previewHref={`${path}/documento`} downloadHref={`${path}/arquivo`} name={request.name} />
          ) : null}
          {open && selection ? <p className="text-xs text-ink-muted">{d.privacy}</p> : null}
          {open && !selection ? (
            <section aria-labelledby="metodos">
              <h2 id="metodos" className="mb-2 text-base font-semibold">
                {d.methods}
              </h2>
              <p className="mb-3 text-sm font-medium text-ink-muted">{d.environmentTitle}</p>
              <ul className="grid gap-3 sm:grid-cols-3">
                {methods.map(({ icon: Icon, title, body }) => (
                  <li key={title} className="rounded-panel border border-line bg-surface p-4 text-sm">
                    <Icon aria-hidden className="mb-2 size-5 text-ink-muted" />
                    <p className="font-medium">{d[title]}</p>
                    <p className="mt-1 text-ink-muted">{d[body]}</p>
                    <p className="mt-3 inline-flex rounded-full bg-canvas px-2 py-0.5 text-xs font-medium text-ink-muted">
                      {d.unavailable}
                    </p>
                  </li>
                ))}
              </ul>
              <p className="mt-3 text-xs text-ink-muted">{d.privacy}</p>
            </section>
          ) : null}
        </div>
        <aside className="space-y-6">
          <section aria-labelledby="sobre">
            <h2 id="sobre" className="mb-2 text-base font-semibold">
              {d.info}
            </h2>
            <dl className="divide-y divide-line rounded-panel border border-line bg-surface text-sm">
              {[
                [d.document, request.name],
                [d.version, `${t.documents.version(request.version)} · ${formatBytes(request.sizeBytes)}`],
                [d.purpose, request.purpose],
                [d.origin, request.own ? d.originOwn : d.originInvited],
                [d.state, t.signatures.status[request.status] ?? request.status],
                ...(request.expiresAt ? [[d.expiresAt, formatDateTime(request.expiresAt)]] : []),
              ].map(([k, v]) => (
                <div key={k} className="flex justify-between gap-3 px-3 py-2">
                  <dt className="text-ink-muted">{k}</dt>
                  <dd className="text-right font-medium">{v}</dd>
                </div>
              ))}
            </dl>
          </section>
          <section aria-labelledby="linha">
            <h2 id="linha" className="mb-2 text-base font-semibold">
              {d.timeline}
            </h2>
            <ol className="divide-y divide-line rounded-panel border border-line bg-surface text-sm">
              {timeline.map((e) => (
                <li key={`${e.kind}-${e.at}`} className="px-3 py-2">
                  <p className="font-medium">{d.events[e.kind] ?? e.kind}</p>
                  <p className="text-xs text-ink-muted">{formatDateTime(e.at)}</p>
                </li>
              ))}
            </ol>
            <p className="mt-2 text-xs text-ink-muted">{d.timelineNote}</p>
          </section>
          {request.returnUrl ? (
            <a
              className="block text-sm font-medium text-brand underline underline-offset-2"
              href={request.returnUrl}
              rel="noreferrer"
            >
              {d.returnToSystem}
            </a>
          ) : null}
        </aside>
      </div>

      <div className="mt-8">
        <ConfirmCancel
          action={`${path}/cancelar`}
          body={d.cancelBody}
          open={open && request.attempt !== "signing" && request.attempt !== "reconciliation_required"}
        />
      </div>
    </AppLayout>
  );
}
