import { Link, router, usePage } from "@inertiajs/react";
import { ArrowLeft, Ban, Cloud, HardDrive, KeyRound } from "lucide-react";
import { useRef, useState } from "react";
import { formatBytes, formatDateTime } from "@/documents/format";
import { PdfViewer } from "@/documents/pdf-viewer";
import type { SignatureRow } from "@/documents/types";
import { t } from "@/i18n/pt-BR";
import { AppLayout } from "@/layouts/app-layout";
import { useBase } from "@/lib/paths";
import type { SharedProps } from "@/lib/types";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";
import { StatusPill } from "./index";

type Props = { request: SignatureRow; timeline: { kind: string; at: string }[] };

const methods = [
  { icon: HardDrive, title: "a1", body: "a1Body" },
  { icon: KeyRound, title: "a3", body: "a3Body" },
  { icon: Cloud, title: "cloud", body: "cloudBody" },
] as const;

export default function SignatureShow({ request, timeline }: Props) {
  const base = useBase();
  const d = t.signatures.detail;
  const [confirming, setConfirming] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const { flash } = usePage<SharedProps>().props;
  const opener = useRef<HTMLButtonElement>(null);
  const path = `${base}/assinaturas/${request.id}`;
  const open = request.status === "open";

  const cancel = () => {
    if (cancelling) return;
    router.post(`${path}/cancelar`, {}, { onStart: () => setCancelling(true), onFinish: () => setCancelling(false) });
  };

  const dismiss = () => {
    if (cancelling) return;
    setConfirming(false);
    // The opener is disabled while the question is up; it takes the focus back on the next frame.
    setTimeout(() => opener.current?.focus(), 0);
  };

  const next = open ? d.nextOpen : request.status === "cancelled" ? d.nextCancelled : d.nextClosed;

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
        {open ? (
          <Button ref={opener} variant="danger" onClick={() => setConfirming(true)} disabled={confirming}>
            <Ban aria-hidden className="size-4" />
            {d.cancel}
          </Button>
        ) : null}
      </header>

      {/* Only while open: after the cancellation the same component stays mounted with the new request. */}
      {confirming && open ? (
        <div
          role="alertdialog"
          aria-labelledby="cancelar-titulo"
          aria-describedby="cancelar-corpo"
          onKeyDown={(event) => {
            if (event.key === "Escape") dismiss();
          }}
          className="mb-6 rounded-panel border border-danger/30 bg-danger-soft p-4"
        >
          <h2 id="cancelar-titulo" className="font-semibold">
            {d.cancelTitle}
          </h2>
          <p id="cancelar-corpo" className="mt-1 text-sm text-ink-muted">
            {d.cancelBody}
          </p>
          <div className="mt-3 flex gap-2">
            <Button variant="danger" onClick={cancel} disabled={cancelling} autoFocus>
              {cancelling ? d.cancelling : d.cancelConfirm}
            </Button>
            <Button variant="secondary" onClick={dismiss} disabled={cancelling}>
              {d.keep}
            </Button>
          </div>
        </div>
      ) : null}

      {flash.status ? (
        <Alert tone="notice" className="mb-6">
          {flash.status}
        </Alert>
      ) : null}

      <Alert tone={open ? "notice" : "success"} className="mb-6">
        <strong className="font-medium">{d.nextTitle}.</strong> {next}
      </Alert>

      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="min-w-0 space-y-6">
          {open ? (
            <PdfViewer previewHref={`${path}/documento`} downloadHref={`${path}/arquivo`} name={request.name} />
          ) : null}
          {open ? (
            <section aria-labelledby="metodos">
              <h2 id="metodos" className="mb-2 text-base font-semibold">
                {d.methods}
              </h2>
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
                  <p className="font-medium">{d.created}</p>
                  <p className="text-xs text-ink-muted">{formatDateTime(e.at)}</p>
                </li>
              ))}
            </ol>
            <p className="mt-2 text-xs text-ink-muted">{d.timelineNote}</p>
          </section>
        </aside>
      </div>
    </AppLayout>
  );
}
