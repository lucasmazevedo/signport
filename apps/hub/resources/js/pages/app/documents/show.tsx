import { Link, router } from "@inertiajs/react";
import { Archive, ArrowLeft, Download, FileSignature } from "lucide-react";
import { useState } from "react";
import { documentPath, downloadPath, StateBadge } from "@/documents/document-list";
import { formatBytes, formatDateTime } from "@/documents/format";
import { PdfViewer } from "@/documents/pdf-viewer";
import type { DocumentDetail, Limits } from "@/documents/types";
import { UploadPanel } from "@/documents/upload-panel";
import { t } from "@/i18n/pt-BR";
import { AppLayout } from "@/layouts/app-layout";
import { cn } from "@/lib/cn";
import { useBase } from "@/lib/paths";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";

type Props = {
  document: DocumentDetail;
  /** The version on screen; the newest unless the reader chose an older one. */
  viewing: number;
  canArchive: boolean;
  limits: Limits;
  errors?: Record<string, string>;
};

export default function DocumentShow({ document: doc, viewing, canArchive, limits, errors = {} }: Props) {
  const base = useBase();
  const d = t.documents.detail;
  const [confirming, setConfirming] = useState(false);
  const [archiving, setArchiving] = useState(false);
  const [signing, setSigning] = useState(false);
  const archived = doc.archivedAt !== null;
  const shown = doc.versions.find((v) => v.number === viewing) ?? doc.versions[0];
  const current = doc.versions[0];
  const path = documentPath(base, doc.id);

  const archive = () => {
    if (archiving) return;
    router.post(`${path}/arquivar`, {}, { onStart: () => setArchiving(true), onFinish: () => setArchiving(false) });
  };

  const sign = () => {
    if (signing || !shown) return;
    router.post(
      `${path}/versoes/${shown.number}/assinatura`,
      {},
      { onStart: () => setSigning(true), onFinish: () => setSigning(false) },
    );
  };

  return (
    <AppLayout title={doc.name}>
      <Link
        href={`${base}/documentos`}
        className="mb-4 inline-flex items-center gap-1.5 text-sm text-ink-muted hover:text-ink"
      >
        <ArrowLeft aria-hidden className="size-4" />
        {d.back}
      </Link>
      <header className="mb-6 flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 className="break-words text-2xl font-semibold tracking-tight">{doc.name}</h1>
          <p className="mt-1 flex items-center gap-2 text-sm text-ink-muted">
            <StateBadge archived={archived} />
            {d.currentVersion}: {t.documents.version(doc.version)}
          </p>
        </div>
        <div className="flex flex-wrap gap-2" role="toolbar" aria-label={d.actions}>
          {shown ? (
            <Button asChild variant="secondary">
              <a href={downloadPath(base, doc.id, shown.number)}>
                <Download aria-hidden className="size-4" />
                {t.documents.download}
              </a>
            </Button>
          ) : null}
          {shown && !archived ? (
            <Button variant="primary" onClick={sign} disabled={signing} aria-describedby="assinar-info">
              <FileSignature aria-hidden className="size-4" />
              {signing ? d.signing : d.sign}
            </Button>
          ) : null}
          {shown && !archived ? (
            <Button asChild variant="secondary">
              <Link href={`${path}/versoes/${shown.number}/convite`}>{d.requestSign}</Link>
            </Button>
          ) : null}
          {canArchive && !archived ? (
            <Button variant="danger" onClick={() => setConfirming(true)} disabled={confirming}>
              <Archive aria-hidden className="size-4" />
              {t.documents.archive}
            </Button>
          ) : null}
        </div>
      </header>

      {errors.archive ? (
        <Alert tone="danger" className="mb-4">
          {errors.archive}
        </Alert>
      ) : null}
      {confirming ? (
        <div
          role="alertdialog"
          aria-labelledby="arquivar-titulo"
          aria-describedby="arquivar-corpo"
          className="mb-6 rounded-panel border border-danger/30 bg-danger-soft p-4"
        >
          <h2 id="arquivar-titulo" className="font-semibold">
            {t.documents.archiveTitle}
          </h2>
          <p id="arquivar-corpo" className="mt-1 text-sm text-ink-muted">
            {t.documents.archiveBody}
          </p>
          <div className="mt-3 flex gap-2">
            <Button variant="danger" onClick={archive} disabled={archiving} autoFocus>
              {archiving ? t.documents.archiving : t.documents.archiveConfirm}
            </Button>
            <Button variant="secondary" onClick={() => setConfirming(false)} disabled={archiving}>
              {t.common.cancel}
            </Button>
          </div>
        </div>
      ) : null}

      <p id="assinar-info" className="mb-6 rounded-control bg-canvas px-3 py-2 text-sm text-ink-muted">
        {d.signNote}
      </p>

      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="min-w-0">
          {shown ? (
            <PdfViewer
              previewHref={`${base}/documentos/${doc.id}/versoes/${shown.number}/visualizar`}
              downloadHref={downloadPath(base, doc.id, shown.number)}
              name={doc.name}
            />
          ) : null}
        </div>
        <aside className="space-y-6">
          <section aria-labelledby="info">
            <h2 id="info" className="mb-2 text-base font-semibold">
              {d.info}
            </h2>
            <dl className="divide-y divide-line rounded-panel border border-line bg-surface text-sm">
              {[
                [d.type, doc.typeLabel],
                [d.sentAt, formatDateTime(doc.createdAt)],
                [d.size, shown ? formatBytes(shown.sizeBytes) : "—"],
              ].map(([k, v]) => (
                <div key={k} className="flex justify-between gap-3 px-3 py-2">
                  <dt className="text-ink-muted">{k}</dt>
                  <dd className="text-right font-medium">{v}</dd>
                </div>
              ))}
              <div className="px-3 py-2">
                <dt className="text-ink-muted">{d.fingerprint}</dt>
                <dd className="mt-1 break-all font-mono text-xs">{shown?.sha256 ?? "—"}</dd>
              </div>
            </dl>
          </section>

          <section aria-labelledby="versoes">
            <h2 id="versoes" className="mb-2 text-base font-semibold">
              {d.versions}
            </h2>
            <ol className="divide-y divide-line rounded-panel border border-line bg-surface text-sm">
              {doc.versions.map((v) => {
                const on = shown?.number === v.number;
                return (
                  <li
                    key={v.number}
                    className={cn("flex items-center justify-between gap-2 px-3 py-2", on && "bg-brand-soft")}
                  >
                    <div>
                      <p className="font-medium">{d.versionRow(v.number, v.number === current?.number)}</p>
                      <p className="text-xs text-ink-muted">
                        {formatDateTime(v.createdAt)} · {formatBytes(v.sizeBytes)}
                      </p>
                    </div>
                    {on ? (
                      <span className="text-xs font-medium text-brand-strong">{d.viewing}</span>
                    ) : (
                      <Link
                        href={`${path}?versao=${v.number}`}
                        className="text-xs font-medium text-brand hover:underline"
                        preserveScroll
                      >
                        {d.view}
                      </Link>
                    )}
                  </li>
                );
              })}
            </ol>
          </section>

          <section aria-labelledby="solicitacoes">
            <h2 id="solicitacoes" className="mb-2 text-base font-semibold">
              {d.requests}
            </h2>
            {doc.requests.length === 0 ? (
              <p className="text-sm text-ink-muted">{d.requestsEmpty}</p>
            ) : (
              <ul className="divide-y divide-line rounded-panel border border-line bg-surface text-sm">
                {doc.requests.map((r) => (
                  <li key={r.id} className="px-3 py-2">
                    <p>{d.requestRow(r.version, d.requestStatus[r.status] ?? r.status)}</p>
                    <p className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-xs">
                      <Link
                        className="font-medium text-brand underline underline-offset-2"
                        href={`${base}/assinaturas/${r.id}/resultado`}
                      >
                        {d.viewResult}
                      </Link>
                      {r.signed ? (
                        <>
                          <Link
                            className="font-medium text-brand underline underline-offset-2"
                            href={`${base}/assinaturas/${r.id}/resultado#assinado`}
                          >
                            {d.viewSigned}
                          </Link>
                          <a
                            className="font-medium text-brand underline underline-offset-2"
                            href={`${base}/assinaturas/${r.id}/assinado`}
                            download
                          >
                            {d.downloadSigned}
                          </a>
                        </>
                      ) : null}
                    </p>
                    {r.signed ? <p className="mt-1 text-xs text-ink-muted">{d.signedNote}</p> : null}
                  </li>
                ))}
              </ul>
            )}
          </section>

          {archived ? (
            <Alert tone="notice">{d.archivedNotice}</Alert>
          ) : (
            <UploadPanel
              target={`${path}/versoes`}
              maxBytes={limits.maxBytes}
              title={d.newVersion}
              hint={d.newVersionBody}
              onDone={(result) => router.visit(`${path}?versao=${result.version}`)}
            />
          )}
        </aside>
      </div>
    </AppLayout>
  );
}
