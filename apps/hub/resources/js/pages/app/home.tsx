import { Link, usePage } from "@inertiajs/react";
import { FileText, Upload } from "lucide-react";
import { documentPath } from "@/documents/document-list";
import { formatBytes, formatDate } from "@/documents/format";
import type { DocumentSummary, Limits } from "@/documents/types";
import { t } from "@/i18n/pt-BR";
import { AppLayout } from "@/layouts/app-layout";
import { useBase } from "@/lib/paths";
import type { SharedProps } from "@/lib/types";
import { Button } from "@/ui/button";
import { EmptyState } from "@/ui/empty-state";

type Props = {
  recent: DocumentSummary[];
  counts: { open: number; archived: number };
  pendingSignatures?: number;
  signatureCounts?: { pending: number; processing: number; done: number; problem: number };
  limits: Limits;
};

export default function Home({ recent, counts, pendingSignatures = 0, signatureCounts }: Props) {
  const { auth, workspace } = usePage<SharedProps>().props;
  const base = useBase();
  const upload = (
    <Button asChild>
      <Link href={`${base}/documentos`}>
        <Upload aria-hidden className="size-4" />
        {t.documents.upload}
      </Link>
    </Button>
  );
  return (
    <AppLayout title={t.home.title}>
      <header className="mb-8 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t.home.welcome(auth.user?.name ?? "")}</h1>
          {workspace ? <p className="mt-1 text-ink-muted">{workspace.name}</p> : null}
        </div>
        {upload}
      </header>
      {pendingSignatures > 0 ? (
        <div className="mb-6 flex flex-wrap items-center justify-between gap-3 rounded-panel border border-brand/20 bg-brand-soft px-4 py-3">
          <p className="font-medium text-brand-strong">{t.home.pending(pendingSignatures)}</p>
          <Link href={`${base}/assinaturas`} className="text-sm font-medium text-brand hover:underline">
            {t.home.pendingOpen}
          </Link>
        </div>
      ) : null}
      {signatureCounts && Object.values(signatureCounts).some((n) => n > 0) ? (
        <section aria-labelledby="situacao" className="mb-8">
          <h2 id="situacao" className="mb-3 text-base font-semibold">
            {t.home.signatures}
          </h2>
          <dl className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            {(["pending", "processing", "done", "problem"] as const).map((key) => (
              <Link
                key={key}
                href={`${base}/assinaturas`}
                className="rounded-panel border border-line bg-surface px-4 py-3 hover:bg-canvas/60"
              >
                <dt className="text-sm text-ink-muted">{t.signatures.filters[key]}</dt>
                <dd className="mt-1 text-2xl font-semibold">{signatureCounts[key]}</dd>
              </Link>
            ))}
          </dl>
        </section>
      ) : null}
      {recent.length === 0 ? (
        <EmptyState icon={FileText} title={t.home.emptyTitle} body={t.home.emptyBody} />
      ) : (
        <section aria-labelledby="recentes">
          <div className="mb-3 flex items-baseline justify-between gap-3">
            <h2 id="recentes" className="text-base font-semibold">
              {t.home.recent}
            </h2>
            <p className="text-sm text-ink-muted">
              {t.home.openCount(counts.open)}
              {counts.archived > 0 ? ` · ${t.home.archivedCount(counts.archived)}` : ""}
            </p>
          </div>
          <ul className="divide-y divide-line rounded-panel border border-line bg-surface">
            {recent.map((doc) => (
              <li key={doc.id}>
                <Link
                  href={documentPath(base, doc.id)}
                  className="flex items-center gap-3 px-4 py-3 hover:bg-canvas/60"
                >
                  <FileText aria-hidden className="size-5 shrink-0 text-brand" />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium">{doc.name}</span>
                    <span className="block text-xs text-ink-muted">
                      {formatDate(doc.createdAt)} · {formatBytes(doc.sizeBytes)} · {t.documents.version(doc.version)}
                    </span>
                  </span>
                </Link>
              </li>
            ))}
          </ul>
          <p className="mt-3 text-right">
            <Link href={`${base}/documentos`} className="text-sm font-medium text-brand hover:underline">
              {t.home.viewAll}
            </Link>
          </p>
        </section>
      )}
    </AppLayout>
  );
}
