import { Link } from "@inertiajs/react";
import { FileSignature, Send } from "lucide-react";
import { formatDate } from "@/documents/format";
import type { SentRow, SignatureRow } from "@/documents/types";
import { t } from "@/i18n/pt-BR";
import { AppLayout } from "@/layouts/app-layout";
import { cn } from "@/lib/cn";
import { useBase } from "@/lib/paths";
import { Button } from "@/ui/button";
import { EmptyState } from "@/ui/empty-state";

type Props = { pending: SignatureRow[]; history: SignatureRow[]; sent: SentRow[] };

export function StatusPill({
  status,
  labels = t.signatures.status,
}: {
  status: string;
  labels?: Record<string, string>;
}) {
  const tone =
    status === "open"
      ? "bg-brand-soft text-brand-strong"
      : status === "closed"
        ? "bg-success-soft text-success"
        : "bg-canvas text-ink-muted";
  return (
    <span className={cn("inline-flex rounded-full px-2 py-0.5 text-xs font-medium", tone)}>
      {labels[status] ?? status}
    </span>
  );
}

function Rows({ rows }: { rows: SignatureRow[] }) {
  const base = useBase();
  return (
    <ul className="divide-y divide-line rounded-panel border border-line bg-surface">
      {rows.map((row) => (
        <li key={row.id}>
          <Link href={`${base}/assinaturas/${row.id}`} className="flex items-center gap-3 px-4 py-3 hover:bg-canvas/60">
            <FileSignature aria-hidden className="size-5 shrink-0 text-brand" />
            <span className="min-w-0 flex-1">
              <span className="block truncate font-medium">{row.name}</span>
              <span className="block text-xs text-ink-muted">
                {t.signatures.rowMeta(row.version, row.purpose)} · {formatDate(row.versionAt)} ·{" "}
                {row.own ? t.signatures.ownBadge : t.signatures.invitedBadge}
              </span>
            </span>
            <StatusPill status={row.status} />
          </Link>
        </li>
      ))}
    </ul>
  );
}

function Sent({ rows }: { rows: SentRow[] }) {
  const base = useBase();
  return (
    <ul className="divide-y divide-line rounded-panel border border-line bg-surface">
      {rows.map((row) => (
        <li key={row.id}>
          <Link
            href={`${base}/assinaturas/enviadas/${row.id}`}
            className="flex items-center gap-3 px-4 py-3 hover:bg-canvas/60"
          >
            <Send aria-hidden className="size-5 shrink-0 text-ink-muted" />
            <span className="min-w-0 flex-1">
              <span className="block truncate font-medium">{row.name}</span>
              <span className="block truncate text-xs text-ink-muted">
                {t.signatures.sentMeta(row.version, row.signerEmail)} · {formatDate(row.createdAt)}
              </span>
            </span>
            <StatusPill status={row.status} labels={t.signatures.sentStatus} />
          </Link>
        </li>
      ))}
    </ul>
  );
}

export default function SignaturesIndex({ pending, history, sent }: Props) {
  const s = t.signatures;
  const base = useBase();
  return (
    <AppLayout title={s.title}>
      <header className="mb-6 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{s.title}</h1>
          {pending.length > 0 ? <p className="mt-1 text-sm text-ink-muted">{s.pendingCount(pending.length)}</p> : null}
        </div>
        <Button asChild variant="secondary">
          <Link href={`${base}/documentos`}>{s.choose}</Link>
        </Button>
      </header>
      <section aria-labelledby="para-assinar" className="mb-10">
        <h2 id="para-assinar" className="mb-3 text-base font-semibold">
          {s.pendingTitle}
        </h2>
        {pending.length === 0 ? (
          <EmptyState icon={FileSignature} title={s.pendingEmptyTitle} body={s.pendingEmptyBody} />
        ) : (
          <Rows rows={pending} />
        )}
      </section>
      <section aria-labelledby="enviadas" className="mb-10">
        <h2 id="enviadas" className="mb-3 text-base font-semibold">
          {s.sentTitle}
        </h2>
        {sent.length === 0 ? <p className="text-sm text-ink-muted">{s.sentEmpty}</p> : <Sent rows={sent} />}
      </section>
      <section aria-labelledby="historico">
        <h2 id="historico" className="mb-3 text-base font-semibold">
          {s.historyTitle}
        </h2>
        {history.length === 0 ? <p className="text-sm text-ink-muted">{s.historyEmpty}</p> : <Rows rows={history} />}
      </section>
    </AppLayout>
  );
}
