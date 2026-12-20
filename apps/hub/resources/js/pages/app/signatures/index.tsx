import { Link } from "@inertiajs/react";
import { FileSignature } from "lucide-react";
import { formatDate } from "@/documents/format";
import type { SignatureRow } from "@/documents/types";
import { t } from "@/i18n/pt-BR";
import { AppLayout } from "@/layouts/app-layout";
import { cn } from "@/lib/cn";
import { useBase } from "@/lib/paths";
import { EmptyState } from "@/ui/empty-state";

type Props = { pending: SignatureRow[]; history: SignatureRow[] };

export function StatusPill({ status }: { status: string }) {
  const tone =
    status === "open"
      ? "bg-brand-soft text-brand-strong"
      : status === "closed"
        ? "bg-success-soft text-success"
        : "bg-canvas text-ink-muted";
  return (
    <span className={cn("inline-flex rounded-full px-2 py-0.5 text-xs font-medium", tone)}>
      {t.signatures.status[status] ?? status}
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

export default function SignaturesIndex({ pending, history }: Props) {
  const s = t.signatures;
  return (
    <AppLayout title={s.title}>
      <header className="mb-6">
        <h1 className="text-2xl font-semibold tracking-tight">{s.title}</h1>
        <p className="mt-1 text-sm text-ink-muted">{pending.length > 0 ? s.pendingCount(pending.length) : " "}</p>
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
      <section aria-labelledby="historico">
        <h2 id="historico" className="mb-3 text-base font-semibold">
          {s.historyTitle}
        </h2>
        {history.length === 0 ? <p className="text-sm text-ink-muted">{s.historyEmpty}</p> : <Rows rows={history} />}
      </section>
    </AppLayout>
  );
}
