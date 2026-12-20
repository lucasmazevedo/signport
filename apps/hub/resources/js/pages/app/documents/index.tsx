import { Link, router, usePage } from "@inertiajs/react";
import { FileText, Search, X } from "lucide-react";
import { type FormEvent, useState } from "react";
import { DocumentList, ListSkeleton } from "@/documents/document-list";
import type { DocumentSummary, Limits } from "@/documents/types";
import { UploadPanel } from "@/documents/upload-panel";
import { t } from "@/i18n/pt-BR";
import { AppLayout } from "@/layouts/app-layout";
import { cn } from "@/lib/cn";
import { useBase } from "@/lib/paths";
import type { SharedProps } from "@/lib/types";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";
import { EmptyState } from "@/ui/empty-state";

type Props = {
  documents: DocumentSummary[];
  nextCursor: string | null;
  filters: { q: string; estado: "ativos" | "arquivados"; cursor: string | null };
  counts: { open: number; archived: number };
  limits: Limits;
};

export default function DocumentsIndex({ documents, nextCursor, filters, counts, limits }: Props) {
  const base = useBase();
  const { flash } = usePage<SharedProps>().props;
  const [query, setQuery] = useState(filters.q);
  const [loading, setLoading] = useState(false);
  const archived = filters.estado === "arquivados";
  const path = `${base}/documentos`;

  const visit = (params: Record<string, string | null>) => {
    const data = Object.fromEntries(Object.entries(params).filter(([, v]) => v !== null && v !== ""));
    router.get(path, data, {
      preserveScroll: true,
      onStart: () => setLoading(true),
      onFinish: () => setLoading(false),
    });
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    visit({ q: query.trim(), estado: archived ? "arquivados" : null });
  };

  const tab = (estado: "ativos" | "arquivados", label: string, count: number) => {
    const current = (estado === "arquivados") === archived;
    return (
      <button
        type="button"
        aria-pressed={current}
        onClick={() => visit({ estado: estado === "arquivados" ? "arquivados" : null, q: filters.q })}
        className={cn(
          "h-9 rounded-control px-3 text-sm font-medium",
          current ? "bg-brand-soft text-brand-strong" : "text-ink-muted hover:bg-canvas hover:text-ink",
        )}
      >
        {label} <span className="tabular-nums text-ink-faint">({count})</span>
      </button>
    );
  };

  const searching = filters.q !== "";
  const empty = documents.length === 0;
  return (
    <AppLayout title={t.documents.title}>
      <header className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t.documents.title}</h1>
          <p className="mt-1 text-ink-muted">{t.documents.count(archived ? counts.archived : counts.open)}</p>
        </div>
      </header>
      {flash.status ? (
        <Alert tone="success" className="mb-6">
          {flash.status}
        </Alert>
      ) : null}
      {!archived && filters.cursor === null && !searching ? (
        <div className="mb-8">
          <UploadPanel target={path} maxBytes={limits.maxBytes} title={t.documents.upload} />
        </div>
      ) : null}
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <search className="w-full sm:w-auto sm:min-w-0 sm:max-w-md sm:flex-1">
          <form onSubmit={submit} className="flex gap-2">
            <label htmlFor="busca" className="sr-only">
              {t.documents.searchLabel}
            </label>
            <div className="relative min-w-0 flex-1">
              <Search
                aria-hidden
                className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-ink-faint"
              />
              <input
                id="busca"
                type="search"
                value={query}
                maxLength={100}
                placeholder={t.documents.searchPlaceholder}
                onChange={(e) => setQuery(e.target.value)}
                className="h-10 w-full rounded-control border border-line-strong bg-surface pl-9 pr-3"
              />
            </div>
            <Button type="submit" variant="secondary">
              {t.documents.search}
            </Button>
            {searching ? (
              <Button
                variant="ghost"
                aria-label={t.documents.clearSearch}
                className="px-2.5"
                onClick={() => {
                  setQuery("");
                  visit({ estado: archived ? "arquivados" : null });
                }}
              >
                <X aria-hidden className="size-4" />
              </Button>
            ) : null}
          </form>
        </search>
        <div aria-label={t.documents.stateLabel} role="toolbar" className="flex gap-1">
          {tab("ativos", t.documents.active, counts.open)}
          {tab("arquivados", t.documents.archived, counts.archived)}
        </div>
      </div>
      <div aria-busy={loading}>
        {loading ? (
          <ListSkeleton />
        ) : empty ? (
          searching ? (
            <EmptyState icon={Search} title={t.documents.emptySearchTitle} body={t.documents.emptySearchBody} />
          ) : archived ? (
            <EmptyState icon={FileText} title={t.documents.emptyArchivedTitle} body={t.documents.emptyArchivedBody} />
          ) : (
            <EmptyState icon={FileText} title={t.documents.emptyTitle} body={t.documents.emptyBody} />
          )
        ) : (
          <DocumentList documents={documents} />
        )}
      </div>
      {nextCursor || filters.cursor ? (
        <nav aria-label="Paginação" className="mt-4 flex justify-between gap-2">
          {filters.cursor ? (
            <Button asChild variant="secondary">
              <Link href={path} data={{ q: filters.q || undefined, estado: archived ? "arquivados" : undefined }}>
                {t.documents.firstPage}
              </Link>
            </Button>
          ) : (
            <span />
          )}
          {nextCursor ? (
            <Button asChild variant="secondary">
              <Link
                href={path}
                data={{ q: filters.q || undefined, estado: archived ? "arquivados" : undefined, cursor: nextCursor }}
              >
                {t.documents.next}
              </Link>
            </Button>
          ) : null}
        </nav>
      ) : null}
    </AppLayout>
  );
}
