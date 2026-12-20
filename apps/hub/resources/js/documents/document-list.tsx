import { Link } from "@inertiajs/react";
import * as Menu from "@radix-ui/react-dropdown-menu";
import { Download, Ellipsis, ExternalLink, FileText } from "lucide-react";
import { t } from "@/i18n/pt-BR";
import { useBase } from "@/lib/paths";
import { formatBytes, formatDate } from "./format";
import type { DocumentSummary } from "./types";

export function documentPath(base: string, id: string): string {
  return `${base}/documentos/${id}`;
}
export function downloadPath(base: string, id: string, version: number): string {
  return `${base}/documentos/${id}/versoes/${version}/arquivo`;
}

export function StateBadge({ archived }: { archived: boolean }) {
  return (
    <span
      className={
        archived
          ? "rounded-full bg-canvas px-2 py-0.5 text-xs font-medium text-ink-muted"
          : "rounded-full bg-success-soft px-2 py-0.5 text-xs font-medium text-success"
      }
    >
      {archived ? t.documents.stateArchived : t.documents.stateActive}
    </span>
  );
}

function RowMenu({ doc }: { doc: DocumentSummary }) {
  const base = useBase();
  return (
    // Not modal: the modal mode injects a <style> element, which the CSP refuses.
    <Menu.Root modal={false}>
      <Menu.Trigger
        aria-label={t.documents.actionsFor(doc.name)}
        className="grid size-9 place-items-center rounded-control text-ink-muted hover:bg-canvas hover:text-ink"
      >
        <Ellipsis aria-hidden className="size-4" />
      </Menu.Trigger>
      <Menu.Portal>
        <Menu.Content
          align="end"
          sideOffset={4}
          className="z-50 min-w-44 rounded-panel border border-line bg-surface p-1.5 shadow-lg"
        >
          <Menu.Item asChild>
            <Link
              href={documentPath(base, doc.id)}
              className="flex h-9 cursor-pointer items-center gap-2 rounded-control px-2.5 text-sm text-ink-muted outline-none data-[highlighted]:bg-canvas data-[highlighted]:text-ink"
            >
              <ExternalLink aria-hidden className="size-4" />
              {t.documents.open}
            </Link>
          </Menu.Item>
          <Menu.Item asChild>
            <a
              href={downloadPath(base, doc.id, doc.version)}
              className="flex h-9 cursor-pointer items-center gap-2 rounded-control px-2.5 text-sm text-ink-muted outline-none data-[highlighted]:bg-canvas data-[highlighted]:text-ink"
            >
              <Download aria-hidden className="size-4" />
              {t.documents.download}
            </a>
          </Menu.Item>
        </Menu.Content>
      </Menu.Portal>
    </Menu.Root>
  );
}

/** Documents as a table on wide screens and as cards on narrow ones; the same data, the same actions. */
export function DocumentList({ documents }: { documents: DocumentSummary[] }) {
  const base = useBase();
  const c = t.documents.columns;
  return (
    <>
      <div className="hidden overflow-hidden rounded-panel border border-line bg-surface md:block">
        <table className="w-full text-left text-sm">
          <caption className="sr-only">{t.documents.title}</caption>
          <thead className="border-b border-line bg-canvas text-xs text-ink-muted">
            <tr>
              <th scope="col" className="px-4 py-2.5 font-medium">
                {c.name}
              </th>
              <th scope="col" className="px-4 py-2.5 font-medium">
                {c.sent}
              </th>
              <th scope="col" className="px-4 py-2.5 font-medium">
                {c.size}
              </th>
              <th scope="col" className="px-4 py-2.5 font-medium">
                {c.version}
              </th>
              <th scope="col" className="px-4 py-2.5 font-medium">
                {c.state}
              </th>
              <th scope="col" className="w-12 px-2 py-2.5">
                <span className="sr-only">{c.actions}</span>
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {documents.map((doc) => (
              <tr key={doc.id} className="hover:bg-canvas/60">
                <td className="w-[40%] max-w-0 px-4 py-3">
                  <Link
                    href={documentPath(base, doc.id)}
                    className="flex items-center gap-2.5 font-medium text-ink hover:text-brand-strong"
                  >
                    <FileText aria-hidden className="size-4 shrink-0 text-brand" />
                    <span className="truncate">{doc.name}</span>
                  </Link>
                </td>
                <td className="whitespace-nowrap px-4 py-3 text-ink-muted">{formatDate(doc.createdAt)}</td>
                <td className="whitespace-nowrap px-4 py-3 text-ink-muted">{formatBytes(doc.sizeBytes)}</td>
                <td className="whitespace-nowrap px-4 py-3 text-ink-muted">{t.documents.version(doc.version)}</td>
                <td className="px-4 py-3">
                  <StateBadge archived={doc.archivedAt !== null} />
                </td>
                <td className="px-2 py-1.5">
                  <RowMenu doc={doc} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <ul className="space-y-2 md:hidden">
        {documents.map((doc) => (
          <li key={doc.id} className="flex items-start gap-2 rounded-panel border border-line bg-surface p-3">
            <FileText aria-hidden className="mt-0.5 size-5 shrink-0 text-brand" />
            <div className="min-w-0 flex-1">
              <Link href={documentPath(base, doc.id)} className="block truncate font-medium">
                {doc.name}
              </Link>
              <p className="mt-0.5 text-xs text-ink-muted">
                {formatDate(doc.createdAt)} · {formatBytes(doc.sizeBytes)} · {t.documents.version(doc.version)}
              </p>
              <div className="mt-1.5">
                <StateBadge archived={doc.archivedAt !== null} />
              </div>
            </div>
            <RowMenu doc={doc} />
          </li>
        ))}
      </ul>
    </>
  );
}

export function ListSkeleton() {
  return (
    <div aria-hidden className="space-y-2">
      {[0, 1, 2].map((i) => (
        <div key={i} className="h-14 animate-pulse rounded-panel bg-line" />
      ))}
    </div>
  );
}
