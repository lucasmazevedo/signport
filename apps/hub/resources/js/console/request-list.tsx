import { Link } from "@inertiajs/react";
import { formatDate } from "@/console/format";
import { RequestStatus } from "@/console/request-status";
import type { SigningRequest } from "@/console/types";
import { t } from "@/i18n/pt-BR";

/** One row per request, readable at any width: no horizontal table. */
export function RequestList({ base, requests }: { base: string; requests: SigningRequest[] }) {
  const r = t.console.requests;
  return (
    <ul className="divide-y divide-line rounded-panel border border-line bg-surface">
      {requests.map((request) => (
        <li key={request.id}>
          <Link
            href={`${base}/requests/${request.id}`}
            className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 py-3 hover:bg-canvas"
          >
            <span className="min-w-0">
              <span className="block truncate font-medium">{request.external_reference ?? request.id}</span>
              <span className="block text-sm text-ink-muted">
                {request.application_name} · {r.documentValue(request.type_label, request.version_number)}
              </span>
            </span>
            <span className="flex items-center gap-3 text-sm text-ink-muted">
              <RequestStatus status={request.status} />
              <span>
                {r.columns.expires} {formatDate(request.expires_at)}
              </span>
            </span>
          </Link>
        </li>
      ))}
    </ul>
  );
}
