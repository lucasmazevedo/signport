import { Send } from "lucide-react";
import { RequestList } from "@/console/request-list";
import type { SigningRequest } from "@/console/types";
import { t } from "@/i18n/pt-BR";
import { ConsoleLayout } from "@/layouts/console-layout";
import { useBase } from "@/lib/paths";
import { EmptyState } from "@/ui/empty-state";

export default function Requests({ requests }: { requests: SigningRequest[] }) {
  const base = useBase();
  const r = t.console.requests;
  return (
    <ConsoleLayout title={r.title}>
      <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-semibold tracking-tight">{r.title}</h1>
        <span className="rounded-full bg-notice-soft px-3 py-1 text-xs font-medium text-notice">
          {t.console.sandboxBadge}
        </span>
      </div>
      {requests.length === 0 ? (
        <EmptyState icon={Send} title={r.emptyTitle} body={r.emptyBody} />
      ) : (
        <RequestList base={base} requests={requests} />
      )}
    </ConsoleLayout>
  );
}
