import { Link, usePage } from "@inertiajs/react";
import { Boxes, Plus } from "lucide-react";
import { formatDate } from "@/console/format";
import type { ApplicationSummary } from "@/console/types";
import { t } from "@/i18n/pt-BR";
import { ConsoleLayout } from "@/layouts/console-layout";
import { cn } from "@/lib/cn";
import { useBase } from "@/lib/paths";
import type { SharedProps } from "@/lib/types";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";
import { EmptyState } from "@/ui/empty-state";

export default function Applications({ applications }: { applications: ApplicationSummary[] }) {
  const base = useBase();
  const { flash } = usePage<SharedProps>().props;
  const a = t.console.apps;
  return (
    <ConsoleLayout title={a.title}>
      <div className="mb-8 flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-semibold tracking-tight">{a.title}</h1>
        <Button asChild>
          <Link href={`${base}/applications/new`}>
            <Plus aria-hidden className="size-4" />
            {a.new}
          </Link>
        </Button>
      </div>
      {flash.status ? (
        <Alert tone="success" className="mb-6">
          {flash.status}
        </Alert>
      ) : null}
      {applications.length === 0 ? (
        <EmptyState icon={Boxes} title={a.emptyTitle} body={a.emptyBody} />
      ) : (
        <ul className="divide-y divide-line rounded-panel border border-line bg-surface">
          {applications.map((app) => (
            <li key={app.id}>
              <Link
                href={`${base}/applications/${app.id}`}
                className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 hover:bg-canvas"
              >
                <span className="min-w-0">
                  <span className="block truncate font-medium">{app.name}</span>
                  <span className="block text-sm text-ink-muted">
                    {a.created} {formatDate(app.created_at)}
                  </span>
                </span>
                <span className="flex items-center gap-2 text-sm">
                  <span className="rounded-full bg-notice-soft px-2.5 py-0.5 text-xs font-medium text-notice">
                    {t.console.sandboxBadge}
                  </span>
                  <span
                    className={cn(
                      "rounded-full px-2.5 py-0.5 text-xs font-medium",
                      app.status === "active" ? "bg-success-soft text-success" : "bg-danger-soft text-danger",
                    )}
                  >
                    {a.status[app.status]}
                  </span>
                  <span className="text-ink-muted">{a.credentials(app.usable_credentials)}</span>
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </ConsoleLayout>
  );
}
