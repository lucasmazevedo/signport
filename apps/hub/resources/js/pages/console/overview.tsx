import { Link, usePage } from "@inertiajs/react";
import { Boxes, Plus, Send } from "lucide-react";
import { t } from "@/i18n/pt-BR";
import { ConsoleLayout } from "@/layouts/console-layout";
import { useBase } from "@/lib/paths";
import type { SharedProps } from "@/lib/types";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";
import { EmptyState } from "@/ui/empty-state";

type Props = {
  totals: { applications: number; credentials: number };
  recent: { id: string; name: string; status: string; usable_credentials: number }[];
};

export default function Overview({ totals, recent }: Props) {
  const base = useBase();
  const { flash } = usePage<SharedProps>().props;
  const o = t.console.overview;
  return (
    <ConsoleLayout title={t.nav.consoleOverview}>
      <div className="mb-8 flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-semibold tracking-tight">{t.nav.consoleOverview}</h1>
        <span className="rounded-full bg-notice-soft px-3 py-1 text-xs font-medium text-notice">
          {t.console.sandboxBadge}
        </span>
      </div>
      {flash.status ? (
        <Alert tone="success" className="mb-6">
          {flash.status}
        </Alert>
      ) : null}
      {recent.length === 0 ? (
        <>
          <EmptyState icon={Boxes} title={o.emptyTitle} body={o.emptyBody} />
          <div className="mt-6 flex justify-center">
            <Button asChild>
              <Link href={`${base}/applications/new`}>
                <Plus aria-hidden className="size-4" />
                {o.create}
              </Link>
            </Button>
          </div>
        </>
      ) : (
        <div className="space-y-8">
          <dl className="grid gap-4 sm:grid-cols-2">
            <div className="rounded-panel border border-line bg-surface p-5">
              <dt className="text-sm text-ink-muted">{o.applications}</dt>
              <dd className="mt-1 text-3xl font-semibold">{totals.applications}</dd>
            </div>
            <div className="rounded-panel border border-line bg-surface p-5">
              <dt className="text-sm text-ink-muted">{o.credentials}</dt>
              <dd className="mt-1 text-3xl font-semibold">{totals.credentials}</dd>
            </div>
          </dl>
          <section aria-labelledby="recentes">
            <div className="mb-3 flex items-center justify-between">
              <h2 id="recentes" className="text-base font-semibold">
                {o.recent}
              </h2>
              <Link href={`${base}/applications`} className="text-sm font-medium text-brand hover:underline">
                {o.viewAll}
              </Link>
            </div>
            <ul className="divide-y divide-line rounded-panel border border-line bg-surface">
              {recent.map((a) => (
                <li key={a.id}>
                  <Link
                    href={`${base}/applications/${a.id}`}
                    className="flex items-center justify-between gap-3 px-4 py-3 hover:bg-canvas"
                  >
                    <span className="font-medium">{a.name}</span>
                    <span className="text-sm text-ink-muted">{t.console.apps.credentials(a.usable_credentials)}</span>
                  </Link>
                </li>
              ))}
            </ul>
          </section>
        </div>
      )}
      <section
        aria-labelledby="solicitacoes"
        className="mt-10 rounded-panel border border-dashed border-line-strong p-5"
      >
        <div className="flex items-start gap-3">
          <Send aria-hidden className="mt-0.5 size-5 text-ink-faint" />
          <div>
            <h2 id="solicitacoes" className="text-base font-semibold">
              {o.requestsTitle}
            </h2>
            <p className="mt-1 max-w-2xl text-sm text-ink-muted">{o.requestsBody}</p>
          </div>
        </div>
      </section>
      <section aria-labelledby="comecar" className="mt-10">
        <h2 id="comecar" className="mb-3 text-base font-semibold">
          {o.steps.title}
        </h2>
        <ol className="list-decimal space-y-1.5 pl-5 text-ink-muted">
          <li>{o.steps.one}</li>
          <li>{o.steps.two}</li>
          <li>{o.steps.three}</li>
        </ol>
      </section>
    </ConsoleLayout>
  );
}
