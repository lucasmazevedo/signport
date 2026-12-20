import { Link, usePage } from "@inertiajs/react";
import { Boxes, Check, Plus } from "lucide-react";
import { RequestList } from "@/console/request-list";
import type { SigningRequest } from "@/console/types";
import { t } from "@/i18n/pt-BR";
import { ConsoleLayout } from "@/layouts/console-layout";
import { useBase } from "@/lib/paths";
import type { SharedProps } from "@/lib/types";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";
import { EmptyState } from "@/ui/empty-state";

type Props = {
  progress: { access: boolean; application: boolean; credential: boolean; firstCall: boolean };
  totals: { applications: number; credentials: number };
  recent: { id: string; name: string; status: string; usable_credentials: number }[];
  recentRequests: SigningRequest[];
  usage: number;
};

export default function Overview({ progress, totals, recent, recentRequests, usage }: Props) {
  const base = useBase();
  const { flash } = usePage<SharedProps>().props;
  const o = t.console.overview;
  const firstApplication = recent[0]?.id;
  const steps = [
    { key: "access", done: progress.access, title: o.steps.access.title, body: o.steps.access.body },
    {
      key: "application",
      done: progress.application,
      title: o.steps.application.title,
      body: o.steps.application.body,
      action: o.steps.application.action,
      href: `${base}/applications/new`,
    },
    {
      key: "credential",
      done: progress.credential,
      title: o.steps.credential.title,
      body: o.steps.credential.body,
      action: o.steps.credential.action,
      href: firstApplication ? `${base}/applications/${firstApplication}` : `${base}/applications/new`,
    },
    {
      key: "call",
      done: progress.firstCall,
      title: o.steps.call.title,
      body: o.steps.call.body,
      action: o.steps.call.action,
      href: firstApplication ? `${base}/applications/${firstApplication}` : undefined,
    },
  ];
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
          <dl className="grid gap-4 sm:grid-cols-3">
            <div className="rounded-panel border border-line bg-surface p-5">
              <dt className="text-sm text-ink-muted">{o.applications}</dt>
              <dd className="mt-1 text-3xl font-semibold">{totals.applications}</dd>
            </div>
            <div className="rounded-panel border border-line bg-surface p-5">
              <dt className="text-sm text-ink-muted">{o.credentials}</dt>
              <dd className="mt-1 text-3xl font-semibold">{totals.credentials}</dd>
            </div>
            <div className="rounded-panel border border-line bg-surface p-5">
              <dt className="text-sm text-ink-muted">{o.usage}</dt>
              <dd className="mt-1 text-3xl font-semibold">{usage}</dd>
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
      <section aria-labelledby="solicitacoes" className="mt-10">
        <h2 id="solicitacoes" className="mb-3 text-base font-semibold">
          {o.requestsTitle}
        </h2>
        {recentRequests.length === 0 ? (
          <p className="rounded-panel border border-dashed border-line-strong p-5 text-sm text-ink-muted">
            {o.requestsBody}
          </p>
        ) : (
          <RequestList base={base} requests={recentRequests} />
        )}
      </section>
      <section aria-labelledby="comecar" className="mt-10">
        <h2 id="comecar" className="mb-1 text-base font-semibold">
          {o.steps.title}
        </h2>
        <p className="mb-4 text-sm text-ink-muted">{o.steps.note}</p>
        <ol className="divide-y divide-line rounded-panel border border-line bg-surface">
          {steps.map((step, index) => (
            <li key={step.key} className="flex items-start gap-3 px-4 py-3.5">
              <span
                aria-hidden
                className={`mt-0.5 grid size-6 shrink-0 place-items-center rounded-full text-xs font-semibold ${step.done ? "bg-success-soft text-success" : "bg-canvas text-ink-muted"}`}
              >
                {step.done ? <Check className="size-3.5" /> : index + 1}
              </span>
              <div className="min-w-0 flex-1">
                <p className="font-medium">
                  {step.title}
                  <span className="sr-only">: {step.done ? o.steps.done : o.steps.pending}</span>
                </p>
                <p className="text-sm text-ink-muted">{step.body}</p>
              </div>
              {!step.done && step.href ? (
                <Link href={step.href} className="shrink-0 text-sm font-medium text-brand hover:underline">
                  {step.action}
                </Link>
              ) : null}
            </li>
          ))}
        </ol>
      </section>
    </ConsoleLayout>
  );
}
