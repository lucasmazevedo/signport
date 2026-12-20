import { Link, useForm, usePage } from "@inertiajs/react";
import { useState } from "react";
import { CopyButton } from "@/console/copy-button";
import { CredentialsPanel } from "@/console/credentials-panel";
import { formatDate } from "@/console/format";
import type { ApplicationDetail, Credential, QuickStartExample } from "@/console/types";
import { t } from "@/i18n/pt-BR";
import { ConsoleLayout } from "@/layouts/console-layout";
import { useBase } from "@/lib/paths";
import type { SharedProps } from "@/lib/types";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";

type Props = {
  application: ApplicationDetail;
  credentials: Credential[];
  scopes: string[];
  limits: { usableCredentials: number; maxUrls: number };
  quickStart: QuickStartExample[];
  errors?: Record<string, string>;
};

export default function ShowApplication({ application, credentials, scopes, limits, quickStart, errors = {} }: Props) {
  const base = useBase();
  const { flash } = usePage<SharedProps>().props;
  const a = t.console.apps;
  const disabled = application.status === "disabled";
  const edit = useForm({
    name: application.name,
    description: application.description ?? "",
    return_urls: application.return_urls.join("\n"),
  });
  const disable = useForm({});
  const [confirming, setConfirming] = useState(false);
  return (
    <ConsoleLayout title={application.name}>
      <Link href={`${base}/applications`} className="text-sm font-medium text-brand hover:underline">
        {a.back}
      </Link>
      <div className="mb-8 mt-3 flex flex-wrap items-center gap-3">
        <h1 className="text-2xl font-semibold tracking-tight">{application.name}</h1>
        <span className="rounded-full bg-notice-soft px-2.5 py-0.5 text-xs font-medium text-notice">
          {t.console.sandboxBadge}
        </span>
        <span className="rounded-full bg-canvas px-2.5 py-0.5 text-xs font-medium text-ink-muted">
          {a.status[application.status]}
        </span>
      </div>
      {flash.status ? (
        <Alert tone="success" className="mb-6">
          {flash.status}
        </Alert>
      ) : null}
      {disabled ? (
        <Alert tone="notice" className="mb-6">
          {a.disabledNote}
        </Alert>
      ) : null}
      <p className="mb-6 text-sm text-ink-muted">{t.console.sandboxNote}</p>
      <div className="mb-10 flex flex-wrap items-center gap-3 rounded-panel border border-line bg-surface px-4 py-3">
        <span className="text-sm text-ink-muted">{a.id}</span>
        <code className="break-all font-mono text-sm">{application.id}</code>
        <CopyButton
          text={application.id}
          label={a.copyId}
          done="Identificador copiado."
          failed={t.console.creds.secret.copyFailed}
          variant="ghost"
        />
        <span className="ml-auto text-sm text-ink-muted">
          {a.created} {formatDate(application.created_at)}
        </span>
      </div>

      <div className="space-y-12">
        <CredentialsPanel
          base={base}
          applicationId={application.id}
          credentials={credentials}
          scopes={scopes}
          usableLimit={limits.usableCredentials}
          disabled={disabled}
        />

        {disabled ? null : (
          <section aria-labelledby="primeira-chamada" className="space-y-3">
            <h2 id="primeira-chamada" className="text-lg font-semibold">
              {t.console.quick.title}
            </h2>
            <p className="max-w-3xl text-sm text-ink-muted">{t.console.quick.body}</p>
            {quickStart.map((example) => (
              <div key={example.id} className="space-y-2">
                <p className="text-sm font-medium">{example.title}</p>
                <pre className="overflow-x-auto rounded-panel border border-line bg-ink p-4 font-mono text-sm text-white">
                  <code>{example.command}</code>
                </pre>
                <CopyButton
                  text={example.command}
                  label={t.console.quick.copy}
                  done={t.console.quick.copied}
                  failed={t.console.creds.secret.copyFailed}
                />
              </div>
            ))}
            <p className="text-sm text-ink-muted">{t.console.quick.response}</p>
          </section>
        )}

        <section aria-labelledby="dados" className="grid gap-6 border-t border-line pt-10 lg:grid-cols-[16rem_1fr]">
          <div>
            <h2 id="dados" className="text-lg font-semibold">
              {a.settings}
            </h2>
            <p className="mt-1 text-sm text-ink-muted">{a.settingsBody}</p>
          </div>
          <form
            className="max-w-xl space-y-5"
            onSubmit={(e) => {
              e.preventDefault();
              edit.put(`${base}/applications/${application.id}`);
            }}
          >
            <Field
              label={a.name}
              required
              maxLength={80}
              disabled={disabled}
              error={errors.name}
              value={edit.data.name}
              onChange={(e) => edit.setData("name", e.target.value)}
            />
            <Field
              label={a.description}
              maxLength={200}
              disabled={disabled}
              error={errors.description}
              value={edit.data.description}
              onChange={(e) => edit.setData("description", e.target.value)}
            />
            <div className="space-y-1.5">
              <label htmlFor="return-urls" className="block text-sm font-medium">
                {a.returnUrls}
              </label>
              <textarea
                id="return-urls"
                rows={4}
                spellCheck={false}
                disabled={disabled}
                aria-invalid={errors.return_urls ? true : undefined}
                aria-describedby="return-urls-hint"
                className="block w-full rounded-control border border-line-strong bg-surface px-3 py-2 font-mono text-sm"
                value={edit.data.return_urls}
                onChange={(e) => edit.setData("return_urls", e.target.value)}
              />
              <p
                id="return-urls-hint"
                className={errors.return_urls ? "text-sm text-danger" : "text-sm text-ink-muted"}
              >
                {errors.return_urls ?? `${a.returnUrlsHint} (máx. ${limits.maxUrls})`}
              </p>
            </div>
            {disabled ? null : (
              <Button type="submit" disabled={edit.processing}>
                {edit.processing ? t.common.saving : t.common.save}
              </Button>
            )}
          </form>
        </section>

        {disabled ? null : (
          <section
            aria-labelledby="desativar"
            className="grid gap-6 border-t border-line pt-10 lg:grid-cols-[16rem_1fr]"
          >
            <div>
              <h2 id="desativar" className="text-lg font-semibold">
                {a.danger}
              </h2>
            </div>
            <div className="max-w-xl space-y-4">
              <p className="text-sm text-ink-muted">{a.dangerBody}</p>
              {confirming ? (
                <div
                  role="alertdialog"
                  aria-labelledby="desativar-titulo"
                  className="space-y-3 rounded-control border border-danger/30 bg-danger-soft p-4"
                >
                  <p id="desativar-titulo" className="font-medium">
                    {a.danger}?
                  </p>
                  <div className="flex gap-2">
                    <Button autoFocus variant="secondary" onClick={() => setConfirming(false)}>
                      {t.common.cancel}
                    </Button>
                    <Button
                      variant="danger"
                      disabled={disable.processing}
                      onClick={() => disable.post(`${base}/applications/${application.id}/disable`)}
                    >
                      {a.dangerConfirm}
                    </Button>
                  </div>
                </div>
              ) : (
                <Button variant="danger" onClick={() => setConfirming(true)}>
                  {a.dangerAction}
                </Button>
              )}
            </div>
          </section>
        )}
      </div>
    </ConsoleLayout>
  );
}
