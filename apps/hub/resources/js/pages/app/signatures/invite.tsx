// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo
import { Link, router } from "@inertiajs/react";
import { ArrowLeft } from "lucide-react";
import { type FormEvent, useState } from "react";
import { t } from "@/i18n/pt-BR";
import { AppLayout } from "@/layouts/app-layout";
import { useBase } from "@/lib/paths";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";

type Props = {
  document: { id: string; name: string; archived: boolean };
  version: number;
  purposes: { code: string; label: string }[];
  days: number[];
  email: string;
  errors: Record<string, string>;
};

const select = "block h-10 w-full rounded-control border border-line-strong bg-surface px-3 text-ink";

export default function Invite({ document: doc, version, purposes, days, email, errors }: Props) {
  const base = useBase();
  const i = t.signatures.invite;
  const [form, setForm] = useState({ email, purpose: purposes[0]?.code ?? "", days: String(days[1] ?? days[0] ?? 7) });
  const [sending, setSending] = useState(false);
  const back = `${base}/documentos/${doc.id}?versao=${version}`;

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (sending) return;
    router.post(`${base}/documentos/${doc.id}/versoes/${version}/convite`, form, {
      onStart: () => setSending(true),
      onFinish: () => setSending(false),
    });
  };

  return (
    <AppLayout title={i.title}>
      <Link href={back} className="mb-4 inline-flex items-center gap-1.5 text-sm text-ink-muted hover:text-ink">
        <ArrowLeft aria-hidden className="size-4" />
        {i.back}
      </Link>
      <div className="max-w-xl">
        <h1 className="text-2xl font-semibold tracking-tight">{i.title}</h1>
        <p className="mt-1 break-words text-sm text-ink-muted">{i.lead(doc.name, version)}</p>
        {doc.archived ? (
          <Alert tone="notice" className="mt-6">
            {i.archived}
          </Alert>
        ) : (
          <form onSubmit={submit} className="mt-6 space-y-4" noValidate>
            <Field
              label={i.email}
              hint={i.emailHint}
              error={errors.email}
              type="email"
              name="email"
              autoComplete="off"
              required
              value={form.email}
              onChange={(e) => setForm({ ...form, email: e.target.value })}
            />
            <label className="block space-y-1.5 text-sm font-medium">
              <span className="block">{i.purpose}</span>
              <select
                className={select}
                value={form.purpose}
                onChange={(e) => setForm({ ...form, purpose: e.target.value })}
              >
                {purposes.map((p) => (
                  <option key={p.code} value={p.code}>
                    {p.label}
                  </option>
                ))}
              </select>
            </label>
            <label className="block space-y-1.5 text-sm font-medium">
              <span className="block">{i.days}</span>
              <select className={select} value={form.days} onChange={(e) => setForm({ ...form, days: e.target.value })}>
                {days.map((n) => (
                  <option key={n} value={n}>
                    {i.daysOption(n)}
                  </option>
                ))}
              </select>
              {errors.days ? <span className="block font-normal text-danger">{errors.days}</span> : null}
            </label>
            <Alert tone="notice">
              {i.review} {i.identity}
            </Alert>
            <Button type="submit" variant="primary" disabled={sending}>
              {sending ? i.submitting : i.submit}
            </Button>
          </form>
        )}
      </div>
    </AppLayout>
  );
}
