// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo
import { Link, router, usePage } from "@inertiajs/react";
import { ArrowLeft, Send } from "lucide-react";
import { useState } from "react";
import { ConfirmCancel } from "@/documents/confirm-cancel";
import { formatDateTime } from "@/documents/format";
import type { SentRow } from "@/documents/types";
import { t } from "@/i18n/pt-BR";
import { AppLayout } from "@/layouts/app-layout";
import { useBase } from "@/lib/paths";
import type { SharedProps } from "@/lib/types";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";
import { StatusPill } from "./index";

export default function Sent({ request }: { request: SentRow }) {
  const base = useBase();
  const s = t.signatures.sent;
  const d = t.signatures.detail;
  const { flash } = usePage<SharedProps>().props;
  const [resending, setResending] = useState(false);
  const path = `${base}/assinaturas/enviadas/${request.id}`;
  const live = request.status === "awaiting_signer" || request.status === "open";
  const next = {
    awaiting_signer: s.nextWaiting,
    open: s.nextOpen,
    cancelled: s.nextCancelled,
    expired: s.nextExpired,
  }[request.status];

  const resend = () => {
    if (resending) return;
    router.post(`${path}/reenviar`, {}, { onStart: () => setResending(true), onFinish: () => setResending(false) });
  };

  return (
    <AppLayout title={request.name}>
      <Link
        href={`${base}/assinaturas`}
        className="mb-4 inline-flex items-center gap-1.5 text-sm text-ink-muted hover:text-ink"
      >
        <ArrowLeft aria-hidden className="size-4" />
        {t.signatures.back}
      </Link>
      <header className="mb-6">
        <h1 className="break-words text-2xl font-semibold tracking-tight">{request.name}</h1>
        <p className="mt-1 flex flex-wrap items-center gap-2 text-sm text-ink-muted">
          <StatusPill status={request.status} labels={t.signatures.sentStatus} />
          {t.documents.version(request.version)} · {request.purpose}
        </p>
      </header>

      {flash.status ? (
        <Alert tone="notice" className="mb-6">
          {flash.status}
        </Alert>
      ) : null}
      <Alert tone="notice" className="mb-6">
        <strong className="font-medium">{d.nextTitle}.</strong> {next ?? s.nextClosed}
        {request.status !== "awaiting_signer" ? (
          <Link
            className="mt-2 block font-medium text-brand underline underline-offset-2"
            href={`${base}/assinaturas/${request.id}/resultado`}
          >
            {t.result.openResult}
          </Link>
        ) : null}
      </Alert>

      {request.status === "awaiting_signer" ? (
        <div className="mb-3">
          <Button variant="secondary" onClick={resend} disabled={resending}>
            <Send aria-hidden className="size-4" />
            {resending ? s.resending : s.resend}
          </Button>
        </div>
      ) : null}
      <ConfirmCancel action={`${path}/cancelar`} body={s.cancelBody} open={live} />

      <dl className="max-w-xl divide-y divide-line rounded-panel border border-line bg-surface text-sm">
        {[
          [s.signer, request.signerEmail],
          [s.createdAt, formatDateTime(request.createdAt)],
          [s.expiresAt, formatDateTime(request.expiresAt)],
        ].map(([k, v]) => (
          <div key={k} className="flex flex-wrap justify-between gap-3 px-3 py-2">
            <dt className="text-ink-muted">{k}</dt>
            <dd className="break-all text-right font-medium">{v}</dd>
          </div>
        ))}
      </dl>
    </AppLayout>
  );
}
