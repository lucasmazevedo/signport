// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo
import { Link, router, usePage } from "@inertiajs/react";
import { useState } from "react";
import { formatDateTime } from "@/documents/format";
import { t } from "@/i18n/pt-BR";
import { AuthLayout } from "@/layouts/auth-layout";
import type { SharedProps } from "@/lib/types";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";

type Props = {
  requestId: string;
  invitation: {
    state: "missing" | "usable" | "expired" | "invalid";
    forYou: boolean;
    purpose: string | null;
    expiresAt: string | null;
  };
  account: { email: string } | null;
  registration: boolean;
};

const link = "font-medium text-brand underline underline-offset-2";

export default function Review({ requestId, invitation, account, registration }: Props) {
  const i = t.invitation;
  const { flash } = usePage<SharedProps>().props;
  const [accepting, setAccepting] = useState(false);
  const { state } = invitation;

  const accept = () => {
    if (accepting) return;
    router.post(
      `/sign/${requestId}/aceitar`,
      {},
      { onStart: () => setAccepting(true), onFinish: () => setAccepting(false) },
    );
  };

  return (
    <AuthLayout title={i.title}>
      {flash.status ? (
        <Alert tone="danger" className="mb-4">
          {flash.status}
        </Alert>
      ) : null}
      {state !== "usable" ? (
        <Alert tone="notice">{state === "missing" ? i.missing : state === "expired" ? i.expired : i.invalid}</Alert>
      ) : account === null ? (
        <>
          <p className="text-sm text-ink-muted">{i.visitor}</p>
          <div className="mt-4 flex flex-wrap gap-3">
            <Button asChild variant="primary">
              <Link href="/entrar">{i.signIn}</Link>
            </Button>
            {registration ? (
              <Button asChild variant="secondary">
                <Link href="/cadastro">{i.register}</Link>
              </Button>
            ) : null}
          </div>
        </>
      ) : invitation.forYou ? (
        <>
          <dl className="divide-y divide-line rounded-panel border border-line bg-surface text-sm">
            <div className="flex justify-between gap-3 px-3 py-2">
              <dt className="text-ink-muted">{i.purpose}</dt>
              <dd className="text-right font-medium">{invitation.purpose}</dd>
            </div>
            <div className="flex justify-between gap-3 px-3 py-2">
              <dt className="text-ink-muted">{i.deadline}</dt>
              <dd className="text-right font-medium">
                {invitation.expiresAt ? formatDateTime(invitation.expiresAt) : "—"}
              </dd>
            </div>
          </dl>
          <p className="my-4 text-sm text-ink-muted">{i.acceptBody}</p>
          <Button variant="primary" onClick={accept} disabled={accepting}>
            {accepting ? i.accepting : i.accept}
          </Button>
        </>
      ) : (
        <Alert tone="notice">{i.wrongAccount}</Alert>
      )}
      {account ? (
        <p className="mt-6 text-sm text-ink-muted">
          {i.signedInAs(account.email)}{" "}
          <button type="button" className={link} onClick={() => router.post("/sair", { keepInvitation: true })}>
            {i.signOut}
          </button>
        </p>
      ) : null}
    </AuthLayout>
  );
}
