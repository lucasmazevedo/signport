import { Link } from "@inertiajs/react";
import { t } from "@/i18n/pt-BR";
import { AuthLayout } from "@/layouts/auth-layout";
import { Alert } from "@/ui/alert";

type Props = {
  kind:
    | "register-sent"
    | "verified"
    | "verify-invalid"
    | "recover-sent"
    | "resend-sent"
    | "reset-done"
    | "closed"
    | "invite-only";
};

const copy = {
  "register-sent": {
    title: t.auth.verifyTitle,
    body: `${t.auth.registerNeutral} ${t.auth.verifyBody}`,
    tone: "notice",
  },
  verified: { title: t.auth.verifyTitle, body: t.auth.verifyDone, tone: "success" },
  "verify-invalid": { title: t.auth.verifyTitle, body: t.auth.verifyInvalid, tone: "danger" },
  "recover-sent": { title: t.auth.recoverTitle, body: t.auth.recoverNeutral, tone: "notice" },
  "resend-sent": { title: t.auth.resendTitle, body: t.auth.resendNeutral, tone: "notice" },
  "reset-done": { title: t.auth.resetTitle, body: t.auth.resetDone, tone: "success" },
  closed: { title: t.auth.registerTitle, body: t.auth.registerClosed, tone: "notice" },
  "invite-only": { title: t.auth.registerTitle, body: t.auth.registerInviteOnly, tone: "notice" },
} as const;

export default function Notice({ kind }: Props) {
  const { title, body, tone } = copy[kind];
  return (
    <AuthLayout title={title}>
      <Alert tone={tone}>{body}</Alert>
      {kind === "register-sent" || kind === "verify-invalid" ? (
        <p className="mt-6 text-sm">
          <Link href="/reenviar-confirmacao" className="font-medium text-brand underline-offset-2 hover:underline">
            {t.auth.verifyResend}
          </Link>
        </p>
      ) : null}
      <p className="mt-6 text-sm">
        <Link href="/entrar" className="font-medium text-brand underline-offset-2 hover:underline">
          {t.auth.backToLogin}
        </Link>
      </p>
    </AuthLayout>
  );
}
