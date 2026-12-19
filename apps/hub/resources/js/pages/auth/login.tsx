import { useForm, usePage } from "@inertiajs/react";
import { t } from "@/i18n/pt-BR";
import { AuthLayout } from "@/layouts/auth-layout";
import { useBase } from "@/lib/paths";
import type { SharedProps } from "@/lib/types";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";
import { SurfaceLink } from "@/ui/surface-link";

type Props = { failed?: boolean; status?: string | null; registration: "closed" | "open" | "invite" };

export default function Login({ failed = false, status = null, registration }: Props) {
  const base = useBase();
  const { surface, urls } = usePage<SharedProps>().props;
  const onConsole = surface === "console";
  const form = useForm({ email: "", password: "" });
  return (
    <AuthLayout
      title={surface === "console" ? t.console.loginTitle : t.auth.loginTitle}
      footer={
        registration === "open" ? (
          <p>
            {t.auth.noAccount}{" "}
            <SurfaceLink
              href={onConsole ? `${urls.app}/cadastro` : "/cadastro"}
              external={onConsole}
              className="font-medium text-brand underline-offset-2 hover:underline"
            >
              {t.auth.createAccount}
            </SurfaceLink>
          </p>
        ) : null
      }
    >
      <form
        className="space-y-4"
        onSubmit={(event) => {
          event.preventDefault();
          form.post(`${base}/entrar`);
        }}
      >
        {status ? <Alert tone="success">{status}</Alert> : null}
        {failed ? (
          <Alert tone="danger">
            {t.auth.loginFailed}{" "}
            <SurfaceLink
              href={onConsole ? `${urls.app}/reenviar-confirmacao` : "/reenviar-confirmacao"}
              external={onConsole}
              className="font-medium underline underline-offset-2"
            >
              {t.auth.verifyResend}
            </SurfaceLink>
          </Alert>
        ) : null}
        <Field
          label={t.common.email}
          type="email"
          autoComplete="username"
          required
          maxLength={254}
          value={form.data.email}
          onChange={(e) => form.setData("email", e.target.value)}
        />
        <Field
          label={t.common.password}
          type="password"
          autoComplete="current-password"
          required
          value={form.data.password}
          onChange={(e) => form.setData("password", e.target.value)}
        />
        <div className="flex items-center justify-between gap-3 pt-1">
          <Button type="submit" disabled={form.processing}>
            {t.auth.loginSubmit}
          </Button>
          <SurfaceLink
            href={onConsole ? `${urls.app}/recuperar-senha` : "/recuperar-senha"}
            external={onConsole}
            className="text-sm font-medium text-brand underline-offset-2 hover:underline"
          >
            {t.auth.forgot}
          </SurfaceLink>
        </div>
      </form>
    </AuthLayout>
  );
}
