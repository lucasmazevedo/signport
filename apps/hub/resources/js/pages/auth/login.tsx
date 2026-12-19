import { Link, useForm } from "@inertiajs/react";
import { t } from "@/i18n/pt-BR";
import { AuthLayout } from "@/layouts/auth-layout";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";

type Props = { failed?: boolean; status?: string | null; registration: "closed" | "open" | "invite" };

export default function Login({ failed = false, status = null, registration }: Props) {
  const form = useForm({ email: "", password: "" });
  return (
    <AuthLayout
      title={t.auth.loginTitle}
      footer={
        registration === "open" ? (
          <p>
            {t.auth.noAccount}{" "}
            <Link href="/register" className="font-medium text-brand underline-offset-2 hover:underline">
              {t.auth.createAccount}
            </Link>
          </p>
        ) : null
      }
    >
      <form
        className="space-y-4"
        onSubmit={(event) => {
          event.preventDefault();
          form.post("/login");
        }}
      >
        {status ? <Alert tone="success">{status}</Alert> : null}
        {failed ? <Alert tone="danger">{t.auth.loginFailed}</Alert> : null}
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
          <Link href="/forgot-password" className="text-sm font-medium text-brand underline-offset-2 hover:underline">
            {t.auth.forgot}
          </Link>
        </div>
      </form>
    </AuthLayout>
  );
}
