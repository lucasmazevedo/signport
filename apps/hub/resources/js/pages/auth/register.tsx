import { Link, useForm } from "@inertiajs/react";
import { t } from "@/i18n/pt-BR";
import { AuthLayout } from "@/layouts/auth-layout";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";

type Props = { errors?: Record<string, string>; invalid?: boolean };

export default function Register({ errors = {} }: Props) {
  const form = useForm({ name: "", email: "", password: "", password_confirmation: "" });
  const mismatch = form.data.password_confirmation !== "" && form.data.password !== form.data.password_confirmation;
  return (
    <AuthLayout
      title={t.auth.registerTitle}
      footer={
        <p>
          {t.auth.haveAccount}{" "}
          <Link href="/entrar" className="font-medium text-brand underline-offset-2 hover:underline">
            {t.auth.loginSubmit}
          </Link>
        </p>
      }
    >
      <form
        className="space-y-4"
        onSubmit={(event) => {
          event.preventDefault();
          form.post("/cadastro");
        }}
      >
        <Field
          label={t.common.name}
          autoComplete="name"
          required
          maxLength={120}
          error={errors.name}
          value={form.data.name}
          onChange={(e) => form.setData("name", e.target.value)}
        />
        <Field
          label={t.common.email}
          type="email"
          autoComplete="email"
          required
          maxLength={254}
          error={errors.email}
          value={form.data.email}
          onChange={(e) => form.setData("email", e.target.value)}
        />
        <Field
          label={t.common.password}
          type="password"
          autoComplete="new-password"
          required
          minLength={12}
          hint={t.auth.passwordHint}
          error={errors.password}
          value={form.data.password}
          onChange={(e) => form.setData("password", e.target.value)}
        />
        <Field
          label={t.auth.confirmPassword}
          type="password"
          autoComplete="new-password"
          required
          error={mismatch ? " " : undefined}
          value={form.data.password_confirmation}
          onChange={(e) => form.setData("password_confirmation", e.target.value)}
        />
        {mismatch ? <Alert tone="danger">As senhas não são iguais.</Alert> : null}
        <Button type="submit" disabled={form.processing || mismatch}>
          {t.auth.registerSubmit}
        </Button>
      </form>
    </AuthLayout>
  );
}
