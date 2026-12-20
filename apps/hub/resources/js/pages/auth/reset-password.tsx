import { useForm } from "@inertiajs/react";
import { t } from "@/i18n/pt-BR";
import { AuthLayout } from "@/layouts/auth-layout";
import { useFragmentToken } from "@/lib/fragment-token";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";

type Props = { token: string; invalid?: boolean; errors?: Record<string, string> };

export default function ResetPassword({ token, invalid = false, errors = {} }: Props) {
  const form = useForm({ token: useFragmentToken(token), password: "", password_confirmation: "" });
  return (
    <AuthLayout title={t.auth.resetTitle}>
      <form
        className="space-y-4"
        onSubmit={(event) => {
          event.preventDefault();
          form.post("/redefinir-senha");
        }}
      >
        {invalid ? <Alert tone="danger">{t.auth.resetInvalid}</Alert> : null}
        <Field
          label={t.settings.newPassword}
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
          value={form.data.password_confirmation}
          onChange={(e) => form.setData("password_confirmation", e.target.value)}
        />
        <Button type="submit" disabled={form.processing}>
          {t.auth.resetSubmit}
        </Button>
      </form>
    </AuthLayout>
  );
}
