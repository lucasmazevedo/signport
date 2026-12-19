import { useForm } from "@inertiajs/react";
import { t } from "@/i18n/pt-BR";
import { AuthLayout } from "@/layouts/auth-layout";
import { useFragmentToken } from "@/lib/fragment-token";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";

type Props = { token: string; errors?: Record<string, string> };

/**
 * The link of the e-mail only opens this page. The address is confirmed by sending the token together with the password
 * chosen at sign-up, so neither a link scanner nor someone else's registration can activate the account.
 */
export default function Verify({ token, errors = {} }: Props) {
  const form = useForm({ token: useFragmentToken(token), password: "" });
  return (
    <AuthLayout title={t.auth.verifyTitle}>
      <p className="mb-4 text-ink-muted">{t.auth.verifyConfirmBody}</p>
      <form
        className="space-y-4"
        onSubmit={(event) => {
          event.preventDefault();
          form.post("/verificar-email");
        }}
      >
        <Field
          label={t.common.password}
          type="password"
          autoComplete="current-password"
          required
          error={errors.password}
          value={form.data.password}
          onChange={(e) => form.setData("password", e.target.value)}
        />
        <Button type="submit" disabled={form.processing || form.data.token === ""}>
          {t.auth.verifyConfirm}
        </Button>
      </form>
    </AuthLayout>
  );
}
