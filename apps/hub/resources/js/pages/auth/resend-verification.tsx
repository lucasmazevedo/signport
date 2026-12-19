import { Link, useForm } from "@inertiajs/react";
import { t } from "@/i18n/pt-BR";
import { AuthLayout } from "@/layouts/auth-layout";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";

export default function ResendVerification() {
  const form = useForm({ email: "" });
  return (
    <AuthLayout
      title={t.auth.resendTitle}
      footer={
        <Link href="/entrar" className="font-medium text-brand underline-offset-2 hover:underline">
          {t.auth.backToLogin}
        </Link>
      }
    >
      <p className="mb-4 text-ink-muted">{t.auth.resendBody}</p>
      <form
        className="space-y-4"
        onSubmit={(event) => {
          event.preventDefault();
          form.post("/reenviar-confirmacao");
        }}
      >
        <Field
          label={t.common.email}
          type="email"
          autoComplete="email"
          required
          maxLength={254}
          value={form.data.email}
          onChange={(e) => form.setData("email", e.target.value)}
        />
        <Button type="submit" disabled={form.processing}>
          {t.auth.resendSubmit}
        </Button>
      </form>
    </AuthLayout>
  );
}
