import { useForm } from "@inertiajs/react";
import { t } from "@/i18n/pt-BR";
import { AuthLayout } from "@/layouts/auth-layout";
import { Button } from "@/ui/button";

/** The link of the e-mail only opens this page; the address is confirmed by the button, so a link scanner cannot do it. */
export default function Verify({ token }: { token: string }) {
  const form = useForm({ token });
  return (
    <AuthLayout title={t.auth.verifyTitle}>
      <p className="mb-4 text-ink-muted">{t.auth.verifyConfirmBody}</p>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          form.post("/verificar-email");
        }}
      >
        <Button type="submit" disabled={form.processing || token === ""}>
          {t.auth.verifyConfirm}
        </Button>
      </form>
    </AuthLayout>
  );
}
