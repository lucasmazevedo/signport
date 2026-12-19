import { router, useForm, usePage } from "@inertiajs/react";
import { t } from "@/i18n/pt-BR";
import { AppLayout } from "@/layouts/app-layout";
import type { SharedProps } from "@/lib/types";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";

type Props = { errors?: Record<string, string> };

export default function Settings({ errors = {} }: Props) {
  const { auth, flash } = usePage<SharedProps>().props;
  const profile = useForm({ name: auth.user?.name ?? "" });
  const password = useForm({ current_password: "", password: "", password_confirmation: "" });
  return (
    <AppLayout title={t.settings.title}>
      <h1 className="mb-8 text-2xl font-semibold tracking-tight">{t.settings.title}</h1>
      {flash.status ? (
        <Alert tone="success" className="mb-6">
          {flash.status}
        </Alert>
      ) : null}
      <div className="space-y-12">
        <section aria-labelledby="perfil" className="grid gap-6 lg:grid-cols-[16rem_1fr]">
          <div>
            <h2 id="perfil" className="text-base font-semibold">
              {t.settings.profile}
            </h2>
            <p className="mt-1 text-sm text-ink-muted">{t.settings.profileBody}</p>
          </div>
          <form
            className="max-w-md space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              profile.put("/settings/profile");
            }}
          >
            <Field
              label={t.common.name}
              required
              maxLength={120}
              error={errors.name}
              value={profile.data.name}
              onChange={(e) => profile.setData("name", e.target.value)}
            />
            <Field label={t.common.email} type="email" value={auth.user?.email ?? ""} readOnly />
            <Button type="submit" disabled={profile.processing}>
              {profile.processing ? t.common.saving : t.common.save}
            </Button>
          </form>
        </section>
        <section aria-labelledby="seguranca" className="grid gap-6 border-t border-line pt-10 lg:grid-cols-[16rem_1fr]">
          <div>
            <h2 id="seguranca" className="text-base font-semibold">
              {t.settings.security}
            </h2>
            <p className="mt-1 text-sm text-ink-muted">{t.settings.securityBody}</p>
          </div>
          <div className="max-w-md space-y-10">
            <form
              className="space-y-4"
              onSubmit={(e) => {
                e.preventDefault();
                password.put("/settings/password", { onSuccess: () => password.reset() });
              }}
            >
              <Field
                label={t.settings.currentPassword}
                type="password"
                autoComplete="current-password"
                required
                error={errors.current_password}
                value={password.data.current_password}
                onChange={(e) => password.setData("current_password", e.target.value)}
              />
              <Field
                label={t.settings.newPassword}
                type="password"
                autoComplete="new-password"
                required
                minLength={12}
                hint={t.auth.passwordHint}
                error={errors.password}
                value={password.data.password}
                onChange={(e) => password.setData("password", e.target.value)}
              />
              <Field
                label={t.auth.confirmPassword}
                type="password"
                autoComplete="new-password"
                required
                value={password.data.password_confirmation}
                onChange={(e) => password.setData("password_confirmation", e.target.value)}
              />
              <Button type="submit" disabled={password.processing}>
                {t.settings.changePassword}
              </Button>
            </form>
            <div className="border-t border-line pt-8">
              <h3 className="text-sm font-semibold">{t.settings.signOutEverywhere}</h3>
              <p className="mb-4 mt-1 text-sm text-ink-muted">{t.settings.signOutEverywhereBody}</p>
              <Button variant="danger" onClick={() => router.post("/logout/everywhere")}>
                {t.settings.signOutEverywhere}
              </Button>
            </div>
          </div>
        </section>
      </div>
    </AppLayout>
  );
}
