import { useForm, usePage } from "@inertiajs/react";
import { Lock } from "lucide-react";
import { t } from "@/i18n/pt-BR";
import { ConsoleLayout } from "@/layouts/console-layout";
import { useBase } from "@/lib/paths";
import type { SharedProps } from "@/lib/types";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";
import { EmptyState } from "@/ui/empty-state";

/** Developer access is off: say what it is, and offer the switch only to the person who may use it. */
export default function Activation({ mayActivate }: { mayActivate: boolean }) {
  const { urls, flash } = usePage<SharedProps>().props;
  const base = useBase();
  const form = useForm({});
  return (
    <ConsoleLayout title={t.console.notActiveTitle}>
      <h1 className="mb-8 text-2xl font-semibold tracking-tight">{t.console.title}</h1>
      {flash.status ? (
        <Alert tone="success" className="mb-6">
          {flash.status}
        </Alert>
      ) : null}
      <EmptyState icon={Lock} title={t.console.notActiveTitle} body={t.console.notActiveBody} />
      <div className="mx-auto mt-8 max-w-xl space-y-4 rounded-panel border border-line bg-surface p-6">
        <h2 className="text-base font-semibold">{t.console.activateTitle}</h2>
        <p className="text-sm text-ink-muted">{t.console.activateBody}</p>
        {mayActivate ? (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              form.post(`${base}/developer-access`);
            }}
          >
            <Button type="submit" disabled={form.processing}>
              {form.processing ? t.console.activating : t.console.activateAction}
            </Button>
          </form>
        ) : (
          <Alert tone="notice">{t.console.activateDenied}</Alert>
        )}
        <Button asChild variant="ghost">
          <a href={urls.app}>{t.console.backToApp}</a>
        </Button>
      </div>
    </ConsoleLayout>
  );
}
