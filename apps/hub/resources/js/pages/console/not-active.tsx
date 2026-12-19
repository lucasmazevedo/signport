import { usePage } from "@inertiajs/react";
import { Lock } from "lucide-react";
import { t } from "@/i18n/pt-BR";
import { ConsoleLayout } from "@/layouts/console-layout";
import type { SharedProps } from "@/lib/types";
import { Button } from "@/ui/button";
import { EmptyState } from "@/ui/empty-state";

export default function NotActive() {
  const { urls } = usePage<SharedProps>().props;
  return (
    <ConsoleLayout title={t.console.notActiveTitle}>
      <h1 className="mb-8 text-2xl font-semibold tracking-tight">{t.console.title}</h1>
      <EmptyState icon={Lock} title={t.console.notActiveTitle} body={t.console.notActiveBody} />
      <div className="mt-6 flex justify-center">
        <Button asChild variant="secondary">
          <a href={urls.app}>{t.console.backToApp}</a>
        </Button>
      </div>
    </ConsoleLayout>
  );
}
