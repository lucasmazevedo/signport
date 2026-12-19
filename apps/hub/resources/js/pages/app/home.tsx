import { usePage } from "@inertiajs/react";
import { FileText } from "lucide-react";
import { t } from "@/i18n/pt-BR";
import { AppLayout } from "@/layouts/app-layout";
import type { SharedProps } from "@/lib/types";
import { EmptyState } from "@/ui/empty-state";

export default function Home() {
  const { auth, workspace } = usePage<SharedProps>().props;
  return (
    <AppLayout title={t.home.title}>
      <header className="mb-8">
        <h1 className="text-2xl font-semibold tracking-tight">{t.home.welcome(auth.user?.name ?? "")}</h1>
        {workspace ? (
          <p className="mt-1 text-ink-muted">
            {t.home.personalWorkspace}: {workspace.name}
          </p>
        ) : null}
      </header>
      <EmptyState icon={FileText} title={t.home.emptyTitle} body={t.home.emptyBody} status={t.home.emptyStatus} />
    </AppLayout>
  );
}
