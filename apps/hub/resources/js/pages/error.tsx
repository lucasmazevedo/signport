import { Link } from "@inertiajs/react";
import { t } from "@/i18n/pt-BR";
import { AuthLayout } from "@/layouts/auth-layout";

const titles: Record<number, string> = {
  403: t.errors.forbidden,
  404: t.errors.notFound,
  419: t.errors.expired,
  429: t.errors.tooMany,
};

export default function ErrorPage({ status }: { status: number }) {
  return (
    <AuthLayout title={titles[status] ?? t.errors.server}>
      <Link href="/" className="font-medium text-brand underline-offset-2 hover:underline">
        {t.errors.home}
      </Link>
    </AuthLayout>
  );
}
