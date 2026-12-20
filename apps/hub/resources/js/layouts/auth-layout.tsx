import { Head } from "@inertiajs/react";
import type { ReactNode } from "react";
import { brand } from "@/brand";
import { t } from "@/i18n/pt-BR";
import { DevBanner } from "@/ui/dev-banner";
import { Logo } from "@/ui/logo";

export function AuthLayout({ title, children, footer }: { title: string; children: ReactNode; footer?: ReactNode }) {
  return (
    <div className="flex min-h-dvh flex-col">
      <Head title={`${title} — ${brand.name}`} />
      <DevBanner />
      <main id="conteudo" className="mx-auto flex w-full max-w-md flex-1 flex-col justify-center px-5 py-10">
        <div className="mb-8">
          <Logo />
        </div>
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        <div className="mt-6">{children}</div>
        {footer ? <div className="mt-6 text-sm text-ink-muted">{footer}</div> : null}
      </main>
      <p className="px-5 pb-6 text-center text-xs text-ink-faint">{t.common.development}</p>
    </div>
  );
}
