import { t } from "@/i18n/pt-BR";

/** Permanent notice: this build runs in development mode and signs nothing for real. */
export function DevBanner() {
  return (
    <div role="note" className="border-b border-notice/20 bg-notice-soft px-4 py-1.5 text-center text-xs text-notice">
      <strong className="font-semibold">{t.common.development}.</strong> {t.common.developmentDetail}
    </div>
  );
}
