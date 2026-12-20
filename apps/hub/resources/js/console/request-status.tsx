import { t } from "@/i18n/pt-BR";

export function RequestStatus({ status }: { status: string }) {
  const tone = status === "awaiting_signer" ? "bg-notice-soft text-notice" : "bg-canvas text-ink-muted";
  return (
    <span className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${tone}`}>
      {t.console.requests.status[status] ?? status}
    </span>
  );
}
