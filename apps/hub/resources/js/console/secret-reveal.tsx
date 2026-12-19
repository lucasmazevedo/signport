import { KeyRound } from "lucide-react";
import { useId, useState } from "react";
import { CopyButton } from "@/console/copy-button";
import { t } from "@/i18n/pt-BR";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";

/**
 * Shows a credential's secret once. It lives only in the state of the component that made the request: it is never a
 * page prop, a URL, a form value or storage, so refreshing, going back or restoring the page cannot show it again.
 */
export function SecretReveal({ token, label, onDone }: { token: string; label: string; onDone: () => void }) {
  const [saved, setSaved] = useState(false);
  const checkbox = useId();
  return (
    <section aria-labelledby="segredo-titulo" className="rounded-panel border-2 border-notice/40 bg-notice-soft p-5">
      <div className="flex items-start gap-3">
        <KeyRound aria-hidden className="mt-0.5 size-5 shrink-0 text-notice" />
        <div className="min-w-0 flex-1 space-y-4">
          <div>
            <h3 id="segredo-titulo" className="text-base font-semibold">
              {t.console.creds.secret.title}
            </h3>
            <p className="mt-1 text-sm text-ink-muted">{label}</p>
          </div>
          <Alert tone="notice">{t.console.creds.secret.body}</Alert>
          <div>
            <p className="mb-1.5 text-sm font-medium">{t.console.creds.secret.label}</p>
            <code
              data-testid="secret"
              className="block select-all break-all rounded-control border border-line-strong bg-surface px-3 py-2.5 font-mono text-sm"
            >
              {token}
            </code>
          </div>
          <CopyButton
            text={token}
            label={t.console.creds.secret.copy}
            done={t.console.creds.secret.copied}
            failed={t.console.creds.secret.copyFailed}
          />
          <div className="flex items-center gap-2">
            <input
              id={checkbox}
              type="checkbox"
              checked={saved}
              onChange={(e) => setSaved(e.target.checked)}
              className="size-4 accent-brand"
            />
            <label htmlFor={checkbox} className="text-sm">
              {t.console.creds.secret.saved}
            </label>
          </div>
          <Button disabled={!saved} onClick={onDone}>
            {t.console.creds.secret.done}
          </Button>
        </div>
      </div>
    </section>
  );
}
