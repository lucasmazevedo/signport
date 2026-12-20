import { useForm, usePage } from "@inertiajs/react";
import { useState } from "react";
import { t } from "@/i18n/pt-BR";
import { ConsoleLayout } from "@/layouts/console-layout";
import { useBase } from "@/lib/paths";
import type { SharedProps } from "@/lib/types";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";

type Props = {
  credentials: { id: string; public_id: string; label: string; application_id: string; application_name: string }[];
};

export default function Suspended({ credentials }: Props) {
  const base = useBase();
  const { flash } = usePage<SharedProps>().props;
  const s = t.console.suspended;
  const c = t.console.creds;
  const revoke = useForm({});
  const [confirming, setConfirming] = useState<string | null>(null);
  return (
    <ConsoleLayout title={s.title}>
      <h1 className="mb-3 text-2xl font-semibold tracking-tight">{s.title}</h1>
      <Alert tone="notice" className="mb-6">
        {s.body}
      </Alert>
      {flash.status ? (
        <Alert tone="success" className="mb-6">
          {flash.status}
        </Alert>
      ) : null}
      {credentials.length === 0 ? (
        <p className="text-sm text-ink-muted">{s.empty}</p>
      ) : (
        <ul className="divide-y divide-line rounded-panel border border-line bg-surface">
          {credentials.map((credential) => (
            <li key={credential.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
              <span className="min-w-0">
                <span className="block font-medium">
                  {credential.application_name} · {credential.label}
                </span>
                <span className="block font-mono text-xs text-ink-muted">{credential.public_id}</span>
              </span>
              {confirming === credential.id ? (
                <span role="alertdialog" aria-label={c.revokeTitle} className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-medium">{c.revokeTitle}</span>
                  {/* biome-ignore lint/a11y/noAutofocus: the confirmation opens on the safe choice */}
                  <Button autoFocus variant="secondary" onClick={() => setConfirming(null)}>
                    {c.keep}
                  </Button>
                  <Button
                    variant="danger"
                    disabled={revoke.processing}
                    onClick={() =>
                      revoke.post(
                        `${base}/applications/${credential.application_id}/credentials/${credential.id}/revoke`,
                        { onFinish: () => setConfirming(null) },
                      )
                    }
                  >
                    {c.revokeConfirm}
                  </Button>
                </span>
              ) : (
                <Button variant="danger" onClick={() => setConfirming(credential.id)}>
                  {c.revoke}
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
    </ConsoleLayout>
  );
}
