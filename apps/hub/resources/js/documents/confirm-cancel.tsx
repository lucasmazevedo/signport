// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo
import { router } from "@inertiajs/react";
import { Ban } from "lucide-react";
import { useRef, useState } from "react";
import { t } from "@/i18n/pt-BR";
import { Button } from "@/ui/button";

/**
 * The cancel button of a request and its confirmation. The question only shows while the request can still be cancelled:
 * after the cancellation the same component stays mounted with the new request.
 */
export function ConfirmCancel({ action, body, open }: { action: string; body: string; open: boolean }) {
  const d = t.signatures.detail;
  const [confirming, setConfirming] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const opener = useRef<HTMLButtonElement>(null);
  if (!open) return null;

  const cancel = () => {
    if (cancelling) return;
    router.post(action, {}, { onStart: () => setCancelling(true), onFinish: () => setCancelling(false) });
  };
  const dismiss = () => {
    if (cancelling) return;
    setConfirming(false);
    // The opener is disabled while the question is up; it takes the focus back on the next frame.
    setTimeout(() => opener.current?.focus(), 0);
  };

  return (
    <div className="mb-6">
      <Button ref={opener} variant="danger" onClick={() => setConfirming(true)} disabled={confirming}>
        <Ban aria-hidden className="size-4" />
        {d.cancel}
      </Button>
      {confirming ? (
        <div
          role="alertdialog"
          aria-labelledby="cancelar-titulo"
          aria-describedby="cancelar-corpo"
          onKeyDown={(event) => {
            if (event.key === "Escape") dismiss();
          }}
          className="mt-3 rounded-panel border border-danger/30 bg-danger-soft p-4"
        >
          <h2 id="cancelar-titulo" className="font-semibold">
            {d.cancelTitle}
          </h2>
          <p id="cancelar-corpo" className="mt-1 text-sm text-ink-muted">
            {body}
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            <Button variant="danger" onClick={cancel} disabled={cancelling} autoFocus>
              {cancelling ? d.cancelling : d.cancelConfirm}
            </Button>
            <Button variant="secondary" onClick={dismiss} disabled={cancelling}>
              {d.keep}
            </Button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
