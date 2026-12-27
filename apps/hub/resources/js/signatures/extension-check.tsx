// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

import { createContext, useEffect, useRef, useState } from "react";
import { t } from "@/i18n/pt-BR";
import {
  createDetectRequest,
  type DetectOutcome,
  type DetectTransport,
  readDetectResponse,
} from "@/signatures/extension-detect";
import { Button } from "@/ui/button";

export const DETECT_TIMEOUT_MS = 5000;

/**
 * The laboratory transport. No production code provides it, so the check does not exist there: only trusted test code
 * may, and nothing the server sends reaches it.
 */
export const LabDetectTransport = createContext<DetectTransport | null>(null);

type State = DetectOutcome | { kind: "idle" | "checking" | "cancelled" | "timeout" | "failed" };
type Run = { controller: AbortController; timer: ReturnType<typeof setTimeout> };

type Props = {
  transport: DetectTransport;
  /** Told whether the current answer is an application speaking protocol 2. */
  onReady?: (ready: boolean) => void;
  /** Asks once when shown. A detection opens no window and discloses no certificate. */
  auto?: boolean;
};

export function ExtensionCheck({ transport, onReady, auto }: Props) {
  const d = t.signatures.detail.extension;
  const [state, setState] = useState<State>({ kind: "idle" });
  const active = useRef<Run | null>(null);
  const trigger = useRef<HTMLButtonElement>(null);

  // Leaving the page or the request gives up the pending check: its reply changes nothing.
  useEffect(
    () => () => {
      const run = active.current;
      active.current = null;
      if (run) {
        clearTimeout(run.timer);
        run.controller.abort();
      }
    },
    [],
  );

  /** Ends a run, only if it is still the current one. */
  const finish = (controller: AbortController, next: State) => {
    const run = active.current;
    if (run?.controller !== controller) return;
    active.current = null;
    clearTimeout(run.timer);
    setState(next);
    onReady?.(next.kind === "available" && next.protocolVersion === 2);
  };

  const check = () => {
    if (active.current) return;
    const controller = new AbortController();
    const request = createDetectRequest();
    const requestId = request.requestId;
    const timer = setTimeout(() => {
      finish(controller, { kind: "timeout" });
      controller.abort();
    }, DETECT_TIMEOUT_MS);
    active.current = { controller, timer };
    setState({ kind: "checking" });
    onReady?.(false);
    new Promise<unknown>((resolve) => resolve(transport(request, controller.signal))).then(
      (reply) => {
        let outcome: DetectOutcome;
        try {
          outcome = readDetectResponse(reply, requestId);
        } catch {
          outcome = { kind: "invalid" };
        }
        finish(controller, outcome);
      },
      () => finish(controller, { kind: "failed" }),
    );
  };

  const initialCheck = useRef(auto ? check : undefined);
  useEffect(() => initialCheck.current?.(), []);

  const cancel = () => {
    const run = active.current;
    if (!run) return;
    finish(run.controller, { kind: "cancelled" });
    run.controller.abort();
    trigger.current?.focus();
  };

  const message =
    state.kind === "idle"
      ? ""
      : state.kind === "available"
        ? d.available(state.extensionVersion, state.applicationVersion)
        : d[state.kind];
  const checking = state.kind === "checking";

  return (
    <section aria-labelledby="conexao" className="rounded-panel border border-line bg-surface p-4 text-sm">
      <h2 id="conexao" className="text-base font-semibold">
        {d.title}
      </h2>
      <p className="mt-1 text-xs font-medium text-ink-muted">{d.lab}</p>
      <p className="mt-2 text-ink-muted">{d.intro}</p>
      <div className="mt-3 flex flex-wrap gap-2">
        <Button
          ref={trigger}
          variant="secondary"
          className="aria-disabled:opacity-60"
          aria-disabled={checking}
          onClick={check}
        >
          {d.check}
        </Button>
        {checking ? (
          <Button variant="ghost" onClick={cancel}>
            {d.cancel}
          </Button>
        ) : null}
      </div>
      <p aria-live="polite" data-testid="extension-check-result" className="mt-3 font-medium">
        {message}
      </p>
    </section>
  );
}
