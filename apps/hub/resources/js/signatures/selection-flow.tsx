// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

import { createContext, useEffect, useMemo, useRef, useState } from "react";
import { t } from "@/i18n/pt-BR";
import { ExtensionCheck } from "@/signatures/extension-check";
import {
  type BridgeWindow,
  createSelectRequest,
  createWindowBridge,
  readSelectResponse,
  type SelectionMaterial,
} from "@/signatures/selection-bridge";
import { Button } from "@/ui/button";

/** The wait for the Hub's part, each way. */
export const HUB_TIMEOUT_MS = 10_000;
/** The native window lasts at most 120 seconds. */
export const SELECT_TIMEOUT_MS = 130_000;

/** One issuance and the only way to hand back what was selected for it. */
export type SelectionGrant = {
  authorization: string;
  submit: (material: SelectionMaterial, signal: AbortSignal) => Promise<"accepted" | "refused">;
};

export type LabSelectionDependencies = {
  window: BridgeWindow;
  authorize: (requestId: string, signal: AbortSignal) => Promise<SelectionGrant>;
  /** What the service confirms about an earlier selection of the request. Only "clear" allows a new issuance. */
  recover?: (requestId: string, signal: AbortSignal) => Promise<"accepted" | "clear" | "uncertain">;
};

/** The laboratory integration. No production code provides it: only trusted test code may. */
export const LabSigningSelection = createContext<LabSelectionDependencies | null>(null);

type Phase =
  | "idle"
  | "recovering"
  | "authorizing"
  | "selecting"
  | "submitting"
  | "accepted"
  | "refused"
  | "declined"
  | "invalid"
  | "timeout"
  | "failed"
  | "cancelled"
  | "uncertain";

class TimedOut extends Error {}

/** One step, given up on its own deadline or with the whole run. */
function bounded<T>(run: AbortSignal, ms: number, work: (signal: AbortSignal) => Promise<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const step = new AbortController();
    const end = () => {
      clearTimeout(timer);
      run.removeEventListener("abort", abandon);
    };
    const give = (reason: Error) => {
      end();
      reject(reason);
      step.abort();
    };
    const abandon = () => give(new Error("abandoned"));
    const timer = setTimeout(() => give(new TimedOut()), ms);
    if (run.aborted) {
      abandon();
      return;
    }
    run.addEventListener("abort", abandon, { once: true });
    new Promise<T>((done) => done(work(step.signal))).then(
      (value) => {
        end();
        resolve(value);
      },
      (reason) => {
        end();
        reject(reason);
      },
    );
  });
}

export function LabSelectionPanel({ lab, requestId }: { lab: LabSelectionDependencies; requestId: string }) {
  const d = t.signatures.detail.selection;
  const bridge = useMemo(() => createWindowBridge(lab.window), [lab.window]);
  const [ready, setReady] = useState(false);
  const [phase, setPhase] = useState<Phase>(lab.recover ? "recovering" : "idle");
  const active = useRef<AbortController | null>(null);
  // Set while the service may hold a selection: only its definite refusal or "clear" releases it. Nothing is sent again.
  const handed = useRef(lab.recover !== undefined);
  const trigger = useRef<HTMLButtonElement>(null);

  useEffect(
    () => () => {
      const run = active.current;
      active.current = null;
      run?.abort();
    },
    [],
  );

  const consult = async () => {
    if (!lab.recover || active.current) return;
    const run = new AbortController();
    active.current = run;
    handed.current = true;
    setPhase("recovering");
    let state: unknown;
    try {
      state = await bounded(run.signal, HUB_TIMEOUT_MS, async (signal) => lab.recover?.(requestId, signal));
    } catch {
      state = "uncertain";
    }
    if (active.current !== run) return;
    active.current = null;
    handed.current = state !== "clear";
    setPhase(state === "accepted" ? "accepted" : state === "clear" ? "idle" : "uncertain");
  };

  // The panel is keyed by request ID. Re-rendering must never restart the initial lookup.
  const initialConsult = useRef(consult);
  useEffect(() => {
    void initialConsult.current();
  }, []);

  const select = async () => {
    if (!ready || active.current || handed.current) return;
    const run = new AbortController();
    active.current = run;
    const end = (next: Phase) => {
      if (active.current !== run) return;
      active.current = null;
      setPhase(next);
    };
    try {
      setPhase("authorizing");
      const grant = await bounded(run.signal, HUB_TIMEOUT_MS, (signal) => lab.authorize(requestId, signal));
      if (active.current !== run) return;
      const message = createSelectRequest(grant.authorization);
      if (!message) return end("failed");
      setPhase("selecting");
      const reply = await bounded(run.signal, SELECT_TIMEOUT_MS, (signal) => bridge(message, signal));
      if (active.current !== run) return;
      const outcome = readSelectResponse(reply, message.requestId);
      if (outcome.kind !== "selected") return end(outcome.kind === "refused" ? "declined" : "invalid");
      handed.current = true;
      setPhase("submitting");
      const verdict = await bounded(run.signal, HUB_TIMEOUT_MS, (signal) => grant.submit(outcome.material, signal));
      if (verdict === "refused") handed.current = false;
      end(verdict === "accepted" || verdict === "refused" ? verdict : "uncertain");
    } catch (failure) {
      end(handed.current ? "uncertain" : failure instanceof TimedOut ? "timeout" : "failed");
    }
  };

  const cancel = () => {
    const run = active.current;
    if (!run) return;
    active.current = null;
    run.abort();
    setPhase("cancelled");
    trigger.current?.focus();
  };

  const busy = phase === "recovering" || phase === "authorizing" || phase === "selecting" || phase === "submitting";
  const locked = phase === "accepted" || phase === "uncertain";

  return (
    <div className="space-y-3">
      <ExtensionCheck transport={bridge} onReady={setReady} />
      {ready || phase !== "idle" ? (
        <section aria-labelledby="selecao" className="rounded-panel border border-line bg-surface p-4 text-sm">
          <h2 id="selecao" className="text-base font-semibold">
            {d.title}
          </h2>
          <p className="mt-2 text-ink-muted">{d.intro}</p>
          <div className="mt-3 flex flex-wrap gap-2">
            <Button
              ref={trigger}
              className="aria-disabled:opacity-60"
              aria-disabled={!ready || busy || locked}
              onClick={select}
            >
              {d.select}
            </Button>
            {phase === "authorizing" || phase === "selecting" ? (
              <Button variant="ghost" onClick={cancel}>
                {d.cancel}
              </Button>
            ) : null}
            {lab.recover && (phase === "uncertain" || phase === "recovering") ? (
              <Button
                variant="secondary"
                className="aria-disabled:opacity-60"
                aria-disabled={phase === "recovering"}
                onClick={consult}
              >
                {d.retry}
              </Button>
            ) : null}
          </div>
          <p aria-live="polite" data-testid="selection-result" className="mt-3 font-medium">
            {phase === "idle" ? "" : d[phase]}
          </p>
        </section>
      ) : null}
    </div>
  );
}
