// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

import { createContext, type KeyboardEvent, useEffect, useMemo, useRef, useState } from "react";
import { t } from "@/i18n/pt-BR";
import { ExtensionCheck } from "@/signatures/extension-check";
import {
  type BridgeWindow,
  createSelectRequest,
  createSignRequest,
  createWindowBridge,
  type RawSignature,
  readSelectResponse,
  readSignResponse,
  type SelectionMaterial,
  type SignInputs,
} from "@/signatures/selection-bridge";
import { Button } from "@/ui/button";

/** The wait for the Hub's part, each way. */
export const HUB_TIMEOUT_MS = 10_000;
/** The native window lasts at most 120 seconds. */
export const SELECT_TIMEOUT_MS = 130_000;
/** No longer than an authorization lives. */
export const SIGN_TIMEOUT_MS = 300_000;
/** Starting also describes the certificate and sends the document to the Engine. */
export const START_TIMEOUT_MS = 60_000;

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
  /** Starts the attempt with the certificate just accepted (ADR-0023). */
  start?: (requestId: string, material: SelectionMaterial, signal: AbortSignal) => Promise<"started" | "refused">;
  signing?: SigningDependencies;
  /** The signer withdraws the accepted selection, to select again. "refused": an attempt is under way. */
  withdraw?: (requestId: string, signal: AbortSignal) => Promise<"clear" | "refused">;
};

export type SigningDependencies = {
  /** Null when the service definitely gives no authorization for the attempt. */
  issue: (attemptId: string, idempotencyKey: string, signal: AbortSignal) => Promise<SignInputs | null>;
  submit: (attemptId: string, signature: RawSignature, signal: AbortSignal) => Promise<"received" | "refused">;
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

/** A key still held from the step before must not press the control that has just received the focus. */
const ignoreHeldKey = (event: KeyboardEvent) => {
  if (event.repeat) event.preventDefault();
};

type Start = "ready" | "starting" | "started" | "refused" | "failed";

export function LabSelectionPanel({
  lab,
  requestId,
  onStarted,
}: {
  lab: LabSelectionDependencies;
  requestId: string;
  onStarted?: () => void;
}) {
  const d = t.signatures.detail.selection;
  const bridge = useMemo(() => createWindowBridge(lab.window), [lab.window]);
  const [ready, setReady] = useState(false);
  const [phase, setPhase] = useState<Phase>(lab.recover ? "recovering" : "idle");
  const active = useRef<AbortController | null>(null);
  // Held only here, for the attempt start: never stored, so another visit no longer has it.
  const [material, setMaterial] = useState<SelectionMaterial | null>(null);
  const [start, setStart] = useState<Start>("ready");
  const starting = useRef<AbortController | null>(null);
  const [withdrawal, setWithdrawal] = useState<"ready" | "withdrawing" | "refused" | "failed">("ready");
  const withdrawing = useRef<AbortController | null>(null);
  // Set while the service may hold a selection: only its definite refusal or "clear" releases it. Nothing is sent again.
  const handed = useRef(lab.recover !== undefined);
  const trigger = useRef<HTMLButtonElement>(null);
  const next = useRef<HTMLButtonElement>(null);
  // The pressed button leaves the page with its step: the keyboard goes on from the control that replaced it.
  const focusNext = useRef<"prepare" | "select" | null>(null);
  useEffect(() => {
    const wanted = focusNext.current === "prepare" ? next : focusNext.current === "select" ? trigger : null;
    if (!wanted?.current) return;
    focusNext.current = null;
    wanted.current.focus();
  });

  useEffect(
    () => () => {
      const run = active.current;
      active.current = null;
      run?.abort();
      starting.current?.abort();
      withdrawing.current?.abort();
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
      if (verdict === "accepted" && active.current === run) {
        setMaterial(outcome.material);
        focusNext.current = "prepare";
      }
      end(verdict === "accepted" || verdict === "refused" ? verdict : "uncertain");
    } catch (failure) {
      end(handed.current ? "uncertain" : failure instanceof TimedOut ? "timeout" : "failed");
    }
  };

  const prepare = async () => {
    if (!lab.start || !material || starting.current || withdrawing.current) return;
    const run = new AbortController();
    starting.current = run;
    setStart("starting");
    let next: Start;
    try {
      next = await bounded(run.signal, START_TIMEOUT_MS, async (signal) =>
        lab.start ? lab.start(requestId, material, signal) : "refused",
      );
    } catch {
      next = "failed";
    }
    if (run.signal.aborted) return;
    starting.current = null;
    setStart(next);
    // A lost answer may hide an attempt that exists: the page asks again for what the service has.
    if (next !== "refused") onStarted?.();
  };

  const withdraw = async () => {
    if (!lab.withdraw || withdrawing.current || starting.current) return;
    const run = new AbortController();
    withdrawing.current = run;
    setWithdrawal("withdrawing");
    let next: "clear" | "refused" | "failed";
    try {
      next = await bounded(run.signal, HUB_TIMEOUT_MS, async (signal) =>
        lab.withdraw ? lab.withdraw(requestId, signal) : "refused",
      );
    } catch {
      next = "failed";
    }
    if (run.signal.aborted) return;
    withdrawing.current = null;
    if (next !== "clear") return setWithdrawal(next);
    // As a first visit: nothing held, nothing handed over.
    handed.current = false;
    setMaterial(null);
    setStart("ready");
    setWithdrawal("ready");
    focusNext.current = "select";
    setPhase("idle");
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
      <ExtensionCheck auto transport={bridge} onReady={setReady} />
      {ready || phase !== "idle" ? (
        <section aria-labelledby="selecao" className="rounded-panel border border-line bg-surface p-4 text-sm">
          <h2 id="selecao" className="text-base font-semibold">
            {d.title}
          </h2>
          <p className="mt-2 text-ink-muted">{d.intro}</p>
          <div className="mt-3 flex flex-wrap gap-2">
            {/* One main action at a time: with a certificate accepted, the next step is offered instead. */}
            {phase === "accepted" ? null : (
              <Button
                ref={trigger}
                className="aria-disabled:opacity-60"
                aria-disabled={!ready || busy || locked}
                onClick={select}
                onKeyDown={ignoreHeldKey}
              >
                {d.select}
              </Button>
            )}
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
          {lab.start && phase === "accepted" ? (
            material ? (
              <div className="mt-3">
                {start === "started" ? null : (
                  <Button
                    ref={next}
                    className="aria-disabled:opacity-60"
                    aria-disabled={start === "starting"}
                    onClick={prepare}
                    onKeyDown={ignoreHeldKey}
                  >
                    {d.prepare}
                  </Button>
                )}
                <p aria-live="polite" data-testid="start-result" className="mt-2">
                  {start === "ready" ? "" : d.start[start]}
                </p>
              </div>
            ) : (
              <p className="mt-2 text-ink-muted">{d.notHeld}</p>
            )
          ) : null}
          {lab.withdraw && phase === "accepted" && start !== "starting" && start !== "started" ? (
            <div className="mt-3">
              <Button
                variant="ghost"
                className="aria-disabled:opacity-60"
                aria-disabled={withdrawal === "withdrawing"}
                onClick={withdraw}
              >
                {d.withdraw}
              </Button>
              <p aria-live="polite" data-testid="withdrawal-result" className="mt-2">
                {withdrawal === "ready" ? "" : d.withdrawal[withdrawal]}
              </p>
            </div>
          ) : null}
        </section>
      ) : null}
    </div>
  );
}

type Signing = "idle" | "issuing" | "signing" | "sending" | "received" | "resend" | SignFailure;
type SignFailure = "refused" | "declined" | "unavailable" | "invalid" | "timeout" | "failed";

const DECLINED = new Set(["CONSENT_DECLINED", "PIN_CANCELLED"]);
const UNAVAILABLE = new Set(["DRIVER_UNAVAILABLE", "UNSUPPORTED_ALGORITHM", "HOST_MISSING", "VERSION_UNSUPPORTED"]);

/**
 * The signature of an attempt that already has the consent: one authorization, one request to the application, and the
 * result handed to the service. A signature in hand is only sent again, never asked again.
 */
export function SignPanel({
  window: target,
  signing,
  attemptId,
  onReceived,
}: {
  window: BridgeWindow;
  signing: SigningDependencies;
  attemptId: string;
  onReceived?: () => void;
}) {
  const d = t.signatures.detail.signing;
  const bridge = useMemo(() => createWindowBridge(target), [target]);
  const [phase, setPhase] = useState<Signing>("idle");
  const active = useRef<AbortController | null>(null);
  const held = useRef<RawSignature | null>(null);

  useEffect(() => () => active.current?.abort(), []);

  const sign = async () => {
    if (active.current || phase === "received") return;
    const run = new AbortController();
    active.current = run;
    const end = (next: Signing) => {
      if (run.signal.aborted) return;
      active.current = null;
      setPhase(next);
    };
    try {
      if (!held.current) {
        setPhase("issuing");
        const inputs = await bounded(run.signal, HUB_TIMEOUT_MS, (signal) =>
          signing.issue(attemptId, crypto.randomUUID(), signal),
        );
        if (!inputs) return end("refused");
        setPhase("signing");
        const message = createSignRequest(inputs);
        const reply = await bounded(run.signal, SIGN_TIMEOUT_MS, (signal) => bridge(message, signal));
        const outcome = readSignResponse(reply, message.requestId, inputs);
        if (outcome.kind === "invalid") return end("invalid");
        if (outcome.kind === "refused") {
          return end(
            DECLINED.has(outcome.code) ? "declined" : UNAVAILABLE.has(outcome.code) ? "unavailable" : "failed",
          );
        }
        held.current = outcome.signature;
      }
      const signature = held.current;
      setPhase("sending");
      const verdict = await bounded(run.signal, HUB_TIMEOUT_MS, (signal) =>
        signing.submit(attemptId, signature, signal),
      );
      held.current = null;
      end(verdict);
      if (verdict === "received") onReceived?.();
    } catch (failure) {
      end(held.current ? "resend" : failure instanceof TimedOut ? "timeout" : "failed");
    }
  };

  const busy = phase === "issuing" || phase === "signing" || phase === "sending";

  return (
    <section aria-labelledby="assinar" className="rounded-panel border border-line bg-surface p-4 text-sm">
      <h2 id="assinar" className="text-base font-semibold">
        {d.title}
      </h2>
      <p className="mt-2 text-ink-muted">{d.intro}</p>
      {phase === "received" || phase === "refused" ? null : (
        <Button className="mt-3 aria-disabled:opacity-60" aria-disabled={busy} onClick={sign}>
          {phase === "resend" ? d.resendButton : d.button}
        </Button>
      )}
      <p aria-live="polite" data-testid="sign-result" className="mt-3 font-medium">
        {phase === "idle" ? "" : d[phase]}
      </p>
    </section>
  );
}
