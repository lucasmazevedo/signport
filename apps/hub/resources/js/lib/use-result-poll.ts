import { router } from "@inertiajs/react";
import { useCallback, useEffect, useRef, useState } from "react";

export type PollState = "idle" | "waiting" | "offline" | "ended";

type Answer = { state: string; moving: boolean; signedAvailable: boolean };

const first = 3_000;
const ceiling = 30_000;
const budget = 20 * 60_000;

/**
 * Asks, read-only, how a moving result is going. Never overlaps itself, backs off, pauses while the tab is hidden or the
 * network is down, stops on a settled state, on a lost session and on navigation. The endpoint starts nothing: a refresh,
 * a second tab or this loop can never cause a second signature. When the state changes the page props are reloaded.
 */
export function useResultPoll(url: string, current: string, moving: boolean) {
  const [status, setStatus] = useState<PollState>(moving ? "waiting" : "idle");
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const inflight = useRef<AbortController | null>(null);
  const delay = useRef(first);
  const started = useRef(Date.now());
  const seen = useRef(current);

  const stop = useCallback(() => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = null;
    inflight.current?.abort();
    inflight.current = null;
  }, []);

  const tick = useCallback(async () => {
    timer.current = null;
    if (inflight.current) return;
    if (document.hidden || !navigator.onLine) {
      setStatus(navigator.onLine ? "waiting" : "offline");
      return;
    }
    const controller = new AbortController();
    inflight.current = controller;
    try {
      const response = await fetch(url, {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store",
        headers: { Accept: "application/json" },
        signal: controller.signal,
      });
      if (response.status === 401 || response.status === 403 || response.redirected) {
        setStatus("ended");
        return;
      }
      if (!response.ok) throw new Error("not ok");
      const answer = (await response.json()) as Answer;
      if (answer.state !== seen.current) {
        seen.current = answer.state;
        router.reload({ only: ["result"] });
      }
      if (!answer.moving) {
        setStatus("idle");
        return;
      }
      setStatus("waiting");
      delay.current = Math.min(ceiling, Math.round(delay.current * 1.6));
    } catch {
      if (controller.signal.aborted) return;
      setStatus(navigator.onLine ? "waiting" : "offline");
      delay.current = Math.min(ceiling, Math.round(delay.current * 2));
    } finally {
      if (inflight.current === controller) inflight.current = null;
    }
    if (Date.now() - started.current > budget) {
      setStatus("idle");
      return;
    }
    timer.current = setTimeout(tick, delay.current);
  }, [url]);

  const now = useCallback(() => {
    stop();
    delay.current = first;
    started.current = Date.now();
    setStatus("waiting");
    void tick();
  }, [stop, tick]);

  useEffect(() => {
    seen.current = current;
    if (!moving) {
      stop();
      setStatus("idle");
      return;
    }
    delay.current = first;
    started.current = Date.now();
    timer.current = setTimeout(tick, first);
    const wake = () => {
      if (!document.hidden && navigator.onLine && !timer.current && !inflight.current)
        timer.current = setTimeout(tick, 500);
    };
    document.addEventListener("visibilitychange", wake);
    window.addEventListener("online", wake);
    return () => {
      document.removeEventListener("visibilitychange", wake);
      window.removeEventListener("online", wake);
      stop();
    };
  }, [moving, current, tick, stop]);

  return { status, now };
}
