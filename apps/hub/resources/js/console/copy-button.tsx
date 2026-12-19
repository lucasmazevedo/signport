import { Check, Copy } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Button } from "@/ui/button";

/** Copies text and says so, in words, to everyone: the confirmation is a status message, not only an icon. */
export function CopyButton({
  text,
  label,
  done,
  failed,
  variant = "secondary",
}: {
  text: string;
  label: string;
  done: string;
  failed: string;
  variant?: "secondary" | "ghost" | "primary";
}) {
  const [state, setState] = useState<"idle" | "done" | "failed">("idle");
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setState("done");
    } catch {
      setState("failed");
    }
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setState("idle"), 4000);
  }
  const Icon = state === "done" ? Check : Copy;
  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      <Button variant={variant} onClick={copy}>
        <Icon aria-hidden className="size-4" />
        {label}
      </Button>
      <span
        role="status"
        aria-live="polite"
        className={state === "failed" ? "text-sm text-danger" : "text-sm text-success"}
      >
        {state === "done" ? done : state === "failed" ? failed : ""}
      </span>
    </span>
  );
}
