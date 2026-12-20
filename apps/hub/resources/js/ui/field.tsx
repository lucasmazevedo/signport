import * as Label from "@radix-ui/react-label";
import { type InputHTMLAttributes, useId } from "react";
import { cn } from "@/lib/cn";

type Props = InputHTMLAttributes<HTMLInputElement> & { label: string; error?: string | undefined; hint?: string };

/** A labelled input whose error and hint are announced with it, never by colour alone. */
export function Field({ label, error, hint, className, id, ...rest }: Props) {
  const generated = useId();
  const inputId = id ?? generated;
  const describedBy = [error ? `${inputId}-error` : null, hint ? `${inputId}-hint` : null].filter(Boolean).join(" ");
  return (
    <div className="space-y-1.5">
      <Label.Root htmlFor={inputId} className="block text-sm font-medium text-ink">
        {label}
      </Label.Root>
      <input
        id={inputId}
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy || undefined}
        className={cn(
          "block h-10 w-full rounded-control border bg-surface px-3 text-ink placeholder:text-ink-faint",
          error ? "border-danger" : "border-line-strong",
          className,
        )}
        {...rest}
      />
      {hint && !error ? (
        <p id={`${inputId}-hint`} className="text-sm text-ink-muted">
          {hint}
        </p>
      ) : null}
      {error ? (
        <p id={`${inputId}-error`} className="text-sm text-danger">
          {error}
        </p>
      ) : null}
    </div>
  );
}
