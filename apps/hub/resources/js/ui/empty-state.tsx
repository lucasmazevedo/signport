import type { LucideIcon } from "lucide-react";

/** An honest empty state: says what is missing and, when the feature does not exist yet, says so. */
export function EmptyState({
  icon: Icon,
  title,
  body,
  status,
}: {
  icon: LucideIcon;
  title: string;
  body: string;
  status?: string;
}) {
  return (
    <div className="flex flex-col items-center rounded-panel border border-dashed border-line-strong px-6 py-14 text-center">
      <span className="mb-4 grid size-11 place-items-center rounded-full bg-brand-soft text-brand">
        <Icon aria-hidden className="size-5" />
      </span>
      <h2 className="text-base font-semibold">{title}</h2>
      <p className="mt-1 max-w-md text-ink-muted">{body}</p>
      {status ? (
        <p className="mt-4 rounded-full bg-canvas px-3 py-1 text-xs font-medium text-ink-muted">{status}</p>
      ) : null}
    </div>
  );
}
