import { brand } from "@/brand";

export function Logo({ surface }: { surface?: string }) {
  return (
    <span className="flex items-center gap-2.5">
      <span aria-hidden className="grid size-8 place-items-center rounded-lg bg-brand text-sm font-bold text-white">
        {brand.logo.mark}
      </span>
      <span className="leading-tight">
        <span className="block text-[0.95rem] font-semibold tracking-tight">{brand.name}</span>
        {surface ? <span className="block text-xs text-ink-muted">{surface}</span> : null}
      </span>
    </span>
  );
}
