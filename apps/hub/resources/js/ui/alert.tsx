import { CircleAlert, CircleCheck, Info } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "@/lib/cn";

const tones = {
  danger: { box: "border-danger/25 bg-danger-soft text-danger", Icon: CircleAlert, role: "alert" },
  success: { box: "border-success/25 bg-success-soft text-success", Icon: CircleCheck, role: "status" },
  notice: { box: "border-notice/25 bg-notice-soft text-notice", Icon: Info, role: "status" },
} as const;

export function Alert({
  tone,
  children,
  className,
}: {
  tone: keyof typeof tones;
  children: ReactNode;
  className?: string;
}) {
  const { box, Icon, role } = tones[tone];
  return (
    <div role={role} className={cn("flex gap-2.5 rounded-control border px-3.5 py-3 text-sm", box, className)}>
      <Icon aria-hidden className="mt-0.5 size-4 shrink-0" />
      <div>{children}</div>
    </div>
  );
}
