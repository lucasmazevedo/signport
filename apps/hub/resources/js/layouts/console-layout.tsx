import { usePage } from "@inertiajs/react";
import { Boxes, LayoutDashboard, Send } from "lucide-react";
import type { ReactNode } from "react";
import { brand } from "@/brand";
import { t } from "@/i18n/pt-BR";
import type { SharedProps } from "@/lib/types";
import { type NavItem, Shell } from "./shell";

const overview: NavItem = { label: t.nav.consoleOverview, href: "/", icon: LayoutDashboard };
// Applications exist only with developer access; requests arrive with the next delivery.
const restricted: NavItem[] = [
  { label: t.nav.consoleApplications, href: "/applications", icon: Boxes },
  { label: t.nav.consoleRequests, href: "/requests", icon: Send, soon: true },
];

export function ConsoleLayout({ title, children }: { title: string; children: ReactNode }) {
  const { developerAccess } = usePage<SharedProps>().props;
  const nav = developerAccess ? [overview, ...restricted] : [overview];
  return (
    <Shell title={title} nav={nav} surface={brand.surfaces.console}>
      {children}
    </Shell>
  );
}
