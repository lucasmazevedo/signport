import { Boxes, LayoutDashboard, Send } from "lucide-react";
import type { ReactNode } from "react";
import { brand } from "@/brand";
import { t } from "@/i18n/pt-BR";
import { type NavItem, Shell } from "./shell";

const nav: NavItem[] = [
  { label: t.nav.consoleOverview, href: "/", icon: LayoutDashboard },
  { label: t.nav.consoleApplications, href: "/applications", icon: Boxes, soon: true },
  { label: t.nav.consoleRequests, href: "/requests", icon: Send, soon: true },
];

export function ConsoleLayout({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Shell title={title} nav={nav} surface={brand.surfaces.console}>
      {children}
    </Shell>
  );
}
