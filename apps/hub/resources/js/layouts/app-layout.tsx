import { FileSignature, FileText, House, Settings } from "lucide-react";
import type { ReactNode } from "react";
import { brand } from "@/brand";
import { t } from "@/i18n/pt-BR";
import { type NavItem, Shell } from "./shell";

const nav: NavItem[] = [
  { label: t.nav.home, href: "/", icon: House },
  { label: t.nav.documents, href: "/documentos", icon: FileText },
  { label: t.nav.signatures, href: "/assinaturas", icon: FileSignature },
  { label: t.nav.settings, href: "/configuracoes", icon: Settings },
];

export function AppLayout({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Shell title={title} nav={nav} surface={brand.surfaces.app}>
      {children}
    </Shell>
  );
}
