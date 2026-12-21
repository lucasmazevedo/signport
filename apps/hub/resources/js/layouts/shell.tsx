import { Head, Link, router, usePage } from "@inertiajs/react";
import * as Menu from "@radix-ui/react-dropdown-menu";
import { ChevronDown, LogOut, type LucideIcon, Menu as MenuIcon, X } from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { brand } from "@/brand";
import { t } from "@/i18n/pt-BR";
import { cn } from "@/lib/cn";
import { useBase } from "@/lib/paths";
import type { SharedProps } from "@/lib/types";
import { DevBanner } from "@/ui/dev-banner";
import { Logo } from "@/ui/logo";

export type NavItem = { label: string; href: string; icon: LucideIcon; soon?: boolean };

function Navigation({ items, current, onNavigate }: { items: NavItem[]; current: string; onNavigate?: () => void }) {
  const base = useBase();
  return (
    <nav aria-label="Principal" className="space-y-0.5">
      {items.map(({ label, href: path, icon: Icon, soon }) => {
        const href = path === "/" ? `${base}/` : `${base}${path}`;
        const active = current === href || (path !== "/" && current.startsWith(`${href}/`));
        const row = "flex h-10 items-center gap-3 rounded-control px-3 text-sm font-medium";
        if (soon) {
          return (
            <span key={label} aria-disabled="true" className={cn(row, "cursor-not-allowed text-ink-faint")}>
              <Icon aria-hidden className="size-4" />
              {label}
              <span className="ml-auto rounded-full bg-canvas px-2 py-0.5 text-[0.7rem] font-medium">
                {t.nav.comingSoon}
              </span>
            </span>
          );
        }
        return (
          <Link
            key={label}
            href={href}
            onClick={onNavigate}
            aria-current={active ? "page" : undefined}
            className={cn(
              row,
              active ? "bg-brand-soft text-brand-strong" : "text-ink-muted hover:bg-canvas hover:text-ink",
            )}
          >
            <Icon aria-hidden className="size-4" />
            {label}
          </Link>
        );
      })}
    </nav>
  );
}

function UserMenu() {
  const { auth } = usePage<SharedProps>().props;
  const base = useBase();
  if (!auth.user) return null;
  const initial = auth.user.name.trim().charAt(0).toUpperCase() || "?";
  return (
    // Not modal: the modal mode injects a <style> element to lock scrolling, which the CSP refuses.
    <Menu.Root modal={false}>
      <Menu.Trigger
        aria-label={t.common.userMenu}
        className="flex h-10 items-center gap-2 rounded-control px-2 hover:bg-canvas"
      >
        <span
          aria-hidden
          className="grid size-7 place-items-center rounded-full bg-brand-soft text-xs font-semibold text-brand-strong"
        >
          {initial}
        </span>
        <span className="hidden max-w-40 truncate text-sm font-medium sm:block">{auth.user.name}</span>
        <ChevronDown aria-hidden className="size-4 text-ink-faint" />
      </Menu.Trigger>
      <Menu.Portal>
        <Menu.Content
          align="end"
          sideOffset={6}
          className="z-50 min-w-56 rounded-panel border border-line bg-surface p-1.5 shadow-lg"
        >
          <div className="px-2.5 py-2">
            <p className="truncate text-sm font-medium">{auth.user.name}</p>
            <p className="truncate text-xs text-ink-muted">{auth.user.email}</p>
          </div>
          <Menu.Separator className="my-1 h-px bg-line" />
          <Menu.Item
            onSelect={() => router.post(`${base}/sair`)}
            className="flex h-9 cursor-pointer items-center gap-2 rounded-control px-2.5 text-sm text-ink-muted outline-none data-[highlighted]:bg-canvas data-[highlighted]:text-ink"
          >
            <LogOut aria-hidden className="size-4" />
            {t.common.signOut}
          </Menu.Item>
        </Menu.Content>
      </Menu.Portal>
    </Menu.Root>
  );
}

/** A visible sign that the next page is on its way. Inertia's own bar injects a style element, which the CSP refuses. */
function Loading() {
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const stop = () => {
      clearTimeout(timer);
      setBusy(false);
    };
    // Shown only when a visit takes long enough to be noticed.
    const offStart = router.on?.("start", () => {
      clearTimeout(timer);
      timer = setTimeout(() => setBusy(true), 200);
    });
    const offFinish = router.on?.("finish", stop);
    return () => {
      offStart?.();
      offFinish?.();
      clearTimeout(timer);
    };
  }, []);
  return (
    <div role="status" aria-live="polite" className={cn("fixed inset-x-0 top-0 z-50", !busy && "sr-only")}>
      {busy ? (
        <>
          <span aria-hidden className="block h-1 animate-pulse bg-brand" />
          <span className="sr-only">{t.signatures.loading}</span>
        </>
      ) : null}
    </div>
  );
}

export function Shell({
  title,
  nav,
  surface,
  children,
}: {
  title: string;
  nav: NavItem[];
  surface: string;
  children: ReactNode;
}) {
  const page = usePage<SharedProps>();
  const [open, setOpen] = useState(false);
  const current = page.url.split("?")[0] ?? "/";
  return (
    <div className="flex min-h-dvh flex-col">
      <Head title={`${title} — ${brand.name}`} />
      <a
        href="#conteudo"
        className="sr-only focus:not-sr-only focus:absolute focus:left-3 focus:top-3 focus:z-50 focus:rounded-control focus:bg-surface focus:px-3 focus:py-2"
      >
        {t.common.skipToContent}
      </a>
      <Loading />
      {page.props.development ? <DevBanner /> : null}
      <div className="flex flex-1">
        <aside className="hidden w-64 shrink-0 flex-col border-r border-line bg-surface px-3 py-4 lg:flex">
          <div className="px-2 pb-6 pt-1">
            <Logo surface={surface} />
          </div>
          <Navigation items={nav} current={current} />
          {page.props.workspace ? (
            <div className="mt-auto rounded-control bg-canvas px-3 py-2.5">
              <p className="text-xs text-ink-muted">{t.home.workspace}</p>
              <p className="truncate text-sm font-medium">{page.props.workspace.name}</p>
            </div>
          ) : null}
        </aside>
        {open ? (
          <div className="fixed inset-0 z-40 lg:hidden">
            <button
              type="button"
              aria-label={t.common.closeMenu}
              className="absolute inset-0 bg-ink/40"
              onClick={() => setOpen(false)}
            />
            <div className="relative flex h-full w-72 max-w-[85vw] flex-col bg-surface px-3 py-4">
              <div className="flex items-center justify-between px-2 pb-6">
                <Logo surface={surface} />
                <button
                  type="button"
                  aria-label={t.common.closeMenu}
                  onClick={() => setOpen(false)}
                  className="grid size-9 place-items-center rounded-control hover:bg-canvas"
                >
                  <X aria-hidden className="size-5" />
                </button>
              </div>
              <Navigation items={nav} current={current} onNavigate={() => setOpen(false)} />
            </div>
          </div>
        ) : null}
        <div className="flex min-w-0 flex-1 flex-col">
          <header className="flex h-14 items-center justify-between border-b border-line bg-surface px-4 lg:justify-end">
            <button
              type="button"
              aria-label={t.common.openMenu}
              onClick={() => setOpen(true)}
              className="grid size-10 place-items-center rounded-control hover:bg-canvas lg:hidden"
            >
              <MenuIcon aria-hidden className="size-5" />
            </button>
            <UserMenu />
          </header>
          <main id="conteudo" className="mx-auto w-full max-w-5xl flex-1 px-4 py-8 sm:px-8">
            {children}
          </main>
        </div>
      </div>
    </div>
  );
}
