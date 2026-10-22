"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import { buttonClass } from "@/components/button";
import { CommandPalette, PaletteButton } from "@/components/command-palette";
import {
  IconAudits,
  IconBook,
  IconChart,
  IconChevronRight,
  IconClose,
  IconFindings,
  IconMenu,
  IconOverview,
  IconPlus,
  IconPulse,
  IconReport,
  IconSystem,
} from "@/components/icons";
import { ThemeToggle } from "@/components/theme-toggle";

type NavItem = { href: string; label: string; icon: (p: { size?: number }) => ReactNode; match?: (p: string) => boolean };

const NAV: { heading: string; items: NavItem[] }[] = [
  {
    heading: "Workbench",
    items: [
      { href: "/app", label: "Overview", icon: IconOverview },
      { href: "/audits", label: "Audits", icon: IconAudits },
      { href: "/audit/new", label: "New audit", icon: IconPlus },
      { href: "/findings", label: "Findings", icon: IconFindings },
      { href: "/reports", label: "Reports", icon: IconReport },
      { href: "/monitor", label: "Monitor", icon: IconPulse },
    ],
  },
  {
    heading: "Research",
    items: [
      { href: "/knowledge", label: "Knowledge bank", icon: IconBook },
      { href: "/evaluations", label: "Evaluations", icon: IconChart },
      { href: "/system", label: "System", icon: IconSystem },
    ],
  },
];

function isActive(pathname: string, href: string) {
  return pathname === href || pathname.startsWith(`${href}/`);
}

type Crumb = { label: string; href?: string; mono?: boolean };

const SECTION_LABEL: Record<string, string> = {
  app: "Overview",
  audits: "Audits",
  findings: "Findings",
  knowledge: "Knowledge bank",
  evaluations: "Evaluations",
  reports: "Reports",
  system: "System",
  monitor: "Monitor",
};

function decode(segment: string) {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

export function breadcrumbs(pathname: string): Crumb[] {
  const parts = pathname.split("/").filter(Boolean);
  if (parts[0] === "audit" && parts[1] === "new") return [{ label: "Audits", href: "/audits" }, { label: "New audit" }];
  const section = parts[0];
  const crumbs: Crumb[] = [{ label: SECTION_LABEL[section] ?? section, href: parts.length > 1 ? `/${section}` : undefined }];
  if (section === "knowledge" && parts[1] === "item") {
    crumbs.push({ label: decode(parts.slice(2).join("/")), mono: true });
  } else if (section === "findings" && parts.length >= 3) {
    crumbs.push({ label: decode(parts[1]), href: `/audits/${parts[1]}`, mono: true });
    crumbs.push({ label: decode(parts[2]), mono: true });
  } else if (parts.length > 1) {
    crumbs.push({ label: decode(parts.slice(1).join("/")), mono: true });
  }
  return crumbs;
}

function Brand() {
  return (
    <Link href="/" className="inline-flex items-center gap-2 rounded-md" aria-label="SCSI home">
      <svg viewBox="0 0 20 20" width="20" height="20" aria-hidden="true" className="text-accent">
        <path d="M10 1.5 17 4.5v5c0 4.2-2.9 7.6-7 9-4.1-1.4-7-4.8-7-9v-5Z" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" />
        <path d="m6.8 10 2.2 2.2 4.2-4.4" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
      <span className="text-[0.9375rem] font-semibold tracking-tight">SCSI</span>
      <span className="rounded border border-line px-1 font-mono text-[0.625rem] tracking-wide text-faint uppercase">workbench</span>
    </Link>
  );
}

function Sidebar({ pathname, onNavigate }: { pathname: string; onNavigate?: () => void }) {
  return (
    <div className="flex h-full flex-col">
      <div className="flex h-12 shrink-0 items-center border-b border-line px-4">
        <Brand />
      </div>
      <nav aria-label="Workbench" className="flex-1 overflow-y-auto px-2 py-3">
        {NAV.map((group) => (
          <div key={group.heading} className="mb-4">
            <p className="px-2 pb-1.5 text-[0.6875rem] font-medium tracking-wide text-faint uppercase">{group.heading}</p>
            <ul className="space-y-0.5">
              {group.items.map((item) => {
                const active = isActive(pathname, item.href) && !(item.href === "/audits" && pathname.startsWith("/audit/new"));
                const Icon = item.icon;
                return (
                  <li key={item.href}>
                    <Link
                      href={item.href}
                      onClick={onNavigate}
                      aria-current={active ? "page" : undefined}
                      className={`relative flex h-8 items-center gap-2.5 rounded-md px-2 text-sm transition-colors ${
                        active ? "bg-accent-soft font-medium text-fg" : "text-muted hover:bg-raised hover:text-fg"
                      }`}
                    >
                      {active && <span aria-hidden="true" className="absolute top-1.5 bottom-1.5 -left-2 w-0.5 rounded-full bg-accent" />}
                      <span className={active ? "text-accent-text" : ""}>
                        <Icon size={16} />
                      </span>
                      {item.label}
                    </Link>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </nav>
      <div className="shrink-0 space-y-3 border-t border-line px-4 py-3">
        <ThemeToggle />
        <Link href="/" className="block text-xs text-faint hover:text-fg">
          Public site
        </Link>
      </div>
    </div>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const [open, setOpen] = useState(false);
  const crumbs = breadcrumbs(pathname);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);

  return (
    <div className="flex min-h-screen w-full">
      <aside className="sticky top-0 hidden h-screen w-56 shrink-0 border-r border-line bg-surface lg:block">
        <Sidebar pathname={pathname} />
      </aside>
      {open && (
        <div className="fixed inset-0 z-50 lg:hidden" role="dialog" aria-modal="true" aria-label="Navigation">
          <button type="button" aria-label="Close navigation" className="absolute inset-0 bg-black/50" onClick={() => setOpen(false)} />
          <aside className="absolute inset-y-0 left-0 w-64 border-r border-line bg-surface">
            <Sidebar pathname={pathname} onNavigate={() => setOpen(false)} />
            <button
              type="button"
              onClick={() => setOpen(false)}
              aria-label="Close navigation"
              className="absolute top-2.5 right-2 inline-flex h-7 w-7 items-center justify-center rounded-md text-muted hover:bg-raised"
            >
              <IconClose />
            </button>
          </aside>
        </div>
      )}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-40 flex h-12 shrink-0 items-center gap-3 border-b border-line bg-bg/95 px-4 backdrop-blur sm:px-6">
          <button
            type="button"
            className="-ml-1.5 inline-flex h-8 w-8 items-center justify-center rounded-md text-muted hover:bg-raised hover:text-fg lg:hidden"
            aria-label="Open navigation"
            aria-expanded={open}
            onClick={() => setOpen(true)}
          >
            <IconMenu size={18} />
          </button>
          <nav aria-label="Breadcrumb" className="min-w-0 flex-1">
            <ol className="flex min-w-0 items-center gap-1.5 text-sm">
              {crumbs.map((c, i) => (
                <li key={i} className={`flex min-w-0 items-center gap-1.5 ${i < crumbs.length - 1 ? "shrink-0" : ""}`}>
                  {i > 0 && <IconChevronRight size={12} className="shrink-0 text-faint" />}
                  {c.href ? (
                    <Link href={c.href} className={`text-muted hover:text-fg ${c.mono ? "max-w-[10rem] truncate font-mono text-xs sm:max-w-[16rem]" : ""}`}>
                      {c.label}
                    </Link>
                  ) : (
                    <span aria-current="page" className={`truncate ${c.mono ? "font-mono text-xs" : "font-medium"}`}>
                      {c.label}
                    </span>
                  )}
                </li>
              ))}
            </ol>
          </nav>
          <PaletteButton />
          {!["/app", "/audits", "/audit/new"].includes(pathname) && (
            <Link href="/audit/new" className={buttonClass("secondary", "sm", "hidden sm:inline-flex")}>
              <IconPlus size={14} /> Start audit
            </Link>
          )}
        </header>
        <main id="main" className="min-w-0 flex-1">
          {children}
        </main>
        <CommandPalette />
      </div>
    </div>
  );
}
