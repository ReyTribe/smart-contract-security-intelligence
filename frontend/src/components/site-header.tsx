"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";
import { buttonClass } from "@/components/button";
import { Container } from "@/components/section";

export const NAV = [
  { href: "/how-it-works", label: "How it works" },
  { href: "/audits", label: "Audits" },
  { href: "/knowledge", label: "Knowledge bank" },
  { href: "/evaluations", label: "Evaluations" },
];

export function Logo() {
  return (
    <Link href="/" className="inline-flex items-center gap-2 rounded-md" aria-label="SCSI home">
      <svg viewBox="0 0 20 20" width="20" height="20" aria-hidden="true" className="text-accent">
        <path d="M10 1.5 17 4.5v5c0 4.2-2.9 7.6-7 9-4.1-1.4-7-4.8-7-9v-5Z" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" />
        <path d="m6.8 10 2.2 2.2 4.2-4.4" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
      <span className="text-[0.9375rem] font-semibold tracking-tight">SCSI</span>
      <span className="hidden text-sm text-faint lg:inline">Smart Contract Security Intelligence</span>
    </Link>
  );
}

export function SiteHeader() {
  const pathname = usePathname();
  const [open, setOpen] = useState(false);
  const isActive = (href: string) => pathname === href || pathname.startsWith(`${href}/`);

  return (
    <header className="sticky top-0 z-40 border-b border-line bg-bg/90 backdrop-blur supports-[backdrop-filter]:bg-bg/75">
      <Container className="flex h-14 items-center gap-6">
        <Logo />
        <nav aria-label="Main" className="ml-auto hidden items-center gap-1 md:flex">
          {NAV.map((item) => (
            <Link
              key={item.href}
              href={item.href}
              aria-current={isActive(item.href) ? "page" : undefined}
              className={`rounded-md px-3 py-1.5 text-sm transition-colors ${
                isActive(item.href) ? "text-fg" : "text-muted hover:text-fg"
              }`}
            >
              {item.label}
            </Link>
          ))}
        </nav>
        <Link href="/audit/new" className={buttonClass("primary", "sm", "hidden md:inline-flex")}>
          Start an audit
        </Link>
        <button
          type="button"
          className="ml-auto inline-flex h-9 w-9 items-center justify-center rounded-md text-muted hover:bg-subtle hover:text-fg md:hidden"
          aria-expanded={open}
          aria-controls="mobile-nav"
          aria-label={open ? "Close menu" : "Open menu"}
          onClick={() => setOpen(!open)}
        >
          <svg viewBox="0 0 16 16" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
            {open ? <path d="M3.5 3.5l9 9M12.5 3.5l-9 9" strokeLinecap="round" /> : <path d="M2.5 4.5h11M2.5 8h11M2.5 11.5h11" strokeLinecap="round" />}
          </svg>
        </button>
      </Container>
      {open && (
        <nav id="mobile-nav" aria-label="Main" className="border-t border-line bg-bg md:hidden">
          <Container className="flex flex-col py-3">
            {NAV.map((item) => (
              <Link
                key={item.href}
                href={item.href}
                onClick={() => setOpen(false)}
                aria-current={isActive(item.href) ? "page" : undefined}
                className={`rounded-md px-2 py-2.5 text-sm ${isActive(item.href) ? "text-fg" : "text-muted"}`}
              >
                {item.label}
              </Link>
            ))}
            <Link href="/audit/new" onClick={() => setOpen(false)} className={buttonClass("primary", "md", "mt-2")}>
              Start an audit
            </Link>
          </Container>
        </nav>
      )}
    </header>
  );
}
