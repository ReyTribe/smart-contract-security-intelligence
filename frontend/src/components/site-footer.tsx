import Link from "next/link";
import { Container } from "@/components/section";
import { Logo } from "@/components/site-header";
import { ThemeToggle } from "@/components/theme-toggle";

const COLUMNS = [
  {
    title: "Product",
    links: [
      { href: "/how-it-works", label: "How it works" },
      { href: "/audit/new", label: "Start an audit" },
      { href: "/app", label: "Workbench" },
      { href: "/audits", label: "Audits" },
    ],
  },
  {
    title: "Research",
    links: [
      { href: "/knowledge", label: "Knowledge bank" },
      { href: "/evaluations", label: "Evaluations" },
      { href: "/#faq", label: "FAQ" },
    ],
  },
];

export function SiteFooter() {
  return (
    <footer className="mt-auto border-t border-line">
      <Container className="grid gap-10 py-12 sm:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_minmax(0,1fr)]">
        <div className="max-w-sm">
          <Logo />
          <p className="mt-3 text-sm leading-relaxed text-muted">
            Smart Contract Security Intelligence. An automated auditor driven by a knowledge bank of past audit findings
            and real exploits. Medium-or-higher findings are tested with Foundry proofs of concept where the build allows it.
          </p>
        </div>
        {COLUMNS.map((column) => (
          <div key={column.title}>
            <h2 className="text-sm font-medium">{column.title}</h2>
            <ul className="mt-3 space-y-2">
              {column.links.map((link) => (
                <li key={link.href}>
                  <Link href={link.href} className="text-sm text-muted hover:text-fg">
                    {link.label}
                  </Link>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </Container>
      <Container className="flex flex-col-reverse gap-4 border-t border-line py-6 sm:flex-row sm:items-center sm:justify-between">
        <p className="max-w-xl text-xs text-faint">
          The knowledge bank, builds, fuzzing and proofs of concept run on your machine. Audits run through Claude Code, so the
          source files the agents read are sent to Anthropic&apos;s API under your Claude account.
        </p>
        <ThemeToggle />
      </Container>
    </footer>
  );
}
