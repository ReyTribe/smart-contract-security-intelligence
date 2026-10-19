import Link from "next/link";
import type { ReactNode } from "react";

/** Compact page header used inside the workbench shell. */
export function AppHeader({
  title,
  description,
  actions,
  meta,
  children,
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  meta?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="border-b border-line bg-surface/40">
      <div className="mx-auto w-full max-w-[1400px] px-4 py-5 sm:px-6">
        <div className="flex flex-col gap-4 md:flex-row md:items-start md:justify-between">
          <div className="min-w-0">
            {meta && <div className="mb-2 flex flex-wrap items-center gap-1.5">{meta}</div>}
            <h1 className="text-xl font-semibold tracking-tight break-words">{title}</h1>
            {description && <div className="mt-1.5 max-w-3xl text-sm leading-relaxed text-muted">{description}</div>}
          </div>
          {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
        </div>
        {children}
      </div>
    </div>
  );
}

export function AppBody({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <div className={`mx-auto w-full max-w-[1400px] px-4 py-6 sm:px-6 ${className}`}>{children}</div>;
}

/** Section heading inside a workbench page. */
export function SectionTitle({ title, hint, actions }: { title: ReactNode; hint?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-3 flex flex-wrap items-end justify-between gap-2">
      <div className="min-w-0">
        <h2 className="text-sm font-semibold">{title}</h2>
        {hint && <p className="mt-0.5 text-xs text-faint">{hint}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}

/** A small key metric tile. `scope` states what the number covers. */
export function Metric({
  label,
  value,
  scope,
  tone,
  href,
}: {
  label: string;
  value: ReactNode;
  scope?: string;
  tone?: "ok" | "warn" | "critical" | "accent";
  href?: string;
}) {
  const bar = tone ? { ok: "bg-ok", warn: "bg-medium", critical: "bg-critical", accent: "bg-accent" }[tone] : null;
  const body = (
    <>
      {bar && <span aria-hidden="true" className={`absolute top-3 bottom-3 left-0 w-0.5 rounded-full ${bar}`} />}
      <div className="num text-2xl font-semibold tracking-tight">{value}</div>
      <div className="mt-0.5 text-sm text-muted">{label}</div>
      {scope && <div className="mt-0.5 text-xs text-faint">{scope}</div>}
    </>
  );
  const cls = "relative block min-w-0 rounded-lg border border-line bg-surface px-4 py-3";
  return href ? (
    <Link href={href} className={`${cls} transition-colors hover:border-line-strong`}>
      {body}
    </Link>
  ) : (
    <div className={cls}>{body}</div>
  );
}

/** Definition list row used for run/finding metadata. */
export function Field({ label, children, mono = false }: { label: string; children: ReactNode; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-faint">{label}</dt>
      <dd className={`mt-0.5 text-sm break-words ${mono ? "font-mono text-[0.8125rem]" : ""}`}>{children}</dd>
    </div>
  );
}

export const TABLE = {
  wrap: "overflow-x-auto rounded-lg border border-line bg-surface",
  table: "w-full min-w-[720px] border-collapse text-sm",
  thead: "border-b border-line bg-raised text-left text-xs text-muted",
  th: "px-2.5 py-2 font-medium whitespace-nowrap",
  tr: "border-b border-line last:border-0 align-top hover:bg-raised/60",
  td: "px-2.5 py-2.5",
};
