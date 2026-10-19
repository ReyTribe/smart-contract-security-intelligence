import type { ReactNode } from "react";

export type StepItem = { number: string; title: string; body?: ReactNode };

/** Compact grid of numbered steps ("01 Ingest", "02 Recon" ...). */
export function StepGrid({ steps }: { steps: StepItem[] }) {
  return (
    <ol className="grid gap-px overflow-hidden rounded-lg border border-line bg-line sm:grid-cols-2 lg:grid-cols-3">
      {steps.map((step) => (
        <li key={step.number} className="bg-surface p-5">
          <div className="font-mono text-xs text-accent-text">{step.number}</div>
          <div className="mt-2 font-medium">{step.title}</div>
          {step.body && <div className="mt-1.5 text-sm leading-relaxed text-muted">{step.body}</div>}
        </li>
      ))}
    </ol>
  );
}

/** Vertical numbered sequence with room for detailed content per step. */
export function StepList({ children }: { children: ReactNode }) {
  return <ol className="divide-y divide-line border-y border-line">{children}</ol>;
}

export function StepRow({ number, title, summary, children }: { number: string; title: string; summary?: ReactNode; children?: ReactNode }) {
  return (
    <li className="grid gap-4 py-8 md:grid-cols-[minmax(0,1fr)_minmax(0,2fr)] md:gap-10">
      <div>
        <div className="font-mono text-sm text-accent-text">{number}</div>
        <h3 className="mt-1 text-xl font-semibold tracking-tight">{title}</h3>
        {summary && <p className="mt-2 text-sm leading-relaxed text-muted">{summary}</p>}
      </div>
      <div className="min-w-0">{children}</div>
    </li>
  );
}
