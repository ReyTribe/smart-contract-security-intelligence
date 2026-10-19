import Link from "next/link";
import { HeldOutBadge, ResultBadge } from "@/components/badge";
import { ArrowRight } from "@/components/button";
import { pct } from "@/components/metric-definitions";
import { evaluationResult, type EvaluationSummary } from "@/lib/api";

export function EvaluationCard({ evaluation: e }: { evaluation: EvaluationSummary }) {
  const result = evaluationResult(e);
  return (
    <article className="flex min-w-0 flex-col rounded-lg border border-line bg-surface p-5 transition-colors hover:border-line-strong">
      <div className="flex flex-wrap items-center gap-2">
        <HeldOutBadge />
        <ResultBadge result={result} />
      </div>
      <p className="mt-2 text-xs text-faint">{[e.platform, e.contest].filter(Boolean).join(" · ")}</p>
      <h3 className="mt-1 font-medium break-words">{e.title}</h3>
      {e.summary && <p className="mt-2 line-clamp-3 text-sm leading-relaxed text-muted">{e.summary}</p>}
      <dl className="num mt-4 grid grid-cols-2 gap-3 border-t border-line pt-4 sm:grid-cols-4">
        <div>
          <dt className="text-xs text-faint">Discovery recall</dt>
          <dd className="mt-0.5 font-mono text-sm">{e.found_any}/{e.official_total}</dd>
        </div>
        <div>
          <dt className="text-xs text-faint">Reported recall</dt>
          <dd className="mt-0.5 font-mono text-sm">{e.found_reported}/{e.official_total}</dd>
        </div>
        <div>
          <dt className="text-xs text-faint">Precision vs list</dt>
          <dd className="mt-0.5 font-mono text-sm">{pct(e.found_reported, e.reported)}</dd>
        </div>
        <div>
          <dt className="text-xs text-faint">PoC-confirmed</dt>
          <dd className="mt-0.5 font-mono text-sm">{e.confirmed}</dd>
        </div>
      </dl>
      <Link
        href={`/evaluations/${encodeURIComponent(e.slug)}`}
        className="mt-4 inline-flex items-center gap-1.5 self-start rounded text-sm font-medium text-accent-text hover:underline"
      >
        Open evaluation <ArrowRight />
        <span className="sr-only">: {e.title}</span>
      </Link>
    </article>
  );
}
