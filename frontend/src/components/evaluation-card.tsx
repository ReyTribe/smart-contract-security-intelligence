import Link from "next/link";
import { ResultBadge } from "@/components/badge";
import { ArrowRight } from "@/components/button";
import { evaluationResult, type EvaluationSummary } from "@/lib/api";

export function EvaluationCard({ evaluation: e }: { evaluation: EvaluationSummary }) {
  const result = evaluationResult(e);
  return (
    <article className="flex min-w-0 flex-col rounded-lg border border-line bg-surface p-5 transition-colors hover:border-line-strong">
      <div className="flex flex-wrap items-center gap-2">
        <ResultBadge result={result} />
        <span className="text-xs text-faint">
          {[e.platform, e.date].filter(Boolean).join(" · ")}
        </span>
      </div>
      <h3 className="mt-3 font-medium break-words">{e.title}</h3>
      {e.contest && e.contest !== e.title && <p className="mt-0.5 text-sm text-muted break-words">{e.contest}</p>}
      {e.summary && <p className="mt-3 line-clamp-3 text-sm leading-relaxed text-muted">{e.summary}</p>}
      <dl className="mt-4 grid grid-cols-3 gap-3 border-t border-line pt-4">
        <div>
          <dt className="text-xs text-faint">Official found</dt>
          <dd className="mt-0.5 font-mono text-sm">
            {e.found_reported}/{e.official_total}
          </dd>
        </div>
        <div>
          <dt className="text-xs text-faint">Reported</dt>
          <dd className="mt-0.5 font-mono text-sm">{e.reported}</dd>
        </div>
        <div>
          <dt className="text-xs text-faint">PoC confirmed</dt>
          <dd className="mt-0.5 font-mono text-sm">{e.confirmed}</dd>
        </div>
      </dl>
      <Link
        href={`/evaluations/${encodeURIComponent(e.slug)}`}
        className="mt-4 inline-flex items-center gap-1.5 self-start rounded text-sm font-medium text-accent hover:text-accent-hover"
      >
        Open report <ArrowRight />
        <span className="sr-only">: {e.title}</span>
      </Link>
    </article>
  );
}
