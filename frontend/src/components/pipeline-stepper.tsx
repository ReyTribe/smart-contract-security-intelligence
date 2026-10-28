import { StatusBadge } from "@/components/badge";
import { IconCheck, IconStop, IconX } from "@/components/icons";
import type { PipelineStage } from "@/lib/api";
import { formatDateTime } from "@/lib/format";

const DETAIL_LABEL: Record<string, string> = {
  functions_mapped: "functions mapped",
  invariants: "invariants",
  agents: "hunter files",
  hypotheses: "hypotheses",
  coverage_files: "coverage ledgers",
  merged: "merged findings",
  chains: "chains",
  verdicts: "verdicts",
  pocs: "PoCs",
};

/** Turn a stage's `detail` object into short factual phrases. */
export function stageDetail(stage: PipelineStage): string[] {
  const out: string[] = [];
  for (const [key, value] of Object.entries(stage.detail ?? {})) {
    if (key === "build") out.push(`build ${value}`);
    else if (key === "recon") out.push(value ? "recon map written" : "no recon map");
    else if (value && typeof value === "object") {
      const entries = Object.entries(value as Record<string, number>);
      out.push(
        entries.length
          ? `${DETAIL_LABEL[key] ?? key}: ${entries.map(([k, n]) => `${n} ${k}`).join(", ")}`
          : `no ${DETAIL_LABEL[key] ?? key}`,
      );
    } else if (typeof value === "number") out.push(`${value} ${DETAIL_LABEL[key] ?? key}`);
    else if (value !== null && value !== undefined) out.push(`${key}: ${String(value)}`);
  }
  return out;
}

function Marker({ status, index }: { status: PipelineStage["status"]; index: number }) {
  const base = "relative z-10 flex h-6 w-6 shrink-0 items-center justify-center rounded-full border text-[0.6875rem] font-mono";
  if (status === "done") return <span className={`${base} tone-ok`}><IconCheck size={12} /></span>;
  if (status === "failed" || status === "interrupted") return <span className={`${base} tone-critical`}><IconX size={12} /></span>;
  if (status === "cancelled") return <span className={`${base} tone-warn`}><IconStop size={10} /></span>;
  if (status === "in_progress")
    return (
      <span className={`${base} border-accent bg-accent-soft text-accent-text`}>
        <span className="h-2 w-2 animate-pulse rounded-full bg-accent" />
      </span>
    );
  return <span className={`${base} border-line-strong bg-surface text-faint`}>{index + 1}</span>;
}

export function PipelineStepper({ stages, onSelect }: { stages: PipelineStage[]; onSelect?: (key: string) => void }) {
  const lastDone = stages.map((s) => s.status).lastIndexOf("done");
  return (
    <ol className="relative">
      {stages.map((stage, i) => {
        const details = stageDetail(stage);
        const gap = stage.status === "pending" && i < lastDone;
        return (
          <li key={stage.key} className="relative flex gap-3 pb-4 last:pb-0">
            {i < stages.length - 1 && <span aria-hidden="true" className="absolute top-6 bottom-0 left-3 w-px bg-line" />}
            <Marker status={stage.status} index={i} />
            <div className="min-w-0 flex-1 pt-0.5">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                {onSelect ? (
                  <button type="button" onClick={() => onSelect(stage.key)} className="text-sm font-medium hover:text-accent-text hover:underline" title="Show this stage's output">
                    {stage.title}
                  </button>
                ) : (
                  <span className="text-sm font-medium">{stage.title}</span>
                )}
                <StatusBadge status={stage.status} />
                <span className="ml-auto text-xs text-faint num" title="Time of the newest artifact for this stage">
                  {stage.updated_at ? formatDateTime(stage.updated_at) : "no artifact"}
                </span>
              </div>
              {details.length > 0 && <p className="mt-0.5 text-xs text-muted num">{details.join(" · ")}</p>}
              {gap && <p className="mt-0.5 text-xs text-medium-fg">Output artifact missing, although later stages have output.</p>}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
