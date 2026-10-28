import Link from "next/link";
import { Badge, StatusBadge } from "@/components/badge";
import { TABLE } from "@/components/app-page";
import type { Run, Tier } from "@/lib/api";
import { STAGE_TITLE, formatDateTime, formatRelative } from "@/lib/format";
import { isActive } from "@/lib/runs";

const TIER_SHORT: [Tier, string, string][] = [
  ["confirmed", "confirmed", "text-ok-fg"],
  ["likely", "likely", "text-fg"],
  ["informational", "info", "text-muted"],
  ["rejected", "rejected", "text-faint"],
];

export function TierSummary({ tiers }: { tiers: Partial<Record<Tier, number>> }) {
  const parts = TIER_SHORT.filter(([t]) => tiers[t]);
  if (!parts.length) return <span className="text-faint">none</span>;
  return (
    <span className="num flex flex-wrap gap-x-2 gap-y-0.5 text-xs">
      {parts.map(([t, label, color]) => (
        <span key={t} className="whitespace-nowrap">
          <span className={`font-mono font-medium ${color}`}>{tiers[t]}</span> <span className="text-muted">{label}</span>
        </span>
      ))}
    </span>
  );
}

/** Stage column: the in-progress stage for active runs, otherwise the first stage without its artifact. */
function StageCell({ run }: { run: Run }) {
  const all = run.stages_done >= run.stage_count;
  if (all) return <span className="text-muted">all stages recorded</span>;
  const name = run.current_stage ? (STAGE_TITLE[run.current_stage] ?? run.current_stage) : "—";
  if (isActive(run)) return <span className="font-medium">{name}</span>;
  return (
    <span className="text-muted" title="First stage whose output artifact is missing">
      next missing: <span className="text-fg">{name}</span>
    </span>
  );
}

export function RunsTable({ runs }: { runs: Run[] }) {
  return (
    <div className={TABLE.wrap}>
      <table className={TABLE.table}>
        <thead className={TABLE.thead}>
          <tr>
            <th scope="col" className={TABLE.th}>Run</th>
            <th scope="col" className={TABLE.th}>Ecosystem</th>
            <th scope="col" className={TABLE.th}>Status</th>
            <th scope="col" className={TABLE.th}>Stage</th>
            <th scope="col" className={`${TABLE.th} text-right`}>Stages</th>
            <th scope="col" className={TABLE.th}>Findings</th>
            <th scope="col" className={TABLE.th}>Last artifact</th>
          </tr>
        </thead>
        <tbody>
          {runs.map((run) => (
            <tr key={run.id} className={TABLE.tr}>
              <td className={`${TABLE.td} max-w-[22rem]`}>
                <Link href={`/audits/${encodeURIComponent(run.id)}`} className="block truncate font-medium hover:text-accent-text" title={run.label}>
                  {run.label}
                </Link>
                <div className="mt-0.5 flex items-center gap-1.5">
                  {run.kind === "evaluation" ? <Badge tone="neutral">held-out</Badge> : <Badge tone="muted">target</Badge>}
                  <span className="truncate font-mono text-xs text-faint">{run.id}</span>
                </div>
              </td>
              <td className={`${TABLE.td} whitespace-nowrap text-muted`}>
                {run.ecosystem}
                {run.chain && <div className="text-xs text-faint">{run.chain}</div>}
              </td>
              <td className={TABLE.td}>
                <StatusBadge status={run.status === "done" ? "complete" : run.status} />
              </td>
              <td className={TABLE.td}>
                <StageCell run={run} />
              </td>
              <td className={`${TABLE.td} num text-right font-mono text-xs whitespace-nowrap`}>
                {run.stages_done}/{run.stage_count}
              </td>
              <td className={TABLE.td}>
                <TierSummary tiers={run.tiers} />
              </td>
              <td className={`${TABLE.td} text-xs whitespace-nowrap text-muted`} title={formatDateTime(run.updated_at)}>
                {formatRelative(run.updated_at)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
