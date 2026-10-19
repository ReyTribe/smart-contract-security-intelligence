"use client";

import Link from "next/link";
import { useMemo } from "react";
import { AppBody, AppHeader, TABLE } from "@/components/app-page";
import { Badge } from "@/components/badge";
import { ReportDownloads } from "@/components/report-downloads";
import { TierSummary } from "@/components/runs-table";
import { EmptyState, Loadable, SkeletonRows } from "@/components/states";
import type { Run } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { useApi } from "@/lib/use-api";
import { useRunDetails } from "@/lib/use-run-details";

export default function ReportsPage() {
  const runs = useApi<Run[]>("/api/runs");
  const details = useRunDetails(runs.data);
  const loaded = runs.data ? runs.data.every((r) => r.id in details) : false;
  const rows = useMemo(
    () =>
      (runs.data ?? [])
        .map((run) => ({ run, stage: details[run.id]?.pipeline.find((s) => s.key === "report") }))
        .filter((x) => x.stage?.status === "done")
        .sort((a, b) => (b.stage?.updated_at ?? "").localeCompare(a.stage?.updated_at ?? "")),
    [runs.data, details],
  );

  return (
    <>
      <AppHeader
        title="Reports"
        description="Runs whose report stage has written its artifact. Reports are rebuilt from the run's current findings, verdicts and PoCs when opened or downloaded. PDF export is not available yet."
      />
      <AppBody>
        <Loadable state={runs} errorTitle="Could not load runs">
          {() =>
            !loaded ? (
              <SkeletonRows rows={4} />
            ) : rows.length === 0 ? (
              <EmptyState title="No reports yet">A report appears here once a run completes its report stage.</EmptyState>
            ) : (
              <div className={TABLE.wrap}>
                <table className={TABLE.table}>
                  <thead className={TABLE.thead}>
                    <tr>
                      <th scope="col" className={TABLE.th}>Run</th>
                      <th scope="col" className={TABLE.th}>Kind</th>
                      <th scope="col" className={TABLE.th}>Findings by tier</th>
                      <th scope="col" className={TABLE.th}>Report written</th>
                      <th scope="col" className={TABLE.th}>Download</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map(({ run, stage }) => (
                      <tr key={run.id} className={TABLE.tr}>
                        <td className={TABLE.td}>
                          <Link href={`/audits/${encodeURIComponent(run.id)}?tab=report`} className="font-medium hover:text-accent-text">
                            {run.label}
                          </Link>
                          <div className="font-mono text-xs text-faint">{run.id}</div>
                        </td>
                        <td className={TABLE.td}>{run.kind === "evaluation" ? <Badge tone="neutral">held-out</Badge> : <Badge tone="muted">target</Badge>}</td>
                        <td className={TABLE.td}><TierSummary tiers={run.tiers} /></td>
                        <td className={`${TABLE.td} num text-xs whitespace-nowrap text-muted`}>{formatDateTime(stage?.updated_at)}</td>
                        <td className={TABLE.td}><ReportDownloads runId={run.id} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          }
        </Loadable>
      </AppBody>
    </>
  );
}
