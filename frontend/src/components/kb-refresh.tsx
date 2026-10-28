"use client";

import { Badge } from "@/components/badge";
import { Button } from "@/components/button";
import { LogBlock } from "@/components/card";
import { IconRefresh } from "@/components/icons";
import type { Job } from "@/lib/api";
import { formatDateTime, formatRelative, plural } from "@/lib/format";
import { useApi } from "@/lib/use-api";
import { useJob } from "@/lib/use-job";

type RefreshStatus = { last_job: Job | null; queue: number; queue_updated_at: string | null };

/** Sync the knowledge-bank sources from the browser and show the last refresh. */
export function KbRefresh({ onDone }: { onDone?: () => void }) {
  const status = useApi<RefreshStatus>("/api/kb/refresh");
  const job = useJob(() => {
    status.reload();
    onDone?.();
  });
  const last = job.job ?? status.data?.last_job ?? null;
  return (
    <div className="rounded-lg border border-line bg-surface p-4">
      <div className="flex flex-wrap items-center gap-3">
        <div className="min-w-0 flex-1 text-sm">
          <p className="font-medium">Refresh sources</p>
          <p className="text-xs text-muted">
            Pull new reports from Code4rena, Sherlock, Pashov, Shieldify and DeFiHackLabs, fetch new exploit PoCs and rebuild the distillation queue.
            {last && ` Last run ${formatRelative(last.finished_at ?? last.created_at)}.`}
            {status.data && ` ${plural(status.data.queue, "exploit")} waiting to be distilled into cards.`}
          </p>
        </div>
        <Button size="sm" variant="secondary" onClick={() => job.start("/api/kb/refresh")} disabled={job.running}>
          <IconRefresh size={14} className={job.running ? "animate-spin" : ""} /> {job.running ? "Refreshing…" : "Refresh now"}
        </Button>
      </div>
      {job.error && <p className="mt-2 text-xs text-critical-fg">{job.error}</p>}
      {last && (job.job || last.status !== "done") && (
        <div className="mt-3 space-y-1">
          <p className="flex items-center gap-2 text-xs text-muted">
            <Badge tone={last.status === "done" ? "ok" : last.status === "failed" ? "critical" : "accent-soft"}>{last.status}</Badge>
            started {formatDateTime(last.created_at)}
            {last.error && <span className="text-critical-fg">{last.error}</span>}
          </p>
          {last.log && <LogBlock className="max-h-40">{last.log}</LogBlock>}
        </div>
      )}
    </div>
  );
}
