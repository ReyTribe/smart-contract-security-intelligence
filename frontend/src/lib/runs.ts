import type { Run } from "@/lib/api";

/** Normalised run state for counting: a finished audit job counts as complete. */
export function runState(run: Pick<Run, "status">): "running" | "queued" | "complete" | "failed" | "cancelled" | "interrupted" | "paused" | "idle" {
  if (run.status === "done") return "complete";
  return run.status;
}

export function isActive(run: Pick<Run, "status">) {
  return run.status === "running" || run.status === "queued";
}

