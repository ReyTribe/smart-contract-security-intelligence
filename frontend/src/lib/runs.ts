import type { Run, Tier } from "@/lib/api";

/** Normalised run state for counting: a finished audit job counts as complete. */
export function runState(run: Pick<Run, "status">): "running" | "queued" | "complete" | "failed" | "cancelled" | "interrupted" | "paused" | "idle" {
  if (run.status === "done") return "complete";
  return run.status;
}

export function isActive(run: Pick<Run, "status">) {
  return run.status === "running" || run.status === "queued";
}

export function runKindLabel(kind: Run["kind"]) {
  return kind === "evaluation" ? "Held-out evaluation" : "Target";
}

export function tierTotal(tiers: Partial<Record<Tier, number>>) {
  return Object.values(tiers).reduce((s, n) => s + (n ?? 0), 0);
}
