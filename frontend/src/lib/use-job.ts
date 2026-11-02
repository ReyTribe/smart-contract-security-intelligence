"use client";

import { useCallback, useState } from "react";
import { api, waitForJob, type Job } from "@/lib/api";

/**
 * Start a background job with a POST and follow it to the end.
 * `onDone` runs after the job finishes (whatever its status) so callers can reload data.
 * `cancel` stops a running job started with cancellable=True on the server (verify, monitor check).
 */
export function useJob(onDone?: (job: Job) => void) {
  const [job, setJob] = useState<Job | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [cancelling, setCancelling] = useState(false);

  const start = useCallback(
    async (path: string, body?: unknown) => {
      setError(null);
      setStarting(true);
      try {
        const { job_id } = await api<{ job_id: string }>(path, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body ?? {}),
        });
        setStarting(false);
        const final = await waitForJob(job_id, setJob);
        onDone?.(final);
        return final;
      } catch (e) {
        setError(apiErrorMessage(e as Error));
        return null;
      } finally {
        setStarting(false);
      }
    },
    [onDone],
  );

  const cancel = useCallback(async () => {
    if (!job) return;
    setCancelling(true);
    try {
      await api(`/api/jobs/${job.id}/cancel`, { method: "POST" });
    } catch (e) {
      setError(apiErrorMessage(e as Error));
    } finally {
      setCancelling(false);
    }
  }, [job]);

  const running = starting || (!!job && ["queued", "running"].includes(job.status));
  return { job, error, running, start, cancel, cancelling };
}

/** FastAPI errors arrive as `400: {"detail": "..."}`; show just the detail. */
export function apiErrorMessage(e: Error) {
  const match = e.message.match(/^\d+: ([\s\S]*)$/);
  if (!match) return e.message;
  try {
    const detail = JSON.parse(match[1]).detail;
    return typeof detail === "string" ? detail : e.message;
  } catch {
    return e.message;
  }
}
