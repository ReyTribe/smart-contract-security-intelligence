"use client";

import { useEffect, useState } from "react";
import { API_BASE } from "@/lib/api";

type RunState = { fingerprint: string; job_id: string | null; job_status: string | null; log_size: number };

/**
 * Live updates for one run over server-sent events (`/api/runs/{id}/events`).
 * `version` changes whenever the run's artifacts, stages or audit job change,
 * so callers put it in their fetch keys. `live` is false until the stream is
 * open and again if it drops; callers fall back to polling then.
 */
export function useRunEvents(runId: string) {
  const [state, setState] = useState<{ version: string; live: boolean }>({ version: "0", live: false });

  useEffect(() => {
    if (typeof EventSource === "undefined") return;
    const source = new EventSource(`${API_BASE}/api/runs/${encodeURIComponent(runId)}/events`);
    source.addEventListener("state", (event) => {
      let data: RunState;
      try {
        data = JSON.parse((event as MessageEvent).data) as RunState;
      } catch {
        return; // a malformed event is skipped; the next one carries the full state again
      }
      setState({ version: `${data.fingerprint}-${data.job_status ?? "none"}-${data.log_size}`, live: true });
    });
    source.onerror = () => setState((prev) => ({ ...prev, live: false }));
    return () => source.close();
  }, [runId]);

  return state;
}
