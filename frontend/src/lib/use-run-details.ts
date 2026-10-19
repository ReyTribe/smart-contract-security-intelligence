"use client";

import { useEffect, useState } from "react";
import { api, type Run, type RunDetail } from "@/lib/api";

/** Per-run detail, needed to know which runs have a report artifact. */
export function useRunDetails(runs: Run[] | undefined) {
  const [details, setDetails] = useState<Record<string, RunDetail | null>>({});
  const ids = runs?.map((r) => r.id).join("|") ?? "";
  useEffect(() => {
    if (!ids) return;
    let cancelled = false;
    Promise.all(
      ids.split("|").map((id) =>
        api<RunDetail>(`/api/runs/${encodeURIComponent(id)}`)
          .then((d) => [id, d] as const)
          .catch(() => [id, null] as const),
      ),
    ).then((entries) => {
      if (!cancelled) setDetails(Object.fromEntries(entries));
    });
    return () => {
      cancelled = true;
    };
  }, [ids]);
  return ids ? details : {};
}

