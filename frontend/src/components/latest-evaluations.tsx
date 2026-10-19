"use client";

import { useEffect, useState } from "react";
import { Notice } from "@/components/card";
import { EvaluationCard } from "@/components/evaluation-card";
import { api, type EvaluationSummary } from "@/lib/api";

export function LatestEvaluations({ limit = 3 }: { limit?: number }) {
  const [items, setItems] = useState<EvaluationSummary[] | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let cancelled = false;
    api<EvaluationSummary[]>("/api/evaluations")
      .then((data) => {
        if (!cancelled) setItems([...data].sort((a, b) => (b.date ?? "").localeCompare(a.date ?? "")));
      })
      .catch(() => {
        if (!cancelled) setFailed(true);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  if (failed) return <Notice>Evaluations are not available right now. Start the SCSI API to see them.</Notice>;
  if (!items)
    return (
      <div className="grid gap-4 md:grid-cols-3" aria-busy="true" aria-label="Loading evaluations">
        {Array.from({ length: limit }, (_, i) => (
          <div key={i} className="h-56 animate-pulse rounded-lg border border-line bg-subtle" />
        ))}
      </div>
    );
  if (items.length === 0) return <Notice>No evaluations published yet.</Notice>;
  return (
    <div className="grid gap-4 md:grid-cols-3">
      {items.slice(0, limit).map((e) => (
        <EvaluationCard key={e.slug} evaluation={e} />
      ))}
    </div>
  );
}
