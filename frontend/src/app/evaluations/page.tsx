"use client";

import { useEffect, useMemo, useState } from "react";
import { RESULT_LABEL } from "@/components/badge";
import { Notice } from "@/components/card";
import { EvaluationCard } from "@/components/evaluation-card";
import { PageBody, PageHeader } from "@/components/section";
import { Stat, StatGrid } from "@/components/stat";
import { FilterChips } from "@/components/tabs";
import { api, evaluationResult, type EvaluationResult, type EvaluationSummary } from "@/lib/api";

type Filter = EvaluationResult | "all";

export default function EvaluationsPage() {
  const [items, setItems] = useState<EvaluationSummary[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<Filter>("all");

  useEffect(() => {
    api<EvaluationSummary[]>("/api/evaluations")
      .then((data) => setItems([...data].sort((a, b) => (b.date ?? "").localeCompare(a.date ?? ""))))
      .catch((e: Error) => setError(e.message));
  }, []);

  const totals = useMemo(() => {
    const list = items ?? [];
    const official = list.reduce((s, e) => s + e.official_total, 0);
    const found = list.reduce((s, e) => s + e.found_reported, 0);
    const confirmed = list.reduce((s, e) => s + e.confirmed, 0);
    return { official, found, confirmed, recall: official ? Math.round((found / official) * 100) : null };
  }, [items]);

  const count = (r: EvaluationResult) => items?.filter((e) => evaluationResult(e) === r).length ?? 0;
  const shown = items?.filter((e) => filter === "all" || evaluationResult(e) === filter) ?? [];

  return (
    <>
      <PageHeader
        eyebrow="Evaluations"
        title="Blind runs on past audit contests"
        description="Each evaluation runs SCSI on a contest it has never seen, held out from the knowledge bank, and compares the report against the official findings. The full report and our notes are published for each run."
      />
      <PageBody className="space-y-8">
        {error && <Notice tone="error">Could not load evaluations ({error}). Is the SCSI API running?</Notice>}
        {!items && !error && <p className="text-sm text-muted">Loading…</p>}
        {items && items.length > 0 && (
          <>
            <StatGrid columns={4}>
              <Stat label="Evaluations" value={items.length} />
              <Stat label="Official findings in report" value={`${totals.found}/${totals.official}`} />
              <Stat label="Recall" value={totals.recall !== null ? `${totals.recall}%` : "—"} />
              <Stat label="Findings confirmed by PoC" value={totals.confirmed} />
            </StatGrid>
            <FilterChips<Filter>
              label="Filter by result"
              value={filter}
              onChange={setFilter}
              items={[
                { value: "all", label: "All", count: items.length },
                ...(["full", "partial", "none"] as EvaluationResult[]).map((r) => ({ value: r, label: RESULT_LABEL[r], count: count(r) })),
              ]}
            />
            {shown.length === 0 ? (
              <Notice>No evaluations with this result.</Notice>
            ) : (
              <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
                {shown.map((e) => <EvaluationCard key={e.slug} evaluation={e} />)}
              </div>
            )}
          </>
        )}
        {items && items.length === 0 && <Notice>No evaluations published yet.</Notice>}
      </PageBody>
    </>
  );
}
