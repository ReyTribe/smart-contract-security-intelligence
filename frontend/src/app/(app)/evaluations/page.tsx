"use client";

import { useMemo, useState } from "react";
import { AppBody, AppHeader, Metric } from "@/components/app-page";
import { RESULT_LABEL } from "@/components/badge";
import { EvaluationCard } from "@/components/evaluation-card";
import { MetricDefinitions, pct } from "@/components/metric-definitions";
import { EmptyState, Loadable, SkeletonTiles } from "@/components/states";
import { FilterChips } from "@/components/tabs";
import { evaluationResult, type EvaluationResult, type EvaluationSummary } from "@/lib/api";
import { useApi } from "@/lib/use-api";

type Filter = EvaluationResult | "all";

export default function EvaluationsPage() {
  const evals = useApi<EvaluationSummary[]>("/api/evaluations");
  const [filter, setFilter] = useState<Filter>("all");
  const items = useMemo(() => [...(evals.data ?? [])].sort((a, b) => (b.date ?? "").localeCompare(a.date ?? "")), [evals.data]);

  const t = useMemo(() => {
    const sum = (k: keyof EvaluationSummary) => items.reduce((s, e) => s + (e[k] as number), 0);
    return { official: sum("official_total"), any: sum("found_any"), reported: sum("found_reported"), total: sum("reported"), confirmed: sum("confirmed") };
  }, [items]);

  const count = (r: EvaluationResult) => items.filter((e) => evaluationResult(e) === r).length;
  const shown = items.filter((e) => filter === "all" || evaluationResult(e) === filter);

  return (
    <>
      <AppHeader
        title="Evaluations"
        description="Held-out evaluations: Onchain Guard AI is run blind on past audit contests that are excluded from the knowledge bank, and its report is compared with the official findings. Each run's full report and notes are published."
      />
      <AppBody className="space-y-6">
        <Loadable state={evals} skeleton={<SkeletonTiles />} errorTitle="Could not load evaluations">
          {() =>
            items.length === 0 ? (
              <EmptyState title="No evaluations published yet" />
            ) : (
              <>
                <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
                  <Metric label="Held-out evaluations" value={items.length} />
                  <Metric label="Discovery recall" value={pct(t.any, t.official)} scope={`${t.any}/${t.official} official issues, pooled`} />
                  <Metric label="Reported recall" value={pct(t.reported, t.official)} scope={`${t.reported}/${t.official} official issues, pooled`} />
                  <Metric label="Precision vs official list" value={pct(t.reported, t.total)} scope={`${t.reported}/${t.total} reported findings; lower bound`} />
                  <Metric label="PoC-confirmed findings" value={t.confirmed} scope="not an accuracy measure" />
                </div>
                <MetricDefinitions />
                <FilterChips<Filter>
                  label="Filter by result"
                  value={filter}
                  onChange={setFilter}
                  items={[
                    { value: "all", label: "All", count: items.length },
                    ...(["full", "partial", "none", "clean"] as EvaluationResult[]).map((r) => ({ value: r, label: RESULT_LABEL[r], count: count(r) })),
                  ]}
                />
                {shown.length === 0 ? (
                  <EmptyState title="No evaluations with this result" />
                ) : (
                  <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
                    {shown.map((e) => <EvaluationCard key={e.slug} evaluation={e} />)}
                  </div>
                )}
              </>
            )
          }
        </Loadable>
      </AppBody>
    </>
  );
}
