"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { AppBody, AppHeader, Metric } from "@/components/app-page";
import { HeldOutBadge, ResultBadge } from "@/components/badge";
import { Markdown } from "@/components/markdown";
import { MetricDefinitions, pct } from "@/components/metric-definitions";
import { EmptyState, ErrorState, SkeletonRows, SkeletonTiles } from "@/components/states";
import { TabPanel, Tabs } from "@/components/tabs";
import { evaluationResult, type EvaluationDetail, type Run } from "@/lib/api";
import { useApi } from "@/lib/use-api";

type View = "notes" | "report";

export default function EvaluationPage() {
  const { slug } = useParams<{ slug: string }>();
  const evaluation = useApi<EvaluationDetail>(`/api/evaluations/${encodeURIComponent(slug)}`);
  const runs = useApi<Run[]>("/api/runs");
  const [view, setView] = useState<View>("notes");
  const data = evaluation.data;

  if (!data)
    return (
      <>
        <AppHeader title={<span className="font-mono break-all">{slug}</span>} />
        <AppBody>
          {evaluation.error ? (
            evaluation.error.startsWith("404") ? (
              <EmptyState title="This evaluation does not exist" />
            ) : (
              <ErrorState title="Could not load this evaluation" error={evaluation.error} onRetry={evaluation.reload} />
            )
          ) : (
            <div className="space-y-4">
              <SkeletonTiles count={5} />
              <SkeletonRows rows={8} />
            </div>
          )}
        </AppBody>
      </>
    );

  const run = runs.data?.find((r) => r.id === `eval-${data.slug}`);
  const markdown = view === "notes" ? data.notes_markdown : data.report_markdown;

  return (
    <>
      <AppHeader
        meta={
          <>
            <HeldOutBadge />
            <ResultBadge result={evaluationResult(data)} />
            <span className="text-xs text-faint">{[data.platform, data.contest, data.date].filter(Boolean).join(" · ")}</span>
          </>
        }
        title={data.title}
        description={data.summary}
        actions={
          run ? (
            <Link href={`/audits/${encodeURIComponent(run.id)}`} className="text-sm text-accent-text hover:underline">
              Open run workspace
            </Link>
          ) : undefined
        }
      >
        <div className="mt-5 grid grid-cols-2 gap-3 lg:grid-cols-5">
          <Metric label="Official issues" value={data.official_total} />
          <Metric label="Discovery recall" value={`${data.found_any}/${data.official_total}`} scope={pct(data.found_any, data.official_total)} />
          <Metric label="Reported recall" value={`${data.found_reported}/${data.official_total}`} scope={pct(data.found_reported, data.official_total)} />
          <Metric label="Precision vs official list" value={`${data.found_reported}/${data.reported}`} scope={`${pct(data.found_reported, data.reported)}; lower bound`} />
          <Metric label="PoC-confirmed" value={data.confirmed} scope="not an accuracy measure" />
        </div>
      </AppHeader>
      <AppBody className="space-y-6">
        <MetricDefinitions />
        <div>
          <Tabs<View>
            label="Evaluation content"
            idPrefix="evaluation"
            value={view}
            onChange={setView}
            items={[
              { value: "notes", label: "Evaluation notes" },
              { value: "report", label: "Full report" },
            ]}
          />
          <TabPanel idPrefix="evaluation" value={view}>
            {markdown ? (
              <div className="rounded-lg border border-line bg-surface p-5 sm:p-8">
                <Markdown>{markdown}</Markdown>
              </div>
            ) : (
              <EmptyState title={view === "notes" ? "No evaluation notes for this run" : "The full report is not available"} />
            )}
          </TabPanel>
        </div>
      </AppBody>
    </>
  );
}
