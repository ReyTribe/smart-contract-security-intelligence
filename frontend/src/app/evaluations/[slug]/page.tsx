"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { ResultBadge } from "@/components/badge";
import { Notice } from "@/components/card";
import { Markdown } from "@/components/markdown";
import { PageBody, PageHeader } from "@/components/section";
import { Stat, StatGrid } from "@/components/stat";
import { TabPanel, Tabs } from "@/components/tabs";
import { api, evaluationResult, type EvaluationDetail } from "@/lib/api";

type View = "notes" | "report";

export default function EvaluationPage() {
  const { slug } = useParams<{ slug: string }>();
  const [data, setData] = useState<EvaluationDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [view, setView] = useState<View>("notes");

  useEffect(() => {
    api<EvaluationDetail>(`/api/evaluations/${encodeURIComponent(slug)}`)
      .then(setData)
      .catch((e: Error) => setError(e.message));
  }, [slug]);

  const breadcrumb = <Link href="/evaluations" className="hover:text-fg">Evaluations</Link>;

  if (!data)
    return (
      <>
        <PageHeader eyebrow={breadcrumb} title={<span className="font-mono break-all">{slug}</span>} />
        <PageBody>
          {error ? (
            <Notice tone={error.startsWith("404") ? "info" : "error"}>
              {error.startsWith("404") ? "This evaluation does not exist." : `Could not load this evaluation (${error}).`}
            </Notice>
          ) : (
            <p className="text-sm text-muted">Loading…</p>
          )}
        </PageBody>
      </>
    );

  const markdown = view === "notes" ? data.notes_markdown : data.report_markdown;

  return (
    <>
      <PageHeader
        eyebrow={breadcrumb}
        title={data.title}
        description={
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <ResultBadge result={evaluationResult(data)} />
              <span className="text-faint">{[data.platform, data.contest, data.date].filter(Boolean).join(" · ")}</span>
            </div>
            {data.summary && <p>{data.summary}</p>}
          </div>
        }
      >
        <div className="mt-8">
          <StatGrid columns={5}>
            <Stat label="Official findings" value={data.official_total} />
            <Stat label="Found by any hunter" value={data.found_any} />
            <Stat label="Found in report" value={data.found_reported} />
            <Stat label="Findings reported" value={data.reported} />
            <Stat label="Confirmed by PoC" value={data.confirmed} />
          </StatGrid>
        </div>
      </PageHeader>
      <PageBody>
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
            <Notice>{view === "notes" ? "No evaluation notes for this run." : "The full report is not available."}</Notice>
          )}
        </TabPanel>
      </PageBody>
    </>
  );
}
