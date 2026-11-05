"use client";

import Link from "next/link";
import { useMemo } from "react";
import { AppBody, AppHeader, Field, Metric, SectionTitle } from "@/components/app-page";
import { Badge, HeldOutBadge, SEVERITY_BAR, SEVERITY_LABEL, SEVERITY_ORDER, TIER_LABEL, TIER_ORDER, normalizeSeverity } from "@/components/badge";
import { ButtonLink } from "@/components/button";
import { Distribution } from "@/components/distribution";
import { IconDownload, IconPlus } from "@/components/icons";
import { RunsTable } from "@/components/runs-table";
import { ErrorState, Loadable, Skeleton, SkeletonRows, SkeletonTiles } from "@/components/states";
import { API_BASE, type EvaluationSummary, type FindingRow, type Run, type SystemInfo } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { isActive, runState } from "@/lib/runs";
import { useApi } from "@/lib/use-api";
import { useRunDetails } from "@/lib/use-run-details";

const TIER_BAR = { confirmed: "bg-ok", likely: "bg-fg/70", informational: "bg-info", rejected: "bg-line-strong" } as const;

export default function OverviewPage() {
  const runs = useApi<Run[]>("/api/runs", 10000);
  const findings = useApi<FindingRow[]>("/api/findings");
  const evaluations = useApi<EvaluationSummary[]>("/api/evaluations");
  const system = useApi<SystemInfo>("/api/system");
  const details = useRunDetails(runs.data);

  const runCounts = useMemo(() => {
    const c = { running: 0, queued: 0, complete: 0, failed: 0, idle: 0, other: 0 };
    runs.data?.forEach((r) => {
      const s = runState(r);
      if (s === "cancelled" || s === "interrupted" || s === "paused") c.other += 1;
      else c[s] += 1;
    });
    return c;
  }, [runs.data]);

  const sortedRuns = useMemo(
    () =>
      [...(runs.data ?? [])].sort(
        (a, b) => Number(isActive(b)) - Number(isActive(a)) || (b.updated_at ?? "").localeCompare(a.updated_at ?? ""),
      ),
    [runs.data],
  );

  const reports = useMemo(
    () =>
      (runs.data ?? [])
        .map((r) => ({ run: r, stage: details[r.id]?.pipeline.find((s) => s.key === "report") }))
        .filter((x) => x.stage?.status === "done")
        .sort((a, b) => (b.stage?.updated_at ?? "").localeCompare(a.stage?.updated_at ?? "")),
    [runs.data, details],
  );
  const detailsLoaded = runs.data ? runs.data.every((r) => r.id in details) : false;

  const f = findings.data ?? [];
  const awaiting = f.filter((x) => x.verification === "unreviewed" || x.verification === "skeptic-needs-poc").length;
  const pocConfirmed = f.filter((x) => x.poc_status === "confirmed").length;
  const pocBroken = f.filter((x) => x.poc_status === "failed" || x.poc_status === "error").length;

  return (
    <>
      <AppHeader
        title="Overview"
        description="State of the runs, findings and evaluations recorded on this machine. Numbers are read from the run artifacts each time the page loads; the runs table refreshes every 10 s."
        actions={
          <ButtonLink href="/audit/new">
            <IconPlus size={14} /> Start audit
          </ButtonLink>
        }
      />
      <AppBody className="space-y-8">
        <section>
          <SectionTitle title="Runs" hint="Across all runs: fetched targets and held-out evaluation runs" />
          <Loadable state={runs} skeleton={<SkeletonTiles count={6} />} errorTitle="Could not load runs">
            {(list) => (
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
                <Metric label="Runs" value={list.length} href="/audits" />
                <Metric label="Running" value={runCounts.running} tone={runCounts.running ? "accent" : undefined} />
                <Metric label="Queued" value={runCounts.queued} />
                <Metric label="Complete" value={runCounts.complete} tone="ok" scope="report artifact present" />
                <Metric label="Failed" value={runCounts.failed} tone={runCounts.failed ? "critical" : undefined} scope={runCounts.other ? `+${runCounts.other} cancelled/interrupted` : undefined} />
                <Metric label="Idle" value={runCounts.idle} scope="no job attached" />
              </div>
            )}
          </Loadable>
        </section>

        <section>
          <SectionTitle title="Findings" hint="Across all runs, after merging duplicates. Tiers and final severity are computed by the report builder." />
          {findings.error ? (
            <ErrorState title="Could not load findings" error={findings.error} onRetry={findings.reload} />
          ) : !findings.data ? (
            <SkeletonTiles />
          ) : (
            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
                <Metric label="Findings" value={f.length} href="/findings" />
                <Metric label="Awaiting review" value={awaiting} tone={awaiting ? "warn" : undefined} scope="unreviewed or skeptic asked for a PoC" href="/findings?verification=unreviewed,skeptic-needs-poc" />
                <Metric label="PoC confirmed" value={pocConfirmed} tone="ok" scope="a passing test demonstrates the asserted impact" href="/findings?poc=confirmed" />
                <Metric label="PoC failed or errored" value={pocBroken} tone={pocBroken ? "critical" : undefined} href="/findings?poc=failed,error" />
              </div>
              <div className="grid gap-3 lg:grid-cols-2">
                <div className="rounded-lg border border-line bg-surface p-4">
                  <h3 className="mb-3 text-xs font-medium text-muted">By tier</h3>
                  <Distribution
                    rows={TIER_ORDER.map((t) => ({ key: t, label: TIER_LABEL[t], value: f.filter((x) => x.tier === t).length, bar: TIER_BAR[t] }))}
                  />
                </div>
                <div className="rounded-lg border border-line bg-surface p-4">
                  <h3 className="mb-3 text-xs font-medium text-muted">By final severity</h3>
                  <Distribution
                    rows={SEVERITY_ORDER.map((s) => ({
                      key: s,
                      label: SEVERITY_LABEL[s],
                      value: f.filter((x) => normalizeSeverity(x.final_severity) === s).length,
                      bar: SEVERITY_BAR[s],
                    }))}
                  />
                </div>
              </div>
            </div>
          )}
        </section>

        <section>
          <SectionTitle
            title="Runs, active first"
            hint="Stage status comes from the artifacts each stage writes, never from an estimate."
            actions={<Link href="/audits" className="text-xs text-accent-text hover:underline">All audits</Link>}
          />
          <Loadable state={runs} errorTitle="Could not load runs">
            {() =>
              sortedRuns.length ? (
                <>
                  {!sortedRuns.some(isActive) && <p className="mb-2 text-xs text-faint">No audit job is running or queued right now.</p>}
                  <RunsTable runs={sortedRuns.slice(0, 8)} />
                </>
              ) : (
                <p className="text-sm text-muted">No runs yet.</p>
              )
            }
          </Loadable>
        </section>

        <div className="grid gap-6 lg:grid-cols-2">
          <section className="min-w-0">
            <SectionTitle title="Recent reports" hint="Runs whose report stage has an artifact" actions={<Link href="/reports" className="text-xs text-accent-text hover:underline">All reports</Link>} />
            {runs.error ? (
              <ErrorState error={runs.error} onRetry={runs.reload} />
            ) : !detailsLoaded ? (
              <SkeletonRows rows={3} />
            ) : reports.length === 0 ? (
              <p className="rounded-lg border border-line bg-surface px-4 py-6 text-sm text-muted">No reports yet.</p>
            ) : (
              <ul className="divide-y divide-line rounded-lg border border-line bg-surface">
                {reports.slice(0, 5).map(({ run, stage }) => (
                  <li key={run.id} className="flex items-center gap-3 px-4 py-2.5">
                    <div className="min-w-0 flex-1">
                      <Link href={`/audits/${encodeURIComponent(run.id)}?tab=report`} className="block truncate text-sm font-medium hover:text-accent-text">
                        {run.label}
                      </Link>
                      <p className="text-xs text-faint">{formatDateTime(stage?.updated_at)}</p>
                    </div>
                    {run.kind === "evaluation" && <Badge tone="neutral">held-out</Badge>}
                    <a
                      href={`${API_BASE}/api/runs/${encodeURIComponent(run.id)}/report.md`}
                      className="inline-flex items-center gap-1 text-xs text-accent-text hover:underline"
                    >
                      <IconDownload size={12} /> .md
                    </a>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="min-w-0">
            <SectionTitle title="System health" actions={<Link href="/system" className="text-xs text-accent-text hover:underline">Details</Link>} />
            <Loadable state={system} skeleton={<Skeleton className="h-40" />} errorTitle="Could not load system status">
              {(s) => (
                <dl className="grid grid-cols-2 gap-4 rounded-lg border border-line bg-surface p-4">
                  <Field label="Foundry (forge)" mono>
                    {s.tools.forge ?? <span className="text-critical-fg">not found: PoCs and fuzzing unavailable</span>}
                  </Field>
                  <Field label="Claude Code" mono>
                    {s.tools.claude ?? <span className="text-critical-fg">not found: audits cannot run</span>}
                  </Field>
                  <Field label="Heuristic cards">
                    <span className="num">{s.cards.families} families · {s.cards.variants} variants</span>
                  </Field>
                  <Field label="Card validation">
                    {s.cards.with_errors.length ? (
                      <Badge tone="critical">{s.cards.with_errors.length} with errors</Badge>
                    ) : (
                      <Badge tone="ok">all valid</Badge>
                    )}
                  </Field>
                  <Field label="Jobs running / queued">
                    <span className="num">{s.jobs.running ?? 0} / {s.jobs.queued ?? 0}</span>
                  </Field>
                  <Field label="Jobs failed / interrupted">
                    <span className="num">{s.jobs.failed ?? 0} / {s.jobs.interrupted ?? 0}</span>
                  </Field>
                </dl>
              )}
            </Loadable>
          </section>
        </div>

        <section>
          <SectionTitle
            title="Evaluations"
            hint="Held-out evaluations: blind runs on past contests excluded from the knowledge bank, compared with the official findings (curated numbers)."
            actions={<Link href="/evaluations" className="text-xs text-accent-text hover:underline">All evaluations</Link>}
          />
          <Loadable state={evaluations} skeleton={<SkeletonTiles count={3} />} errorTitle="Could not load evaluations">
            {(list) => (
              <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
                {[...list]
                  .sort((a, b) => (b.date ?? "").localeCompare(a.date ?? ""))
                  .map((e) => (
                    <Link key={e.slug} href={`/evaluations/${encodeURIComponent(e.slug)}`} className="block rounded-lg border border-line bg-surface p-4 transition-colors hover:border-line-strong">
                      <div className="flex items-center gap-2">
                        <HeldOutBadge />
                        <span className="text-xs text-faint">{e.platform}</span>
                      </div>
                      <p className="mt-2 truncate text-sm font-medium">{e.title}</p>
                      <dl className="num mt-3 grid grid-cols-3 gap-2 font-mono text-sm">
                        <div>
                          <dt className="font-sans text-xs text-faint">Discovery</dt>
                          <dd>{e.found_any}/{e.official_total}</dd>
                        </div>
                        <div>
                          <dt className="font-sans text-xs text-faint">Reported</dt>
                          <dd>{e.found_reported}/{e.official_total}</dd>
                        </div>
                        <div>
                          <dt className="font-sans text-xs text-faint">PoC confirmed</dt>
                          <dd>{e.confirmed}</dd>
                        </div>
                      </dl>
                    </Link>
                  ))}
              </div>
            )}
          </Loadable>
        </section>
      </AppBody>
    </>
  );
}
