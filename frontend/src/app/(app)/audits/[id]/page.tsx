"use client";

import Link from "next/link";
import { useParams, usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useMemo, useState } from "react";
import { AppBody, AppHeader, Field, SectionTitle } from "@/components/app-page";
import { CostTab, CoverageTab, DiffPanel, ImpactPanel, InvariantsTab, ReauditForm, VerifyPanel } from "@/components/assurance";
import { Badge, HeldOutBadge, StatusBadge } from "@/components/badge";
import { Button } from "@/components/button";
import { LogBlock } from "@/components/card";
import { FindingsTable, sortFindings } from "@/components/findings-table";
import { RecheckRound, pendingRecheck } from "@/components/recheck-panel";
import { IconStop } from "@/components/icons";
import { Markdown } from "@/components/markdown";
import { PipelineStepper } from "@/components/pipeline-stepper";
import { ReportDownloads } from "@/components/report-downloads";
import { EmptyState, ErrorState, Loadable, Skeleton, SkeletonRows } from "@/components/states";
import { FilterChips, TabPanel, Tabs } from "@/components/tabs";
import { API_BASE, api, evaluationSlug, type Assurance, type FindingRow, type Job, type RunDetail, type Target, type Tier } from "@/lib/api";
import { VERIFICATION_LABEL, formatDateTime } from "@/lib/format";
import { useApi } from "@/lib/use-api";
import { useRunEvents } from "@/lib/use-run-events";

type Plan = { family: string; name: string; score: number; reasons: string[]; has_heuristics: boolean };
type Fn = { name: string; visibility: string; mutability: string; modifiers: string[]; location: string | null; external_calls: string[] };
type ContractMap = { name: string; path: string; kind: string; abstract: boolean; bases: string[]; functions: Fn[]; entry_points: string[] };
type AuditMap = { lines_of_code: number; compiled: boolean; categories: string[]; sources: string[]; plan: Plan[]; contracts: ContractMap[] };
type TargetDetail = Target & { audit_map?: AuditMap; jobs: Job[] };

type View = "findings" | "invariants" | "coverage" | "map" | "cost" | "report";
const VIEWS: View[] = ["findings", "invariants", "coverage", "map", "cost", "report"];
// Which results tab shows a pipeline stage's output.
const STAGE_VIEW: Record<string, View> = {
  ingest: "map", recon: "map", context: "invariants", fuzz: "invariants", investigate: "coverage",
  converge: "findings", falsify: "findings", prove: "findings", report: "report",
};
const ACTIVE = ["queued", "running"];

export default function Page() {
  return (
    <Suspense fallback={<AppBody><SkeletonRows rows={8} /></AppBody>}>
      <Workspace />
    </Suspense>
  );
}

function Workspace() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const pathname = usePathname();
  const search = useSearchParams();
  const tabParam = search.get("tab") as View | null;
  const view: View = tabParam && VIEWS.includes(tabParam) ? tabParam : "findings";
  const setView = (v: View) => router.replace(v === "findings" ? pathname : `${pathname}?tab=${v}`, { scroll: false });

  const enc = encodeURIComponent(id);
  const isTarget = !id.startsWith("eval-");

  // Job selection: the one the user just started, else the target's active job, else its latest.
  const [startedJobId, setStartedJobId] = useState<string | null>(null);
  const [showToolCalls, setShowToolCalls] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);
  // Cancelling or re-running throws away hours of agent work: both ask once more.
  const [confirming, setConfirming] = useState<"cancel" | "rerun" | null>(null);

  const [lastJob, setLastJob] = useState<Job | undefined>(undefined);
  // The job list is re-read every 15 s while the shown job is not active, so a job started elsewhere (the
  // auto-resume loop after a usage-limit pause, another tab, the CLI) replaces the paused one on screen.
  const watchJobs = !lastJob || !ACTIVE.includes(lastJob.status);
  const firstTarget = useApi<TargetDetail>(isTarget ? `/api/targets/${enc}` : null, watchJobs ? 15000 : undefined);
  const activeJob = firstTarget.data?.jobs.find((j) => ACTIVE.includes(j.status))?.id ?? null;
  // An active job always wins; otherwise the one the user just started, else the latest.
  const jobId = activeJob ?? startedJobId ?? firstTarget.data?.jobs[0]?.id ?? null;
  // Live updates over server-sent events; polling is only the fallback when the stream is down.
  const events = useRunEvents(id);
  const jobPolling = !events.live && !!jobId && (!lastJob || lastJob.id !== jobId || ACTIVE.includes(lastJob.status));
  const job = useApi<Job>(jobId ? `/api/jobs/${jobId}?e=${events.version}` : null, jobPolling ? 2500 : undefined);
  if (job.data && job.data !== lastJob) setLastJob(job.data);
  const jobActive = !!job.data && ACTIVE.includes(job.data.status);

  // Version token: changes on every server event and whenever the job's status changes.
  const v = `${jobId ?? "none"}-${job.data?.status ?? "x"}-${events.version}`;
  const poll = jobActive && !events.live ? 2500 : undefined;
  const run = useApi<RunDetail>(`/api/runs/${enc}?v=${v}`, poll);
  const target = useApi<TargetDetail>(isTarget ? `/api/targets/${enc}?v=${v}` : null);
  const findings = useApi<FindingRow[]>(`/api/runs/${enc}/findings?v=${v}`, jobActive && !events.live ? 5000 : undefined);
  const assurance = useApi<Assurance>(`/api/runs/${enc}/assurance?v=${v}`);

  async function start(kind: "recon" | "audit") {
    setActionError(null);
    try {
      const { job_id } = await api<{ job_id: string }>(`/api/targets/${enc}/${kind}`, { method: "POST" });
      setStartedJobId(job_id);
    } catch (e) {
      setActionError((e as Error).message);
    }
  }

  async function cancel() {
    if (!jobId) return;
    setCancelling(true);
    setActionError(null);
    try {
      await api(`/api/jobs/${jobId}/cancel`, { method: "POST" });
      job.reload();
    } catch (e) {
      const msg = (e as Error).message;
      setActionError(msg.startsWith("409") ? "This job cannot be cancelled (only the audit subprocess is cancellable)." : msg);
    } finally {
      setCancelling(false);
    }
  }

  const r = run.data;
  const t = target.data ?? firstTarget.data;

  if (!r)
    return (
      <>
        <AppHeader title={<span className="font-mono text-lg break-all">{id}</span>} />
        <AppBody>
          {run.error ? (
            run.error.startsWith("404") ? (
              <EmptyState title="Run not found" action={<Link href="/audits" className="text-sm text-accent-text hover:underline">Back to audits</Link>}>
                No target or evaluation run has the id <span className="font-mono">{id}</span>.
              </EmptyState>
            ) : (
              <ErrorState title="Could not load this run" error={run.error} onRetry={run.reload} />
            )
          ) : (
            <div className="space-y-4">
              <Skeleton className="h-24" />
              <SkeletonRows rows={9} />
            </div>
          )}
        </AppBody>
      </>
    );

  const busy = jobActive;
  const slug = evaluationSlug(r.id);
  const reconStage = r.pipeline.find((s) => s.key === "recon");
  const functionsMapped = Number(reconStage?.detail?.functions_mapped ?? 0);
  const reportDone = r.pipeline.find((s) => s.key === "report")?.status === "done";

  return (
    <>
      <AppHeader
        meta={
          <>
            {r.kind === "evaluation" ? <HeldOutBadge /> : <Badge tone="muted">Target</Badge>}
            <StatusBadge status={r.status === "done" ? "complete" : r.status} />
            {r.build_ok === false && <Badge tone="critical">build failed</Badge>}
            <Badge tone={events.live ? "ok" : "muted"} title={events.live ? "Receiving live updates from the server" : "Live updates unavailable; refreshing by polling"}>
              {events.live ? "live" : "polling"}
            </Badge>
          </>
        }
        title={<span className="break-all">{r.label}</span>}
        description={
          r.kind === "evaluation" ? (
            <>
              Blind run on a past contest; the knowledge bank excludes this contest.
              {slug && (
                <>
                  {" "}
                  <Link href={`/evaluations/${encodeURIComponent(slug)}`} className="text-accent-text hover:underline">
                    Evaluation write-up
                  </Link>
                </>
              )}
            </>
          ) : undefined
        }
        actions={
          isTarget ? (
            <>
              <Button variant="secondary" size="sm" onClick={() => start("recon")} disabled={busy}>
                {t?.audit.recon ? "Re-run recon" : "Run recon"}
              </Button>
              {confirming === "rerun" ? (
                <>
                  <Button size="sm" onClick={() => { setConfirming(null); start("audit"); }}>Start a new audit run</Button>
                  <Button size="sm" variant="ghost" onClick={() => setConfirming(null)}>Keep current report</Button>
                </>
              ) : (
                <Button
                  size="sm"
                  onClick={() => (t?.audit.report ? setConfirming("rerun") : start("audit"))}
                  disabled={busy || !t?.audit.recon}
                  title={!t?.audit.recon ? "Run recon first" : undefined}
                >
                  {t?.audit.report ? "Re-run audit" : "Run audit"}
                </Button>
              )}
              {busy &&
                (confirming === "cancel" ? (
                  <>
                    <Button variant="secondary" size="sm" className="text-critical-fg" disabled={cancelling}
                      onClick={() => { setConfirming(null); cancel(); }}>
                      <IconStop size={12} /> Stop the job now
                    </Button>
                    <Button variant="ghost" size="sm" onClick={() => setConfirming(null)}>Keep running</Button>
                  </>
                ) : (
                  <Button variant="secondary" size="sm" onClick={() => setConfirming("cancel")} disabled={cancelling} className="text-critical-fg">
                    <IconStop size={12} /> {cancelling ? "Cancelling…" : "Cancel job"}
                  </Button>
                ))}
            </>
          ) : undefined
        }
      >
        <dl className="mt-5 grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-3 xl:grid-cols-6">
          <Field label="Origin" mono>
            <span className="break-all">{r.origin}</span>
            {t?.ref && <span className="text-faint"> @ {t.ref}</span>}
          </Field>
          <Field label="Ecosystem">{r.ecosystem}</Field>
          <Field label="Chain">{r.chain ?? "—"}</Field>
          <Field label="Commit" mono>{r.commit ? r.commit.slice(0, 12) : "—"}</Field>
          <Field label="Run id" mono><span className="break-all">{r.id}</span></Field>
          <Field label="Created"><span className="num">{formatDateTime(r.created_at)}</span></Field>
        </dl>
        <div className="mt-4 flex flex-wrap items-center gap-1.5 text-xs">
          <span className="text-faint">Verification available:</span>
          {r.verification.length ? (
            r.verification.map((m) => (
              <Badge key={m} tone="ok">{VERIFICATION_LABEL[m] ?? m}</Badge>
            ))
          ) : (
            <Badge tone="warn">Foundry PoC / invariant fuzzing unavailable</Badge>
          )}
          {t?.implementation && <span className="font-mono text-faint">implementation {t.implementation}</span>}
          {t?.framework && <Badge tone="muted">{t.framework} project</Badge>}
        </div>
      </AppHeader>

      <AppBody className="grid gap-6 xl:grid-cols-[22rem_minmax(0,1fr)]">
        <div className="min-w-0 space-y-6">
          <section>
            <SectionTitle title="Pipeline" hint={`${r.stages_done}/${r.stage_count} stages have output artifacts`} />
            <div className="rounded-lg border border-line bg-surface p-4">
              <PipelineStepper stages={r.pipeline} onSelect={(key) => STAGE_VIEW[key] && setView(STAGE_VIEW[key])} />
            </div>
          </section>

          <section>
            <SectionTitle title="Unexplained entry points" hint="Entry points the system map does not explain yet" />
            <div className="rounded-lg border border-line bg-surface p-4 text-sm">
              {r.unexplained_entry_points === undefined ? (
                <p className="text-muted">No recon map yet.</p>
              ) : functionsMapped === 0 ? (
                <p className="text-muted">No per-function system map was written for this run, so entry points cannot be checked.</p>
              ) : r.unexplained_entry_points.length === 0 ? (
                <p className="text-ok-fg">All mapped entry points are explained.</p>
              ) : (
                <ul className="space-y-1 font-mono text-xs">
                  {r.unexplained_entry_points.map((e) => (
                    <li key={e} className="break-all text-medium-fg">{e}</li>
                  ))}
                </ul>
              )}
            </div>
          </section>

          <section>
            <SectionTitle title="Verification engines" hint="Halmos and Echidna on the audit workspace" />
            <div className="rounded-lg border border-line bg-surface p-4">
              <VerifyPanel runId={r.id} workspace={!!assurance.data?.workspace} onDone={assurance.reload} />
            </div>
          </section>

          <section>
            <SectionTitle title="Funds at risk" hint="What the deployed contracts hold today" />
            <div className="rounded-lg border border-line bg-surface p-4">
              <ImpactPanel key={assurance.data?.impact?.at ?? "none"} runId={r.id} impact={assurance.data?.impact ?? null} onDone={assurance.reload} />
            </div>
          </section>

          {isTarget && t && pendingRecheck(findings.data ?? []).length > 0 && (
            <section>
              <SectionTitle title="Recheck round" hint="Findings whose signals disagree or are not proven yet" />
              <div className="rounded-lg border border-line bg-surface p-4">
                <RecheckRound targetId={t.id} pending={pendingRecheck(findings.data ?? [])} onStarted={setStartedJobId} />
              </div>
            </section>
          )}

          {(assurance.data?.diff || (isTarget && t?.kind === "github" && t.audit.recon)) && (
            <section>
              <SectionTitle title="Re-audit" hint="Audit a newer commit against this one" />
              <div className="space-y-3 rounded-lg border border-line bg-surface p-4">
                <DiffPanel diff={assurance.data?.diff ?? null} />
                {isTarget && t?.kind === "github" && t.audit.recon && (
                  <ReauditForm targetId={t.id} onStarted={setStartedJobId} />
                )}
              </div>
            </section>
          )}

          {isTarget && t && (t.notes.length > 0 || t.build_ok === false) && (
            <section>
              <SectionTitle title="Build notes" />
              <div className="space-y-3 rounded-lg border border-line bg-surface p-4">
                {t.notes.length > 0 && (
                  <ul className="list-disc space-y-1 pl-5 text-xs text-muted">
                    {t.notes.map((n, i) => <li key={i} className="break-words">{n}</li>)}
                  </ul>
                )}
                {t.build_ok === false && t.build_log && <LogBlock className="max-h-48">{t.build_log}</LogBlock>}
              </div>
            </section>
          )}
        </div>

        <div className="min-w-0 space-y-6">
          {isTarget && (
            <section>
              <SectionTitle
                title="Job"
                hint={
                  jobActive
                    ? events.live ? "Live updates while the job runs" : "Checking every 2.5 s while the job runs"
                    : job.data ? `Finished ${formatDateTime(job.data.finished_at)}` : undefined
                }
                actions={job.data && <StatusBadge status={job.data.status} />}
              />
              {/* Announces status changes only; the growing log itself is not read out. */}
              <p role="status" className="sr-only">{job.data ? `${job.data.kind} job ${job.data.status}` : ""}</p>
              {actionError && <div className="mb-3"><ErrorState title="Action failed" error={actionError} /></div>}
              {job.data?.status === "paused" && (
                <p className="mb-3 rounded-lg border border-line bg-surface px-4 py-3 text-sm text-muted" role="note">
                  Paused by the Claude usage limit. Nothing is lost: the audit continues from its saved work
                  {typeof job.data.result?.resume_at === "string"
                    ? ` automatically after ${formatDateTime(job.data.result.resume_at)} (when no other audit is running)`
                    : " when you run it again after the limit resets"}
                  .
                </p>
              )}
              {!jobId ? (
                <p className="rounded-lg border border-line bg-surface px-4 py-4 text-sm text-muted">No job has run for this target yet. Start with recon.</p>
              ) : job.error && !job.data ? (
                <ErrorState title="Could not load the job" error={job.error} onRetry={job.reload} />
              ) : !job.data ? (
                <Skeleton className="h-32" />
              ) : (
                <div className="rounded-lg border border-line bg-surface">
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-line px-4 py-2 text-xs text-muted">
                    <span className="font-medium text-fg">{job.data.kind}</span>
                    <span className="font-mono">{job.data.id}</span>
                    <span>started {formatDateTime(job.data.created_at)}</span>
                    {job.data.error && <span className="text-critical-fg">{job.data.error}</span>}
                    <label className="ml-auto flex cursor-pointer items-center gap-1.5">
                      <input type="checkbox" checked={showToolCalls} onChange={(e) => setShowToolCalls(e.target.checked)} />
                      Tool calls
                    </label>
                  </div>
                  <LogBlock className="max-h-80 rounded-t-none">{readableLog(job.data.log, showToolCalls) || "(no output yet)"}</LogBlock>
                </div>
              )}
            </section>
          )}

          <section>
            <Tabs<View>
              label="Run results"
              idPrefix="run"
              value={view}
              onChange={setView}
              items={[
                { value: "findings", label: "Findings", count: findings.data?.length },
                { value: "invariants", label: "Invariants", count: assurance.data?.invariants.length || undefined },
                { value: "coverage", label: "Coverage" },
                { value: "map", label: "System map" },
                { value: "cost", label: "Cost" },
                { value: "report", label: "Report" },
              ]}
            />
            <TabPanel idPrefix="run" value={view}>
              {view === "findings" && <FindingsTab state={findings} tiers={r.tiers} />}
              {(view === "invariants" || view === "coverage" || view === "cost") && (
                <Loadable state={assurance} errorTitle="Could not load verification data">
                  {(data) => (view === "invariants" ? <InvariantsTab data={data} /> : view === "coverage" ? <CoverageTab data={data} /> : <CostTab data={data} />)}
                </Loadable>
              )}
              {view === "map" && <MapTab map={t?.audit_map} isTarget={isTarget} unexplained={r.unexplained_entry_points} />}
              {view === "report" && <ReportTab runId={r.id} ready={reportDone} version={v} />}
            </TabPanel>
          </section>
        </div>
      </AppBody>
    </>
  );
}

function FindingsTab({
  state,
  tiers,
}: {
  state: { data?: FindingRow[]; error?: string; reload: () => void };
  tiers: Partial<Record<Tier, number>>;
}) {
  const [tier, setTier] = useState<Tier | "all">("all");
  const rows = useMemo(() => sortFindings(state.data ?? [], { key: "tier", dir: "asc" }), [state.data]);
  return (
    <Loadable state={state} errorTitle="Could not load findings">
      {(list) =>
        list.length === 0 ? (
          <EmptyState title="No findings yet">Findings appear once the investigate stage writes hypotheses.</EmptyState>
        ) : (
          <div className="space-y-3">
            <div>
              <FilterChips<Tier | "all">
                label="Filter by tier"
                value={tier}
                onChange={setTier}
                items={[
                  { value: "all", label: "All", count: list.length },
                  ...(["confirmed", "likely", "informational", "rejected"] as Tier[])
                    .filter((x) => tiers[x])
                    .map((x) => ({ value: x, label: x === "confirmed" ? "Confirmed by PoC" : x[0].toUpperCase() + x.slice(1), count: tiers[x] })),
                ]}
              />
            </div>
            <FindingsTable rows={rows.filter((f) => tier === "all" || f.tier === tier)} showRun={false} compact />
            <p className="text-xs text-faint">
              Open a finding for its attack path, skeptic verdict and PoC. A passing PoC demonstrates that specific impact, not overall safety.
            </p>
          </div>
        )
      }
    </Loadable>
  );
}

function MapTab({ map, isTarget, unexplained }: { map?: AuditMap; isTarget: boolean; unexplained?: string[] }) {
  if (!isTarget)
    return (
      <div className="space-y-3">
        <p className="rounded-lg border border-line bg-surface px-4 py-3 text-sm text-muted">
          The contract-level recon map is exposed by the API for fetched targets only. For this evaluation run the workbench can show the
          entry-point check: {unexplained === undefined ? "no recon map." : unexplained.length ? `${unexplained.length} unexplained entry points.` : "no unexplained entry points reported."}
        </p>
        {unexplained && unexplained.length > 0 && (
          <ul className="space-y-1 rounded-lg border border-line bg-surface p-4 font-mono text-xs">
            {unexplained.map((e) => <li key={e}>{e}</li>)}
          </ul>
        )}
      </div>
    );
  if (!map) return <EmptyState title="No system map yet">Run recon to build it.</EmptyState>;
  return (
    <div className="space-y-4">
      <p className="num font-mono text-xs text-faint">
        {map.sources.length} files · {map.lines_of_code} LOC · {map.plan.length} specialists · {map.compiled ? "compiled" : "not compiled"}
      </p>
      <div className="rounded-lg border border-line bg-surface p-4">
        <h3 className="mb-2 text-sm font-semibold">Specialists</h3>
        <ul className="divide-y divide-line">
          {map.plan.map((p) => (
            <li key={p.family} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 py-2 text-sm">
              <Link href={`/knowledge/${p.family}`} className="font-medium hover:text-accent-text">{p.name || p.family}</Link>
              <span className="num font-mono text-xs text-faint">score {p.score}</span>
              {!p.has_heuristics && <Badge tone="muted">no cards yet</Badge>}
              {p.reasons.length > 0 && <span className="w-full text-xs text-muted">{p.reasons.join("; ")}</span>}
            </li>
          ))}
        </ul>
      </div>
      {map.contracts
        .filter((c) => c.kind !== "interface")
        .map((c) => {
          const fns = c.functions.filter((f) => ["external", "public"].includes(f.visibility) && !["view", "pure"].includes(f.mutability));
          return (
            <div key={`${c.path}:${c.name}`} className="rounded-lg border border-line bg-surface p-4">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-semibold">{c.name}</h3>
                <Badge tone="muted">{c.abstract ? `abstract ${c.kind}` : c.kind}</Badge>
                <span className="font-mono text-xs break-all text-faint">{c.path}</span>
              </div>
              {c.bases.length > 0 && <p className="mt-1 text-xs text-muted">Inherits {c.bases.join(", ")}</p>}
              {fns.length === 0 ? (
                <p className="mt-2 text-sm text-faint">No state-changing entry points.</p>
              ) : (
                <ul className="mt-2 space-y-1 font-mono text-xs">
                  {fns.map((f) => (
                    <li key={f.name + f.location} className="break-all">
                      <span className="text-fg">{f.name}</span>
                      {f.mutability === "payable" && <span className="text-muted"> payable</span>}
                      {f.modifiers.length > 0 && <span className="text-accent-text"> [{f.modifiers.join(", ")}]</span>}
                      {f.external_calls.length > 0 && <span className="text-faint"> → {f.external_calls.slice(0, 5).join(", ")}</span>}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          );
        })}
    </div>
  );
}

function ReportTab({ runId, ready, version }: { runId: string; ready: boolean; version: string }) {
  const [state, setState] = useState<{ key: string; text?: string; error?: string }>({ key: "" });
  const [nonce, setNonce] = useState(0);
  const key = `${runId}#${version}#${nonce}`;
  useEffect(() => {
    let cancelled = false;
    fetch(`${API_BASE}/api/runs/${encodeURIComponent(runId)}/report.md`, { cache: "no-store" })
      .then(async (res) => {
        if (!res.ok) throw new Error(`${res.status}: ${(await res.text()).slice(0, 200)}`);
        return res.text();
      })
      .then((text) => !cancelled && setState({ key, text }))
      .catch((e: Error) => !cancelled && setState({ key, error: e.message }));
    return () => {
      cancelled = true;
    };
  }, [runId, key]);

  if (state.key !== key && !state.text) return <SkeletonRows rows={6} />;
  if (state.error)
    return state.error.startsWith("404") ? (
      <EmptyState title="No report yet">The report is built once the run has findings.</EmptyState>
    ) : (
      <ErrorState title="Could not load the report" error={state.error} onRetry={() => setNonce((n) => n + 1)} />
    );
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-faint">
          {ready ? "Rendered from the run's current artifacts." : "The report stage has no artifact yet: this is a preview built from the current findings."}
        </p>
        <ReportDownloads runId={runId} />
      </div>
      <div className="rounded-lg border border-line bg-surface p-5 sm:p-8">
        <Markdown>{state.text ?? ""}</Markdown>
      </div>
    </div>
  );
}

/** The job log interleaves the auditor's narrative with one line per tool call ("  -> Grep") and
 * permission notices ("  !! ..."). Show the narrative unless tool calls are asked for, and shorten
 * home-folder paths. */
function readableLog(log: string | null | undefined, showToolCalls: boolean): string {
  if (!log) return "";
  const lines = log.split("\n").map((line) => line.replace(/\/Users\/[^/\s"]+/g, "~"));
  return (showToolCalls ? lines : lines.filter((line) => !/^\s+(->|!!)/.test(line))).join("\n");
}
