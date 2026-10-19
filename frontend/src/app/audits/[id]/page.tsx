"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Badge,
  JobStatus,
  SEVERITY_ORDER,
  SeverityBadge,
  TIER_LABEL,
  TIER_ORDER,
  TierBadge,
  normalizeSeverity,
  type Severity,
} from "@/components/badge";
import { Button } from "@/components/button";
import { Card, LogBlock, Notice } from "@/components/card";
import { Markdown } from "@/components/markdown";
import { PageBody, PageHeader } from "@/components/section";
import { FilterChips, TabPanel, Tabs } from "@/components/tabs";
import { api, waitForJob, type Hypothesis, type Job, type Target, type Tier } from "@/lib/api";

type Plan = { family: string; name: string; score: number; reasons: string[]; has_heuristics: boolean };
type Fn = { name: string; visibility: string; mutability: string; modifiers: string[]; location: string | null; external_calls: string[] };
type ContractMap = { name: string; path: string; kind: string; abstract: boolean; bases: string[]; functions: Fn[]; entry_points: string[] };
type AuditMap = { lines_of_code: number; compiled: boolean; categories: string[]; sources: string[]; plan: Plan[]; contracts: ContractMap[] };
type TargetDetail = Target & { audit_map?: AuditMap; jobs: Job[] };
type Results = { hypotheses: Hypothesis[]; report: string | null; errors: string[] };

type View = "findings" | "map" | "report";

export default function AuditPage() {
  const { id } = useParams<{ id: string }>();
  const [target, setTarget] = useState<TargetDetail | null>(null);
  const [results, setResults] = useState<Results | null>(null);
  const [job, setJob] = useState<Job | null>(null);
  const [view, setView] = useState<View>("findings");
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    api<TargetDetail>(`/api/targets/${id}`).then(setTarget).catch((e: Error) => setError(e.message));
    api<Results>(`/api/targets/${id}/results`).then(setResults).catch(() => undefined);
  }, [id]);

  useEffect(() => {
    load();
  }, [load]);
  useEffect(() => {
    const running = target?.jobs.find((j) => ["queued", "running"].includes(j.status));
    if (running && !job) waitForJob(running.id, setJob).then(load);
  }, [target, job, load]);

  async function start(kind: "recon" | "audit") {
    setError(null);
    try {
      const { job_id } = await api<{ job_id: string }>(`/api/targets/${id}/${kind}`, { method: "POST" });
      const finished = await waitForJob(job_id, setJob);
      if (finished.status !== "done") setError(finished.error ?? `${kind} failed`);
      load();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  const breadcrumb = (
    <Link href="/audits" className="hover:text-fg">
      Audits
    </Link>
  );

  if (!target)
    return (
      <>
        <PageHeader eyebrow={breadcrumb} title={<span className="font-mono">{id}</span>} />
        <PageBody>{error ? <Notice tone="error">Could not load this target ({error}).</Notice> : <p className="text-sm text-muted">Loading…</p>}</PageBody>
      </>
    );

  const busy = job !== null && ["queued", "running"].includes(job.status);
  const map = target.audit_map;
  const hypotheses = results?.hypotheses ?? [];

  return (
    <>
      <PageHeader
        eyebrow={breadcrumb}
        title={<span className="break-all">{target.id}</span>}
        description={
          <p className="font-mono text-xs break-all">
            {target.kind}: {target.origin}
            {target.ref ? ` @ ${target.ref}` : ""}
            {target.commit ? ` (${target.commit.slice(0, 10)})` : ""}
            {target.chain ? ` on ${target.chain}` : ""}
            {target.implementation ? ` → implementation ${target.implementation}` : ""}
          </p>
        }
      />
      <PageBody className="space-y-8">
        <ol className="grid gap-4 md:grid-cols-3">
          <li className="flex min-w-0 flex-col rounded-lg border border-line bg-surface p-5">
            <div className="font-mono text-xs text-accent">01</div>
            <h2 className="mt-1 font-medium">Build</h2>
            <div className="mt-3 flex flex-wrap items-center gap-2 text-sm text-muted">
              {target.framework && <span>{target.framework} project</span>}
              {target.build_ok ? <Badge tone="ok">builds</Badge> : <Badge tone="critical">build failed</Badge>}
            </div>
            {target.notes.length > 0 && (
              <ul className="mt-3 list-disc space-y-1 pl-5 text-xs text-muted">
                {target.notes.map((n) => <li key={n} className="break-words">{n}</li>)}
              </ul>
            )}
            {!target.build_ok && target.build_log && <LogBlock className="mt-3 max-h-40">{target.build_log}</LogBlock>}
          </li>
          <li className="flex min-w-0 flex-col rounded-lg border border-line bg-surface p-5">
            <div className="font-mono text-xs text-accent">02</div>
            <h2 className="mt-1 font-medium">Recon</h2>
            <p className="mt-2 flex-1 text-sm text-muted">Map contracts, entry points and external calls; choose specialists.</p>
            {map && (
              <p className="mt-2 font-mono text-xs text-faint">
                {map.sources.length} files · {map.lines_of_code} LOC · {map.plan.length} specialists
              </p>
            )}
            <div className="mt-4">
              <Button variant={target.audit.recon ? "secondary" : "primary"} size="sm" onClick={() => start("recon")} disabled={busy}>
                {target.audit.recon ? "Re-run recon" : "Run recon"}
              </Button>
            </div>
          </li>
          <li className="flex min-w-0 flex-col rounded-lg border border-line bg-surface p-5">
            <div className="font-mono text-xs text-accent">03</div>
            <h2 className="mt-1 font-medium">Audit</h2>
            <p className="mt-2 flex-1 text-sm text-muted">
              Specialist hunters, skeptics and Foundry PoCs via headless Claude Code (/scsi-audit).
            </p>
            <div className="mt-4">
              <Button size="sm" onClick={() => start("audit")} disabled={busy || !target.audit.recon}>
                {target.audit.report ? "Re-run audit" : "Run audit"}
              </Button>
              {!target.audit.recon && <p className="mt-2 text-xs text-faint">Run recon first.</p>}
            </div>
          </li>
        </ol>

        {job && (
          <Card title={`Job: ${job.kind}`} actions={<JobStatus status={job.status} />}>
            <LogBlock>{job.log || "…"}</LogBlock>
          </Card>
        )}
        {error && <Notice tone="error">{error}</Notice>}

        <div>
          <Tabs<View>
            label="Audit results"
            idPrefix="audit"
            value={view}
            onChange={setView}
            items={[
              { value: "findings", label: "Findings", count: hypotheses.length },
              { value: "map", label: "System map" },
              { value: "report", label: "Report" },
            ]}
          />
          <TabPanel idPrefix="audit" value={view}>
            {view === "findings" && <Findings hypotheses={hypotheses} errors={results?.errors ?? []} />}
            {view === "map" && (map ? <SystemMap map={map} /> : <Notice>No system map yet. Run recon to build it.</Notice>)}
            {view === "report" &&
              (results?.report ? (
                <div className="rounded-lg border border-line bg-surface p-5 sm:p-8">
                  <Markdown>{results.report}</Markdown>
                </div>
              ) : (
                <Notice>No report yet. Run the audit to produce one.</Notice>
              ))}
          </TabPanel>
        </div>
      </PageBody>
    </>
  );
}

function Findings({ hypotheses, errors }: { hypotheses: Hypothesis[]; errors: string[] }) {
  const [severity, setSeverity] = useState<Severity | "all">("all");
  const [tier, setTier] = useState<Tier | "all">("all");

  const sorted = useMemo(
    () =>
      [...hypotheses].sort(
        (a, b) =>
          TIER_ORDER.indexOf(a.tier) - TIER_ORDER.indexOf(b.tier) ||
          SEVERITY_ORDER.indexOf(normalizeSeverity(a.final_severity)) - SEVERITY_ORDER.indexOf(normalizeSeverity(b.final_severity)),
      ),
    [hypotheses],
  );

  if (hypotheses.length === 0)
    return (
      <div className="space-y-3">
        <Notice>No findings yet. Run recon, then the audit.</Notice>
        {errors.map((e) => <Notice key={e} tone="error">{e}</Notice>)}
      </div>
    );

  const bySeverity = (s: Severity) => hypotheses.filter((h) => normalizeSeverity(h.final_severity) === s).length;
  const byTier = (t: Tier) => hypotheses.filter((h) => h.tier === t).length;
  const shown = sorted.filter(
    (h) => (severity === "all" || normalizeSeverity(h.final_severity) === severity) && (tier === "all" || h.tier === tier),
  );

  return (
    <div className="space-y-5">
      <div className="space-y-3">
        <FilterChips<Tier | "all">
          label="Filter by tier"
          value={tier}
          onChange={setTier}
          items={[
            { value: "all", label: "All tiers", count: hypotheses.length },
            ...TIER_ORDER.filter((t) => byTier(t) > 0).map((t) => ({ value: t, label: TIER_LABEL[t], count: byTier(t) })),
          ]}
        />
        <FilterChips<Severity | "all">
          label="Filter by severity"
          value={severity}
          onChange={setSeverity}
          items={[
            { value: "all", label: "All severities" },
            ...SEVERITY_ORDER.filter((s) => bySeverity(s) > 0).map((s) => ({
              value: s,
              label: s.charAt(0).toUpperCase() + s.slice(1),
              count: bySeverity(s),
            })),
          ]}
        />
      </div>
      {errors.map((e) => <Notice key={e} tone="error">{e}</Notice>)}
      {shown.length === 0 ? (
        <Notice>No findings match these filters.</Notice>
      ) : (
        <ul className="space-y-3">
          {shown.map((h) => (
            <li key={h.id}>
              <FindingCard h={h} />
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function Detail({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <h4 className="text-xs font-medium tracking-wide text-faint uppercase">{label}</h4>
      <div className="mt-1.5 text-sm leading-relaxed">{children}</div>
    </div>
  );
}

function FindingCard({ h }: { h: Hypothesis }) {
  const [open, setOpen] = useState(false);
  const panelId = `finding-${h.id}`;
  return (
    <article className={`rounded-lg border bg-surface ${h.tier === "rejected" ? "border-line opacity-80" : "border-line"}`}>
      <button
        type="button"
        onClick={() => setOpen(!open)}
        aria-expanded={open}
        aria-controls={panelId}
        className="flex w-full items-start gap-3 rounded-lg p-4 text-left hover:bg-subtle/50"
      >
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <SeverityBadge severity={h.final_severity} />
            <TierBadge tier={h.tier} />
            {h.severity_disputed && <Badge tone="muted">severity disputed</Badge>}
            <span className="ml-auto font-mono text-xs text-faint">{h.id}</span>
          </div>
          <h3 className="mt-2 font-medium break-words">{h.title}</h3>
          {h.locations.length > 0 && (
            <p className="mt-1 font-mono text-xs break-all text-muted">
              {h.locations[0]}
              {h.locations.length > 1 && <span className="text-faint"> +{h.locations.length - 1} more</span>}
            </p>
          )}
        </div>
        <svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true"
          className={`mt-1 shrink-0 text-faint transition-transform ${open ? "rotate-180" : ""}`}>
          <path d="m4 6 4 4 4-4" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </button>
      {open && (
        <div id={panelId} className="space-y-5 border-t border-line p-4 sm:p-5">
          <p className="font-mono text-xs break-all text-faint">
            {h.family} / {h.variant}
            {h.confidence ? ` · confidence ${h.confidence}` : ""}
          </p>
          {h.description && <p className="text-sm leading-relaxed whitespace-pre-wrap">{h.description}</p>}
          {h.locations.length > 0 && (
            <Detail label="Locations">
              <ul className="space-y-0.5 font-mono text-xs break-all">{h.locations.map((l) => <li key={l}>{l}</li>)}</ul>
            </Detail>
          )}
          {h.preconditions.length > 0 && (
            <Detail label="Preconditions">
              <ul className="list-disc space-y-1 pl-5">{h.preconditions.map((p, i) => <li key={i}>{p}</li>)}</ul>
            </Detail>
          )}
          {h.attack_path.length > 0 && (
            <Detail label="Attack path">
              <ol className="list-decimal space-y-1 pl-5">{h.attack_path.map((s, i) => <li key={i}>{s}</li>)}</ol>
            </Detail>
          )}
          {h.impact && <Detail label="Impact">{h.impact}</Detail>}
          {h.verdict && (
            <Detail label="Skeptic verdict">
              <span className="font-medium">{h.verdict.verdict}</span>
              {h.verdict.severity ? ` (${h.verdict.severity})` : ""}
              {h.verdict.reason ? `: ${h.verdict.reason}` : ""}
            </Detail>
          )}
          {h.poc && (
            <Detail label="Proof of concept">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone={h.poc.status === "confirmed" || h.poc.status === "passed" ? "ok" : "muted"}>{h.poc.status}</Badge>
                {h.poc.test && <code className="font-mono text-xs break-all">{h.poc.test}</code>}
              </div>
              {h.poc.notes && <p className="mt-1.5 text-muted">{h.poc.notes}</p>}
            </Detail>
          )}
          {(h.also_found_by.length > 0 || h.related_findings.length > 0) && (
            <div className="space-y-1 border-t border-line pt-4 text-xs text-muted">
              {h.also_found_by.length > 0 && <p>Also found by: {h.also_found_by.join(", ")}</p>}
              {h.related_findings.length > 0 && (
                <p className="break-all">Similar past findings: <span className="font-mono">{h.related_findings.slice(0, 5).join(", ")}</span></p>
              )}
            </div>
          )}
        </div>
      )}
    </article>
  );
}

function SystemMap({ map }: { map: AuditMap }) {
  return (
    <div className="space-y-4">
      <Card title="Specialists" description={`${map.plan.length} vulnerability families selected from structural signals.`}>
        <ul className="divide-y divide-line">
          {map.plan.map((p) => (
            <li key={p.family} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 py-2.5 text-sm first:pt-0 last:pb-0">
              <span className="font-medium">{p.name || p.family}</span>
              <span className="font-mono text-xs text-faint">score {p.score}</span>
              {!p.has_heuristics && <Badge tone="muted">no cards yet</Badge>}
              {p.reasons.length > 0 && <span className="w-full text-xs text-muted">{p.reasons.join("; ")}</span>}
            </li>
          ))}
        </ul>
      </Card>
      {map.contracts
        .filter((c) => c.kind !== "interface")
        .map((c) => {
          const fns = c.functions.filter((f) => ["external", "public"].includes(f.visibility) && !["view", "pure"].includes(f.mutability));
          return (
            <Card
              key={`${c.path}:${c.name}`}
              title={c.name}
              description={<span className="font-mono text-xs break-all">{c.path}</span>}
              actions={<Badge tone="muted">{c.abstract ? `abstract ${c.kind}` : c.kind}</Badge>}
            >
              {c.bases.length > 0 && <p className="mb-3 text-xs text-muted">Inherits {c.bases.join(", ")}</p>}
              {fns.length === 0 ? (
                <p className="text-sm text-faint">No state-changing entry points.</p>
              ) : (
                <ul className="space-y-1.5 font-mono text-xs">
                  {fns.map((f) => (
                    <li key={f.name + f.location} className="break-all">
                      <span className="text-fg">{f.name}</span>
                      {f.mutability === "payable" && <span className="text-muted"> payable</span>}
                      {f.modifiers.length > 0 && <span className="text-accent"> [{f.modifiers.join(", ")}]</span>}
                      {f.external_calls.length > 0 && <span className="text-faint"> → {f.external_calls.slice(0, 5).join(", ")}</span>}
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          );
        })}
    </div>
  );
}
