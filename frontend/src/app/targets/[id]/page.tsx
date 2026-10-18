"use client";

import { useParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { Badge, Button, Card, JobStatus } from "@/components/ui";
import { api, waitForJob, type Hypothesis, type Job, type Target } from "@/lib/api";

type Plan = { family: string; name: string; score: number; reasons: string[]; has_heuristics: boolean };
type Fn = { name: string; visibility: string; mutability: string; modifiers: string[]; location: string | null; external_calls: string[] };
type ContractMap = { name: string; path: string; kind: string; abstract: boolean; bases: string[]; functions: Fn[]; entry_points: string[] };
type AuditMap = { lines_of_code: number; compiled: boolean; categories: string[]; sources: string[]; plan: Plan[]; contracts: ContractMap[] };
type TargetDetail = Target & { audit_map?: AuditMap; jobs: Job[] };
type Results = { hypotheses: Hypothesis[]; report: string | null; errors: string[] };

const TIERS = ["confirmed", "likely", "informational", "rejected"] as const;
const TIER_LABEL = { confirmed: "Confirmed (PoC passes)", likely: "Likely", informational: "Informational / low", rejected: "Rejected" };

export default function TargetPage() {
  const { id } = useParams<{ id: string }>();
  const [target, setTarget] = useState<TargetDetail | null>(null);
  const [results, setResults] = useState<Results | null>(null);
  const [job, setJob] = useState<Job | null>(null);
  const [tab, setTab] = useState<"findings" | "map" | "report">("findings");
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    api<TargetDetail>(`/api/targets/${id}`).then(setTarget).catch((e: Error) => setError(e.message));
    api<Results>(`/api/targets/${id}/results`).then(setResults).catch(() => undefined);
  }, [id]);

  useEffect(() => { load(); }, [load]);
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

  if (!target) return <p className="text-sm text-slate-500">{error ?? "Loading…"}</p>;
  const busy = job !== null && ["queued", "running"].includes(job.status);
  const map = target.audit_map;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="break-all text-2xl font-semibold">{target.id}</h1>
        <p className="font-mono text-xs text-slate-500">
          {target.kind}: {target.origin}{target.ref ? ` @ ${target.ref}` : ""}{target.commit ? ` (${target.commit.slice(0, 10)})` : ""}
          {target.chain ? ` on ${target.chain}` : ""}{target.implementation ? ` → implementation ${target.implementation}` : ""}
        </p>
      </div>

      <div className="grid gap-4 md:grid-cols-3">
        <Card title="1. Build">
          <p className="text-sm">{target.framework} project · {target.build_ok ? <Badge tone="low">builds</Badge> : <Badge tone="critical">build failed</Badge>}</p>
          {target.notes.length > 0 && <ul className="mt-2 list-disc pl-5 text-xs text-slate-500">{target.notes.map((n) => <li key={n}>{n}</li>)}</ul>}
          {!target.build_ok && target.build_log && <pre className="mt-2 max-h-40 overflow-auto rounded bg-slate-950 p-2 text-xs text-slate-200">{target.build_log}</pre>}
        </Card>
        <Card title="2. Recon">
          <p className="mb-3 text-sm text-slate-500">Map contracts, entry points and external calls; choose specialists.</p>
          <Button onClick={() => start("recon")} disabled={busy}>{target.audit.recon ? "Re-run recon" : "Run recon"}</Button>
          {map && <p className="mt-2 text-xs text-slate-500">{map.sources.length} files · {map.lines_of_code} LOC · {map.plan.length} specialists</p>}
        </Card>
        <Card title="3. Audit">
          <p className="mb-3 text-sm text-slate-500">Specialist hunters, skeptics and Foundry PoCs via headless Claude Code (/scsi-audit).</p>
          <Button onClick={() => start("audit")} disabled={busy || !target.audit.recon}>Run audit</Button>
        </Card>
      </div>

      {job && (
        <Card title={`Job ${job.kind}`} actions={<JobStatus status={job.status} />}>
          <pre className="max-h-72 overflow-auto rounded bg-slate-950 p-3 text-xs text-slate-200">{job.log || "…"}</pre>
        </Card>
      )}
      {error && <p className="text-sm text-red-600">{error}</p>}

      <div className="flex gap-2">
        {(["findings", "map", "report"] as const).map((t) => (
          <button key={t} onClick={() => setTab(t)}
            className={`rounded-md px-3 py-2 text-sm capitalize ${tab === t ? "bg-indigo-600 text-white" : "bg-white ring-1 ring-slate-200 dark:bg-slate-900 dark:ring-slate-800"}`}>
            {t === "map" ? "Audit map" : t}
          </button>
        ))}
      </div>

      {tab === "findings" && (
        results && results.hypotheses.length > 0 ? TIERS.map((tier) => {
          const items = results.hypotheses.filter((h) => h.tier === tier);
          return items.length === 0 ? null : (
            <Card key={tier} title={`${TIER_LABEL[tier]} (${items.length})`}>
              <div className="space-y-2">{items.map((h) => <HypothesisRow key={h.id} h={h} />)}</div>
            </Card>
          );
        }) : <p className="text-sm text-slate-500">No findings yet. Run recon, then the audit.</p>
      )}

      {tab === "map" && map && (
        <div className="space-y-4">
          <Card title="Specialists">
            <ul className="space-y-1 text-sm">
              {map.plan.map((p) => (
                <li key={p.family}><span className="font-medium">{p.family}</span> <span className="text-slate-500">({p.score}) {p.reasons.join("; ")}</span>
                  {!p.has_heuristics && <Badge>no cards yet</Badge>}</li>
              ))}
            </ul>
          </Card>
          {map.contracts.filter((c) => c.kind !== "interface").map((c) => (
            <Card key={`${c.path}:${c.name}`} title={`${c.name} · ${c.path}`}>
              {c.bases.length > 0 && <p className="mb-2 text-xs text-slate-500">inherits {c.bases.join(", ")}</p>}
              <ul className="space-y-1 font-mono text-xs">
                {c.functions.filter((f) => ["external", "public"].includes(f.visibility) && !["view", "pure"].includes(f.mutability)).map((f) => (
                  <li key={f.name + f.location}>{f.name}{f.mutability === "payable" ? " payable" : ""}
                    {f.modifiers.length > 0 && <span className="text-indigo-500"> [{f.modifiers.join(", ")}]</span>}
                    {f.external_calls.length > 0 && <span className="text-slate-500"> → {f.external_calls.slice(0, 5).join(", ")}</span>}
                  </li>
                ))}
              </ul>
            </Card>
          ))}
        </div>
      )}

      {tab === "report" && (
        <Card>
          {results?.report
            ? <article className="prose prose-sm max-w-none dark:prose-invert"><ReactMarkdown remarkPlugins={[remarkGfm]}>{results.report}</ReactMarkdown></article>
            : <p className="text-sm text-slate-500">No report yet.</p>}
        </Card>
      )}
    </div>
  );
}

function HypothesisRow({ h }: { h: Hypothesis }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded-md border border-slate-200 dark:border-slate-800">
      <button onClick={() => setOpen(!open)} className="flex w-full items-center gap-3 px-3 py-2 text-left text-sm">
        <Badge tone={h.final_severity}>{h.final_severity}</Badge>
        <span className="flex-1">{h.title}</span>
        {h.severity_disputed && <Badge>severity disputed</Badge>}
        {h.poc?.status === "confirmed" && <Badge tone="high">PoC</Badge>}
        <span className="font-mono text-xs text-slate-500">{h.id}</span>
      </button>
      {open && (
        <div className="space-y-3 border-t border-slate-200 px-3 py-3 text-sm dark:border-slate-800">
          <p className="font-mono text-xs text-slate-500">{h.family} / {h.variant} · {h.locations.join(", ")}</p>
          <p className="whitespace-pre-wrap">{h.description}</p>
          <div><div className="font-medium">Attack path</div><ol className="list-decimal pl-5">{h.attack_path.map((s, i) => <li key={i}>{s}</li>)}</ol></div>
          <p><span className="font-medium">Impact:</span> {h.impact}</p>
          {h.verdict && <p><span className="font-medium">Skeptic:</span> {h.verdict.verdict}: {h.verdict.reason}</p>}
          {h.poc && <p><span className="font-medium">PoC:</span> {h.poc.status} {h.poc.test} {h.poc.notes}</p>}
          {h.also_found_by.length > 0 && <p className="text-xs text-slate-500">Also found by: {h.also_found_by.join(", ")}</p>}
          {h.related_findings.length > 0 && <p className="text-xs text-slate-500">Similar past findings: {h.related_findings.slice(0, 5).join(", ")}</p>}
        </div>
      )}
    </div>
  );
}
