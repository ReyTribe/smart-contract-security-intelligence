"use client";

import { useMemo, useState } from "react";
import { Metric } from "@/components/app-page";
import { Badge, type Tone } from "@/components/badge";
import { Button } from "@/components/button";
import { LogBlock } from "@/components/card";
import { IconChevronDown, IconStop } from "@/components/icons";
import { EmptyState, ErrorState } from "@/components/states";
import { FilterChips } from "@/components/tabs";
import { api, type Assurance, type FormalResult, type Impact, type Invariant, type UsageRecord } from "@/lib/api";
import { STAGE_TITLE as PIPELINE_STAGE_TITLE, formatDateTime, plural } from "@/lib/format";

// usage.json stages (see `scsi audit usage`): the pipeline's plus the mappers and the judge.
const STAGE_TITLE: Record<string, string> = { ...PIPELINE_STAGE_TITLE, map: "System map", judge: "Judge", other: "Other" };
import { apiErrorMessage, useJob } from "@/lib/use-job";

const INPUT =
  "h-8 w-full rounded-md border border-field bg-surface px-2.5 text-sm placeholder:text-faint focus:border-accent focus:outline-none";

/** Tone for a fuzz/Halmos/Echidna outcome: green when it held, red when it broke, amber otherwise. */
export function resultTone(status: string): Tone {
  const s = status.toLowerCase();
  if (["holds", "held", "proved", "passed", "pass"].includes(s)) return "ok";
  if (["broken", "violated", "counterexample", "failed", "fail", "falsified"].includes(s)) return "critical";
  if (NOT_RUN.includes(s)) return "muted";
  return "warn";
}

const NOT_RUN = ["skipped", "not-run", "not-attempted", "untested"];

type InvState = "broken" | "verified" | "inconclusive" | "untested";

function invariantState(inv: Invariant): InvState {
  const statuses = ([inv.fuzz?.status, ...inv.formal.map((f) => f.status)].filter(Boolean) as string[]).filter(
    (s) => !NOT_RUN.includes(s.toLowerCase()),
  );
  if (statuses.length === 0) return "untested";
  if (statuses.some((s) => resultTone(s) === "critical")) return "broken";
  if (statuses.every((s) => resultTone(s) === "ok")) return "verified";
  return "inconclusive";
}

const STATE_LABEL: Record<InvState, string> = {
  broken: "Broken",
  verified: "Held every check",
  inconclusive: "Inconclusive",
  untested: "Not tested",
};
const STATE_TONE: Record<InvState, Tone> = { broken: "critical", verified: "ok", inconclusive: "warn", untested: "muted" };

function ToolBadge({ tool, status, title }: { tool: string; status: string; title?: string }) {
  return (
    <Badge tone={resultTone(status)} title={title}>
      <span className="font-normal opacity-80">{tool}</span> {status}
    </Badge>
  );
}

/* Invariants ------------------------------------------------------------- */

export function InvariantsTab({ data }: { data: Assurance }) {
  const [filter, setFilter] = useState<InvState | "all">("all");
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState<Set<string>>(new Set());
  const states = useMemo(() => new Map(data.invariants.map((i) => [i.id, invariantState(i)])), [data.invariants]);
  const counts = useMemo(() => {
    const c: Record<InvState, number> = { broken: 0, verified: 0, inconclusive: 0, untested: 0 };
    states.forEach((s) => (c[s] += 1));
    return c;
  }, [states]);

  if (data.invariants.length === 0)
    return <EmptyState title="No invariant ledger yet">The context stage writes invariants.json; fuzzing and symbolic checks attach to it.</EmptyState>;

  const q = query.trim().toLowerCase();
  const rows = data.invariants.filter(
    (i) =>
      (filter === "all" || states.get(i.id) === filter) &&
      (!q || `${i.id} ${i.statement} ${i.kind ?? ""} ${(i.functions ?? []).join(" ")}`.toLowerCase().includes(q)),
  );
  const toggle = (id: string) =>
    setOpen((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  return (
    <div className="space-y-3">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Metric label="Invariants" value={data.invariants.length} />
        <Metric label="Held every check" value={counts.verified} tone="ok" />
        <Metric label="Broken" value={counts.broken} tone={counts.broken ? "critical" : undefined} scope="a counterexample or failing run" />
        <Metric label="Not tested" value={counts.untested} tone={counts.untested ? "warn" : undefined} />
      </div>
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <FilterChips<InvState | "all">
          label="Filter invariants"
          value={filter}
          onChange={setFilter}
          items={[
            { value: "all", label: "All", count: data.invariants.length },
            ...(["broken", "verified", "inconclusive", "untested"] as InvState[])
              .filter((s) => counts[s])
              .map((s) => ({ value: s, label: STATE_LABEL[s], count: counts[s] })),
          ]}
        />
        <input className={`${INPUT} sm:max-w-56`} placeholder="Search statement or function" value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Search invariants" />
      </div>
      <ul className="divide-y divide-line rounded-lg border border-line bg-surface">
        {rows.map((inv) => {
          const state = states.get(inv.id)!;
          const expanded = open.has(inv.id);
          return (
            <li key={inv.id}>
              <button
                type="button"
                onClick={() => toggle(inv.id)}
                aria-expanded={expanded}
                className="flex w-full items-start gap-3 px-4 py-3 text-left transition-colors hover:bg-raised/60"
              >
                <IconChevronDown size={14} className={`mt-1 shrink-0 text-faint transition-transform ${expanded ? "" : "-rotate-90"}`} />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-mono text-xs text-muted">{inv.id}</span>
                    {inv.kind && <Badge tone="muted">{inv.kind}</Badge>}
                    <Badge tone={STATE_TONE[state]}>{STATE_LABEL[state]}</Badge>
                    {inv.fuzz && <ToolBadge tool="fuzz" status={inv.fuzz.status} title={inv.fuzz.runs ? `${inv.fuzz.runs} runs` : undefined} />}
                    {inv.formal.map((f, i) => (
                      <ToolBadge key={i} tool={f.tool} status={f.status} title={f.property} />
                    ))}
                  </div>
                  <p className="mt-1 text-sm leading-relaxed">{inv.statement}</p>
                </div>
              </button>
              {expanded && <InvariantDetail inv={inv} />}
            </li>
          );
        })}
        {rows.length === 0 && <li className="px-4 py-6 text-center text-sm text-muted">No invariant matches.</li>}
      </ul>
      {data.unlinked_results.length > 0 && (
        <div className="rounded-lg border border-line bg-surface p-4">
          <h3 className="mb-2 text-sm font-semibold">Other symbolic and property results</h3>
          <FormalList results={data.unlinked_results} />
        </div>
      )}
    </div>
  );
}

function InvariantDetail({ inv }: { inv: Invariant }) {
  return (
    <div className="space-y-3 border-t border-line bg-raised/40 px-4 py-3 pl-11 text-sm">
      {inv.functions && inv.functions.length > 0 && (
        <div>
          <p className="text-xs text-faint">Functions that can change it</p>
          <ul className="mt-1 flex flex-wrap gap-1">
            {inv.functions.map((f) => (
              <li key={f} className="rounded border border-line bg-surface px-1.5 py-0.5 font-mono text-xs break-all">{f}</li>
            ))}
          </ul>
        </div>
      )}
      <div>
        <p className="text-xs text-faint">Foundry invariant fuzzing</p>
        {inv.fuzz ? (
          <div className="mt-1 space-y-1">
            <p>
              <ToolBadge tool="fuzz" status={inv.fuzz.status} /> {inv.fuzz.runs ? <span className="num text-xs text-muted">{inv.fuzz.runs} runs</span> : null}
            </p>
            {inv.fuzz.test && <p className="font-mono text-xs break-all text-muted">{inv.fuzz.test}</p>}
            {inv.fuzz.notes && <p className="text-xs leading-relaxed text-muted">{inv.fuzz.notes}</p>}
          </div>
        ) : (
          <p className="mt-1 text-xs text-muted">{inv.testable === false ? "Marked not testable by fuzzing." : "Not fuzzed."}</p>
        )}
      </div>
      <div>
        <p className="text-xs text-faint">Symbolic (Halmos) and property (Echidna) checks</p>
        {inv.formal.length ? <FormalList results={inv.formal} /> : <p className="mt-1 text-xs text-muted">None linked to this invariant.</p>}
      </div>
    </div>
  );
}

function FormalList({ results }: { results: FormalResult[] }) {
  return (
    <ul className="mt-1 space-y-1.5">
      {results.map((f, i) => (
        <li key={i} className="flex flex-wrap items-center gap-2 text-xs">
          <ToolBadge tool={f.tool} status={f.status} />
          <span className="font-mono break-all">{f.contract ? `${f.contract}.` : ""}{f.property}</span>
          {f.detail && <span className="w-full font-mono break-all text-faint">{f.detail}</span>}
        </li>
      ))}
    </ul>
  );
}

/* Coverage --------------------------------------------------------------- */

export function CoverageTab({ data }: { data: Assurance }) {
  const { coverage } = data;
  const [onlyGaps, setOnlyGaps] = useState(false);
  const [hunter, setHunter] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const hunters = useMemo(() => {
    const count = new Map<string, number>();
    coverage.rows.forEach((r) => r.hunters.forEach((h) => count.set(h, (count.get(h) ?? 0) + 1)));
    return [...count.entries()].sort((a, b) => b[1] - a[1]);
  }, [coverage.rows]);

  if (coverage.entry_points === 0)
    return <EmptyState title="No coverage ledger yet">Each hunter records the entry points it examined; they appear here once the investigate stage runs.</EmptyState>;

  const pct = Math.round((coverage.covered / coverage.entry_points) * 100);
  const max = hunters[0]?.[1] ?? 1;
  const q = query.trim().toLowerCase();
  const rows = coverage.rows.filter(
    (r) => (!onlyGaps || r.hunters.length === 0) && (!hunter || r.hunters.includes(hunter)) && (!q || r.entry_point.toLowerCase().includes(q)),
  );
  const gaps = coverage.entry_points - coverage.covered;

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-line bg-surface p-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <p className="text-sm">
            <span className="num text-2xl font-semibold">{pct}%</span>
            <span className="ml-2 text-muted">of entry points examined by at least one hunter</span>
          </p>
          <span className="num text-xs text-faint">{coverage.covered} / {coverage.entry_points}</span>
        </div>
        <div className="mt-3 h-2 overflow-hidden rounded-full bg-raised" role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={pct} aria-label="Entry-point coverage">
          <div className="h-full rounded-full bg-fg/50" style={{ width: `${pct}%` }} />
        </div>
        {gaps > 0 && (
          <button type="button" onClick={() => { setOnlyGaps(true); setHunter(null); }} className="mt-2 text-xs text-medium-fg hover:underline">
            {plural(gaps, "entry point")} not examined: show them
          </button>
        )}
      </div>

      <div className="grid gap-4 lg:grid-cols-[minmax(0,16rem)_minmax(0,1fr)]">
        <div className="rounded-lg border border-line bg-surface p-4">
          <h3 className="mb-1 text-sm font-semibold">Entry points per hunter</h3>
          <p className="mb-3 text-xs text-faint">Click a hunter to filter the list.</p>
          <ul className="space-y-1">
            {hunters.map(([name, n]) => {
              const active = hunter === name;
              return (
                <li key={name}>
                  <button
                    type="button"
                    onClick={() => { setHunter(active ? null : name); setOnlyGaps(false); }}
                    aria-pressed={active}
                    title={`${name}: ${n} entry points`}
                    className={`group w-full rounded px-1.5 py-1 text-left transition-colors ${active ? "bg-accent-soft" : "hover:bg-raised"}`}
                  >
                    <div className="flex items-baseline justify-between gap-2 text-xs">
                      <span className="truncate">{name}</span>
                      <span className="num text-faint">{n}</span>
                    </div>
                    <div className="mt-1 h-1 rounded-full bg-raised">
                      <div className={`h-full rounded-full ${active ? "bg-accent" : "bg-fg/30 group-hover:bg-fg/50"}`} style={{ width: `${(n / max) * 100}%` }} />
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        </div>

        <div className="min-w-0 space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <input className={`${INPUT} max-w-64`} placeholder="Filter entry points" value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Filter entry points" />
            <label className="inline-flex items-center gap-1.5 text-xs text-muted">
              <input type="checkbox" checked={onlyGaps} onChange={(e) => setOnlyGaps(e.target.checked)} className="accent-[var(--color-accent)]" />
              Only unexamined
            </label>
            {hunter && (
              <Badge tone="accent-soft">
                {hunter}
                <button type="button" onClick={() => setHunter(null)} aria-label="Clear hunter filter" className="ml-1 text-muted hover:text-fg">×</button>
              </Badge>
            )}
            <span className="num ml-auto text-xs text-faint">{rows.length} shown</span>
          </div>
          <ul className="max-h-[32rem] divide-y divide-line overflow-y-auto rounded-lg border border-line bg-surface">
            {rows.map((r) => (
              <li key={r.entry_point} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2">
                <span className="min-w-0 flex-1 font-mono text-xs break-all">{r.entry_point}</span>
                {r.hunters.length === 0 ? (
                  <Badge tone="warn">not examined</Badge>
                ) : (
                  <span className="num text-xs text-faint" title={r.hunters.join(", ")}>{plural(r.hunters.length, "hunter")}</span>
                )}
              </li>
            ))}
            {rows.length === 0 && <li className="px-3 py-6 text-center text-sm text-muted">Nothing matches.</li>}
          </ul>
        </div>
      </div>
    </div>
  );
}

/* Cost ------------------------------------------------------------------- */

type CostSort = "tokens" | "duration_ms";

export function CostTab({ data }: { data: Assurance }) {
  const [stage, setStage] = useState<string | null>(null);
  const [sort, setSort] = useState<CostSort>("tokens");
  if (!data.usage)
    return <EmptyState title="No cost recorded">The auditor records every agent&apos;s tokens and duration in usage.json as it finishes.</EmptyState>;
  const { summary, records } = data.usage;
  const stages = Object.entries(summary.by_stage).sort((a, b) => b[1].tokens - a[1].tokens);
  const max = stages[0]?.[1].tokens || 1;
  const agents = records.filter((r) => !stage || r.stage === stage).sort((a, b) => b[sort] - a[sort]);

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Metric label="Tokens" value={compact(summary.tokens)} scope="all agents, input + output" />
        <Metric label="Agents" value={summary.agents} />
        <Metric label="Agent hours" value={summary.agent_hours} scope="summed; agents run in parallel" />
        <Metric label="Failed or stopped" value={summary.failed_or_stopped} tone={summary.failed_or_stopped ? "warn" : undefined} />
      </div>
      <div className="rounded-lg border border-line bg-surface p-4">
        <h3 className="text-sm font-semibold">Tokens by stage</h3>
        <p className="mb-3 text-xs text-faint">Click a stage to list its agents.</p>
        <ul className="space-y-1">
          {stages.map(([key, s]) => {
            const active = stage === key;
            return (
              <li key={key}>
                <button
                  type="button"
                  onClick={() => setStage(active ? null : key)}
                  aria-pressed={active}
                  title={`${STAGE_TITLE[key] ?? key}: ${s.tokens.toLocaleString("en-US")} tokens, ${s.agents} agents, ${(s.duration_ms / 60000).toFixed(0)} agent-minutes`}
                  className={`grid w-full grid-cols-[7rem_minmax(0,1fr)_4.5rem] items-center gap-3 rounded px-1.5 py-1.5 text-left text-xs transition-colors ${active ? "bg-accent-soft" : "hover:bg-raised"}`}
                >
                  <span className="truncate">{STAGE_TITLE[key] ?? key}</span>
                  <span className="h-3 rounded-r bg-raised">
                    <span className={`block h-full rounded-r ${active ? "bg-accent" : "bg-fg/30"}`} style={{ width: `${Math.max(1, (s.tokens / max) * 100)}%` }} />
                  </span>
                  <span className="num text-right text-muted">{compact(s.tokens)}</span>
                </button>
              </li>
            );
          })}
        </ul>
      </div>
      <div className="overflow-x-auto rounded-lg border border-line bg-surface">
        <table className="w-full min-w-[560px] text-sm">
          <caption className="px-3 pt-3 pb-1 text-left text-xs text-faint">
            {stage ? `Agents in ${STAGE_TITLE[stage] ?? stage}` : "All agents"} · {agents.length}
          </caption>
          <thead className="border-b border-line text-left text-xs text-muted">
            <tr>
              <th className="px-3 py-2 font-medium">Agent</th>
              <th className="px-3 py-2 font-medium">Stage</th>
              <SortTh label="Tokens" active={sort === "tokens"} onClick={() => setSort("tokens")} />
              <SortTh label="Duration" active={sort === "duration_ms"} onClick={() => setSort("duration_ms")} />
              <th className="px-3 py-2 font-medium">Status</th>
            </tr>
          </thead>
          <tbody>
            {agents.map((r: UsageRecord, i) => (
              <tr key={i} className="border-b border-line last:border-0 hover:bg-raised/60">
                <td className="px-3 py-1.5 font-mono text-xs">{r.agent}</td>
                <td className="px-3 py-1.5 text-xs text-muted">{STAGE_TITLE[r.stage] ?? r.stage}</td>
                <td className="num px-3 py-1.5 text-right text-xs">{r.tokens.toLocaleString("en-US")}</td>
                <td className="num px-3 py-1.5 text-right text-xs">{(r.duration_ms / 60000).toFixed(1)} min</td>
                <td className="px-3 py-1.5">{r.status !== "completed" ? <Badge tone="warn">{r.status}</Badge> : <span className="text-xs text-faint">completed</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function SortTh({ label, active, onClick }: { label: string; active: boolean; onClick: () => void }) {
  return (
    <th className="px-3 py-2 text-right font-medium" aria-sort={active ? "descending" : "none"}>
      <button type="button" onClick={onClick} className={active ? "text-fg" : "hover:text-fg"}>
        {label} {active ? "↓" : ""}
      </button>
    </th>
  );
}

export function compact(n: number) {
  return Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 }).format(n);
}

/* Tools: verification, funds at risk, re-audit -------------------------- */

export function VerifyPanel({ runId, workspace, onDone }: { runId: string; workspace: boolean; onDone: () => void }) {
  const [tools, setTools] = useState({ halmos: true, echidna: true });
  const job = useJob(onDone);
  const chosen = Object.entries(tools).filter(([, on]) => on).map(([t]) => t);
  return (
    <div className="space-y-3">
      <p className="text-xs leading-relaxed text-muted">
        Re-run Halmos (symbolic proofs of <span className="font-mono">check_</span> functions) and Echidna (property fuzzing of{" "}
        <span className="font-mono">echidna_</span> functions) on the audit workspace. Results attach to the invariants they name.
      </p>
      <div className="flex flex-wrap items-center gap-3">
        {(["halmos", "echidna"] as const).map((t) => (
          <label key={t} className="inline-flex items-center gap-1.5 text-sm">
            <input type="checkbox" checked={tools[t]} onChange={(e) => setTools((p) => ({ ...p, [t]: e.target.checked }))} className="accent-[var(--color-accent)]" />
            {t === "halmos" ? "Halmos" : "Echidna"}
          </label>
        ))}
        <Button
          size="sm"
          className="ml-auto"
          disabled={!workspace || job.running || chosen.length === 0}
          title={!workspace ? "The audit creates the workspace after recon" : undefined}
          onClick={() => job.start(`/api/runs/${encodeURIComponent(runId)}/verify`, { tools: chosen })}
        >
          {job.running ? "Running…" : "Run checks"}
        </Button>
        {job.running && job.job && (
          <Button size="sm" variant="secondary" className="text-critical-fg" disabled={job.cancelling} onClick={job.cancel}>
            <IconStop size={12} /> {job.cancelling ? "Cancelling…" : "Cancel"}
          </Button>
        )}
      </div>
      <JobOutput job={job} />
    </div>
  );
}

const IMPACT_CHAINS = ["mainnet", "arbitrum", "base", "optimism"];

export function ImpactPanel({ runId, impact, onDone }: { runId: string; impact: Impact | null; onDone: () => void }) {
  const [chain, setChain] = useState(impact?.chain ?? "mainnet");
  const [addresses, setAddresses] = useState((impact?.addresses ?? []).join("\n"));
  const job = useJob(onDone);
  const list = addresses.split(/[\s,]+/).filter(Boolean);
  return (
    <div className="space-y-3">
      {impact ? (
        <div>
          <p className="num text-2xl font-semibold">{usd(impact.total_usd)}</p>
          <p className="text-xs text-faint">
            held on {impact.chain} by {plural(impact.addresses.length, "contract")} · priced {formatDateTime(impact.at)}
          </p>
          {impact.holdings.length > 0 && (
            <ul className="mt-2 space-y-0.5 text-xs">
              {impact.holdings.map((h, i) => (
                <li key={i} className="flex justify-between gap-2">
                  <span className="truncate">
                    {h.asset} <span className="font-mono text-faint">{h.address.slice(0, 8)}…</span>
                  </span>
                  <span className="num text-muted">{h.usd === null ? `${h.amount.toLocaleString("en-US")} (unpriced)` : usd(h.usd)}</span>
                </li>
              ))}
            </ul>
          )}
          {impact.errors.length > 0 && <p className="mt-1 text-xs text-medium-fg">{impact.errors.join("; ")}</p>}
        </div>
      ) : (
        <p className="text-xs leading-relaxed text-muted">
          Price what the deployed contracts hold (ETH, WETH, USDC, USDT, DAI, WBTC via Chainlink) so the report states the funds at risk.
        </p>
      )}
      <div className="space-y-2">
        <select value={chain} onChange={(e) => setChain(e.target.value)} className={INPUT} aria-label="Chain">
          {IMPACT_CHAINS.map((c) => <option key={c} value={c}>{c}</option>)}
        </select>
        <textarea
          value={addresses}
          onChange={(e) => setAddresses(e.target.value)}
          rows={2}
          placeholder="0x… deployed contract addresses, one per line"
          className={`${INPUT} h-auto py-1.5 font-mono text-xs`}
          aria-label="Contract addresses"
        />
        <Button size="sm" variant="secondary" disabled={job.running || list.length === 0} onClick={() => job.start(`/api/runs/${encodeURIComponent(runId)}/impact`, { chain, addresses: list })}>
          {job.running ? "Pricing…" : impact ? "Re-price" : "Price funds at risk"}
        </Button>
      </div>
      <JobOutput job={job} />
    </div>
  );
}

export function usd(n: number) {
  return Intl.NumberFormat("en-US", { style: "currency", currency: "USD", notation: n >= 1e6 ? "compact" : "standard", maximumFractionDigits: n >= 1e6 ? 2 : 0 }).format(n);
}

export function DiffPanel({ diff }: { diff: Assurance["diff"] }) {
  if (!diff) return null;
  return (
    <div className="space-y-2 text-xs">
      <p className="text-muted">
        <span className="font-mono">{diff.base.slice(0, 10)}</span> → <span className="font-mono">{diff.head.slice(0, 10)}</span>:{" "}
        {plural(diff.changed_files.length, "file")} changed, {plural(diff.changed_functions.length, "function")},{" "}
        {plural(diff.affected_entry_points.length, "entry point")} in scope
      </p>
      {diff.changed_functions.length > 0 && (
        <ul className="max-h-40 space-y-0.5 overflow-y-auto font-mono">
          {diff.changed_functions.map((f) => <li key={f} className="break-all">{f}</li>)}
        </ul>
      )}
    </div>
  );
}

export function ReauditForm({ targetId, onStarted }: { targetId: string; onStarted: (jobId: string) => void }) {
  const [ref, setRef] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  async function start() {
    setBusy(true);
    setError(null);
    try {
      const { job_id } = await api<{ job_id: string }>(`/api/targets/${encodeURIComponent(targetId)}/reaudit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ref: ref.trim() }),
      });
      onStarted(job_id);
    } catch (e) {
      setError(apiErrorMessage(e as Error));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="space-y-2">
      <p className="text-xs leading-relaxed text-muted">
        Pull a newer commit, keep this audit for comparison, and audit only what changed: changed functions, their callers, and a fix review of every earlier finding.
      </p>
      <div className="flex gap-2">
        <input className={INPUT} placeholder="branch, tag or commit (blank = latest)" value={ref} onChange={(e) => setRef(e.target.value)} aria-label="Ref to re-audit" />
        <Button size="sm" onClick={start} disabled={busy}>{busy ? "Starting…" : "Re-audit"}</Button>
      </div>
      {error && <p className="text-xs text-critical-fg">{error}</p>}
    </div>
  );
}

function JobOutput({ job }: { job: ReturnType<typeof useJob> }) {
  if (job.error) return <ErrorState title="Could not run it" error={job.error} />;
  if (!job.job) return null;
  return (
    <div className="space-y-1">
      <p className="flex items-center gap-2 text-xs text-muted">
        <span className="font-mono">{job.job.kind}</span>
        <Badge tone={job.job.status === "done" ? "ok" : job.job.status === "failed" ? "critical" : "accent-soft"}>{job.job.status}</Badge>
        {job.job.error && <span className="text-critical-fg">{job.job.error}</span>}
      </p>
      {job.job.log && <LogBlock className="max-h-40">{job.job.log}</LogBlock>}
    </div>
  );
}
