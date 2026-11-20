"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { Badge } from "@/components/badge";
import { Button } from "@/components/button";
import { IconExternal, IconPlus, IconRefresh } from "@/components/icons";
import { Loadable, SkeletonRows } from "@/components/states";
import { API_BASE, api } from "@/lib/api";
import { formatDateTime, plural } from "@/lib/format";
import { useApi } from "@/lib/use-api";
import { apiErrorMessage } from "@/lib/use-job";

type Opportunity = {
  id: string;
  platform: string;
  kind: string;
  name: string;
  url: string;
  max_reward: number;
  kyc: boolean;
  assets: { kind: string; value: string; chain: string | null }[];
  non_evm: boolean;
  chain_level: boolean;
  score: number;
  reasons: string[];
  related_hacks: string[];
  program_id: string | null;
  tvl: number | null;
  tvl_change_7d: number | null;
  audit_reports: number | null;
  inactive: boolean;
  source: "platform" | "scan";
  categories: string[];
  chains: string[];
  well_known: boolean;
  found_on: string;
};
type Discovery = { fetched_at: string; immunefi_imported_at: string | null; errors: string[]; items: Opportunity[] };
const IMMUNEFI_JSON = "https://immunefi.com/public-api/bounties.json";
type Filter = "contracts" | "focus" | "chain" | "all";
const FOCUS = new Set(["derivatives", "vault-yield", "lending"]);
const matches = (o: Opportunity, f: Filter) =>
  f === "all" ? true
    : f === "focus" ? o.categories.some((c) => FOCUS.has(c))
    : f === "chain" ? o.chain_level || o.non_evm
    : !(o.chain_level || o.non_evm);
type Source = "all" | "platform" | "scan";
type Sort = "score" | "tvl" | "audits" | "reward";

const SORTS: Record<Sort, (a: Opportunity, b: Opportunity) => number> = {
  score: (a, b) => b.score - a.score,
  tvl: (a, b) => (b.tvl ?? -1) - (a.tvl ?? -1),
  // Least-audited live protocols first; unknown audit depth and inactive ones last.
  audits: (a, b) => rank(a) - rank(b),
  reward: (a, b) => b.max_reward - a.max_reward,
};
const rank = (o: Opportunity) => (o.inactive || o.audit_reports === null ? 1e6 : o.audit_reports * 1e3) - (o.tvl ?? 0) / 1e9;

const money = (n: number) =>
  n >= 1e6 ? `$${(n / 1e6).toFixed(n >= 1e7 ? 0 : 1)}M` : n >= 1e3 ? `$${Math.round(n / 1e3)}K` : `$${n}`;

/** Live bounties and contests worth auditing, ranked; "Add program" turns one into a Program and watches its contracts. */
export function Discover() {
  const [refresh, setRefresh] = useState(0);
  const data = useApi<Discovery>(refresh ? `/api/discover?refresh=true&n=${refresh}` : "/api/discover");
  const [filter, setFilter] = useState<Filter>("contracts");
  const [showAll, setShowAll] = useState(false);
  const [sort, setSort] = useState<Sort>("score");
  const [activeOnly, setActiveOnly] = useState(true);
  const [source, setSource] = useState<Source>("all");
  const [hideKnown, setHideKnown] = useState(true);
  const [chain, setChain] = useState("all");
  return (
    <section className="rounded-lg border border-line bg-surface">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-3">
        <div className="min-w-0 max-w-3xl">
          <h2 className="text-sm font-semibold">Discover</h2>
          <p className="mt-0.5 text-xs text-faint">
            Live bug bounties and contests (Cantina, HackenProof, Sherlock) plus bounties found on live protocols&apos; own sites, docs and
            GitHub (perps, vaults and chains first; the scheduled scan checks 300 more every run), matched to DeFiLlama for
            live TVL and public audit depth. Best fit favours active mid-size protocols with few public audits, public code,
            protocol types the knowledge bank covers well, new programs and classes with fresh hacks.
            Add Immunefi programs with New program and their pasted scope page. The number on each row is the priority
            score (higher = better use of your hours); &ldquo;Why this rank&rdquo; lists what raised or lowered it.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select
            aria-label="Filter opportunities"
            className="h-8 rounded-md border border-field bg-bg px-2 text-sm"
            value={filter}
            onChange={(e) => setFilter(e.target.value as Filter)}
          >
            <option value="contracts">Smart contracts</option>
            <option value="focus">Lending, vaults and perps</option>
            <option value="chain">Chains (chain halt, consensus) and non-EVM</option>
            <option value="all">All</option>
          </select>
          <select aria-label="Source" className="h-8 rounded-md border border-field bg-bg px-2 text-sm" value={source} onChange={(e) => setSource(e.target.value as Source)}>
            <option value="all">All sources</option>
            <option value="platform">Platform listings</option>
            <option value="scan">Found on protocol sites</option>
          </select>
          <select aria-label="Sort opportunities" className="h-8 rounded-md border border-field bg-bg px-2 text-sm" value={sort} onChange={(e) => setSort(e.target.value as Sort)}>
            <option value="score">Best fit</option>
            <option value="tvl">Highest TVL</option>
            <option value="audits">Least audited</option>
            <option value="reward">Highest reward</option>
          </select>
          <label className="flex items-center gap-1.5 text-sm text-muted">
            <input type="checkbox" className="h-4 w-4 accent-[var(--accent)]" checked={activeOnly} onChange={(e) => setActiveOnly(e.target.checked)} />
            Active TVL only
          </label>
          <label className="flex items-center gap-1.5 text-sm text-muted" title="Over $1B TVL, 6+ public audits or 500+ reports filed">
            <input type="checkbox" className="h-4 w-4 accent-[var(--accent)]" checked={hideKnown} onChange={(e) => setHideKnown(e.target.checked)} />
            Hide well-known
          </label>
          <ImmunefiImport onDone={() => setRefresh((n) => n + 1)} />
          <Button size="sm" variant="secondary" onClick={() => setRefresh((n) => n + 1)}>
            <IconRefresh size={14} /> Refresh
          </Button>
        </div>
      </div>
      <Loadable state={data} skeleton={<div className="p-5"><SkeletonRows rows={4} /></div>} errorTitle="Could not load opportunities">
        {(d) => {
          const chainCounts = new Map<string, number>();
          d.items.forEach((o) => (o.chains ?? []).forEach((c) => chainCounts.set(c, (chainCounts.get(c) ?? 0) + 1)));
          const chainOptions = [...chainCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 15);
          const items = d.items
            .filter((o) => matches(o, filter))
            .filter((o) => !activeOnly || (o.tvl !== null && !o.inactive))
            .filter((o) => source === "all" || o.source === source)
            .filter((o) => !hideKnown || !o.well_known)
            .filter((o) => chain === "all" || (o.chains ?? []).includes(chain))
            .sort(SORTS[sort]);
          const shown = showAll ? items : items.slice(0, 10);
          return (
            <>
              <div className="flex flex-wrap items-center gap-2 border-b border-line px-5 py-2.5 text-sm">
                <label htmlFor="d-chain" className="text-muted">Chain</label>
                <select id="d-chain" className="h-8 rounded-md border border-field bg-bg px-2 text-sm" value={chain} onChange={(e) => setChain(e.target.value)}>
                  <option value="all">All chains</option>
                  {chainOptions.map(([c, n]) => <option key={c} value={c}>{c === "Binance" ? "BNB Chain (BSC)" : c} ({n})</option>)}
                </select>
              </div>
              {d.errors.length > 0 && <p className="px-5 pt-3 text-xs text-muted">Some sources failed: {d.errors.join("; ")}</p>}
              {items.length === 0 ? (
                <p className="px-5 py-6 text-sm text-muted">Nothing live in this view right now.</p>
              ) : (
                <ul className="divide-y divide-line">
                  {shown.map((o) => (
                    <OpportunityRow key={o.id} o={o} />
                  ))}
                </ul>
              )}
              <div className="flex items-center justify-between border-t border-line px-5 py-2.5 text-xs text-faint">
                <span>
                  {plural(items.length, "opportunity")} · fetched {formatDateTime(d.fetched_at)} ·{" "}
                  {d.immunefi_imported_at ? (
                    <>Immunefi list imported {formatDateTime(d.immunefi_imported_at)} (re-download it weekly)</>
                  ) : (
                    <>
                      Immunefi not imported: open{" "}
                      <a href={IMMUNEFI_JSON} target="_blank" rel="noreferrer" className="text-accent-text hover:underline">their bounties list</a>,
                      save it, then Import Immunefi list
                    </>
                  )}
                </span>
                {items.length > 10 && (
                  <button type="button" className="text-accent-text hover:underline" onClick={() => setShowAll((v) => !v)}>
                    {showAll ? "Show top 10" : `Show all ${items.length}`}
                  </button>
                )}
              </div>
            </>
          );
        }}
      </Loadable>
    </section>
  );
}

/** Immunefi forbids automated access, so you save its bounties.json in your browser and load it here. */
function ImmunefiImport({ onDone }: { onDone: () => void }) {
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  async function upload(file: File) {
    setBusy(true);
    setNote(null);
    try {
      const form = new FormData();
      form.append("file", file);
      const response = await fetch(`${API_BASE}/api/discover/immunefi`, { method: "POST", body: form });
      const body = await response.json();
      if (!response.ok) throw new Error(body.detail ?? `HTTP ${response.status}`);
      setNote(`Imported ${body.listed} live Immunefi programs (${body.bsc} on BSC)`);
      onDone();
    } catch (err) {
      setNote(apiErrorMessage(err as Error));
    } finally {
      setBusy(false);
    }
  }
  return (
    <span className="flex items-center gap-2">
      <label className={`inline-flex h-8 cursor-pointer items-center rounded-md border border-line-strong px-3 text-sm hover:bg-subtle ${busy ? "opacity-50" : ""}`}
        title={`Open ${IMMUNEFI_JSON} in your browser, save it (Cmd-S), then load the file here`}>
        {busy ? "Importing…" : "Import Immunefi list"}
        <input type="file" accept=".json,application/json" className="sr-only" disabled={busy}
          onChange={(e) => { const f = e.target.files?.[0]; if (f) void upload(f); e.target.value = ""; }} />
      </label>
      {note && <span className="text-xs text-muted">{note}</span>}
    </span>
  );
}

function OpportunityRow({ o }: { o: Opportunity }) {
  const router = useRouter();
  const [confirming, setConfirming] = useState(false);
  const [accepted, setAccepted] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const repos = o.assets.filter((a) => a.kind === "github").length;
  const contracts = o.assets.filter((a) => a.kind === "address").length;

  async function adopt() {
    setSaving(true);
    setError(null);
    try {
      const result = await api<{ program_id: string }>("/api/discover/adopt", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          id: o.id,
          authorized: true,
          authorization_note: `Public ${o.platform} ${o.kind}; rules read and accepted before testing (${o.url})`,
        }),
      });
      router.push(`/programs/${result.program_id}`);
    } catch (err) {
      setError(apiErrorMessage(err as Error));
      setSaving(false);
    }
  }

  return (
    <li className="px-5 py-3.5">
      <div className="flex flex-wrap items-start gap-x-4 gap-y-2">
        <span className="num w-9 shrink-0 rounded-md bg-subtle py-1 text-center text-sm font-semibold" title="Priority score">
          {o.score}
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <p className="font-medium">{o.name}</p>
            <Badge tone="muted">
              {o.platform} {o.kind}
            </Badge>
            {o.source === "scan" && <Badge tone="ok">found on their site</Badge>}
            {o.max_reward > 0 && <Badge tone="accent-soft">up to {money(o.max_reward)}</Badge>}
            {o.tvl !== null && (
              <Badge tone={o.inactive ? "warn" : "neutral"}>
                {o.inactive ? "no live TVL" : `TVL ${money(o.tvl)}${o.tvl_change_7d !== null ? ` (${o.tvl_change_7d > 0 ? "+" : ""}${Math.round(o.tvl_change_7d)}% 7d)` : ""}`}
              </Badge>
            )}
            {o.audit_reports !== null && <Badge tone={o.audit_reports <= 1 ? "ok" : "muted"}>{plural(o.audit_reports, "public audit")}</Badge>}
            {o.well_known && <Badge tone="muted">well-known</Badge>}
          </div>
          <p className="mt-1 text-xs text-muted"><span className="font-medium text-fg">Why this rank:</span> {o.reasons.join(" · ")}</p>
          <p className="mt-0.5 text-xs text-faint">
            {plural(repos, "repo")} · {plural(contracts, "contract")} in scope
            {o.related_hacks.length > 0 && <> · recent hacks in this class: {o.related_hacks.slice(0, 4).join(", ")}</>}
            {o.source === "scan" && o.found_on !== o.url && (
              <> · <a href={o.found_on} target="_blank" rel="noreferrer" className="text-accent-text hover:underline">where it was found</a></>
            )}
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <a
            href={o.url}
            target="_blank"
            rel="noreferrer"
            className="inline-flex h-8 items-center gap-1 rounded-md px-2 text-sm text-muted hover:bg-subtle hover:text-fg"
          >
            Rules <IconExternal size={13} />
          </a>
          {o.program_id ? (
            <Link href={`/programs/${o.program_id}`} className="inline-flex h-8 items-center rounded-md border border-line-strong px-3 text-sm hover:bg-subtle">
              Open program
            </Link>
          ) : (
            !confirming && (
              <Button size="sm" onClick={() => setConfirming(true)}>
                <IconPlus size={14} /> Add program
              </Button>
            )
          )}
        </div>
      </div>
      {confirming && !o.program_id && (
        <div className="mt-3 rounded-md border border-line-strong bg-bg p-3">
          <label className="flex items-start gap-2.5 text-sm">
            <input
              type="checkbox"
              className="mt-0.5 h-4 w-4 accent-[var(--accent)]"
              checked={accepted}
              onChange={(e) => setAccepted(e.target.checked)}
            />
            <span>
              I have read this program&apos;s rules on {o.platform}
              {o.kyc ? " (payment needs KYC)" : ""} and will test only under them. Its deployed contracts go on the Monitor
              watchlist; testing runs locally on fetched code and forks.
            </span>
          </label>
          {error && <p className="mt-2 text-xs text-critical-fg">{error}</p>}
          <div className="mt-3 flex gap-2">
            <Button size="sm" disabled={!accepted || saving} onClick={adopt}>
              {saving ? "Adding…" : "Add program and watch contracts"}
            </Button>
            <Button size="sm" variant="ghost" onClick={() => { setConfirming(false); setAccepted(false); }}>
              Cancel
            </Button>
          </div>
        </div>
      )}
    </li>
  );
}
