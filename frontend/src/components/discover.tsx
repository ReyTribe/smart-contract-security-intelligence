"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { Badge } from "@/components/badge";
import { Button } from "@/components/button";
import { IconExternal, IconPlus, IconRefresh } from "@/components/icons";
import { Loadable, SkeletonRows } from "@/components/states";
import { api } from "@/lib/api";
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
};
type Discovery = { fetched_at: string; errors: string[]; items: Opportunity[] };
type Filter = "contracts" | "chain" | "all";

const money = (n: number) =>
  n >= 1e6 ? `$${(n / 1e6).toFixed(n >= 1e7 ? 0 : 1)}M` : n >= 1e3 ? `$${Math.round(n / 1e3)}K` : `$${n}`;

/** Live bounties and contests worth auditing, ranked; "Add program" turns one into a Program and watches its contracts. */
export function Discover() {
  const [refresh, setRefresh] = useState(0);
  const data = useApi<Discovery>(refresh ? `/api/discover?refresh=true&n=${refresh}` : "/api/discover");
  const [filter, setFilter] = useState<Filter>("contracts");
  const [showAll, setShowAll] = useState(false);
  return (
    <section className="rounded-lg border border-line bg-surface">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-3">
        <div className="min-w-0 max-w-3xl">
          <h2 className="text-sm font-semibold">Discover</h2>
          <p className="mt-0.5 text-xs text-faint">
            Live bug bounties and contests that publish scope and rewards (Cantina, Sherlock), ranked by reward, public
            code, protocol types the knowledge bank covers well, how new the program is, and classes with fresh hacks.
            Add Immunefi programs with New program and their pasted scope page.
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
            <option value="chain">Chains and non-EVM</option>
            <option value="all">All</option>
          </select>
          <Button size="sm" variant="secondary" onClick={() => setRefresh((n) => n + 1)}>
            <IconRefresh size={14} /> Refresh
          </Button>
        </div>
      </div>
      <Loadable state={data} skeleton={<div className="p-5"><SkeletonRows rows={4} /></div>} errorTitle="Could not load opportunities">
        {(d) => {
          const items = d.items.filter((o) => filter === "all" || (filter === "chain") === (o.chain_level || o.non_evm));
          const shown = showAll ? items : items.slice(0, 10);
          return (
            <>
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
                  {plural(items.length, "opportunity")} · fetched {formatDateTime(d.fetched_at)}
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
            {o.max_reward > 0 && <Badge tone="accent-soft">up to {money(o.max_reward)}</Badge>}
          </div>
          <p className="mt-1 text-xs text-muted">{o.reasons.join(" · ")}</p>
          <p className="mt-0.5 text-xs text-faint">
            {plural(repos, "repo")} · {plural(contracts, "contract")} in scope
            {o.related_hacks.length > 0 && <> · recent hacks in this class: {o.related_hacks.slice(0, 4).join(", ")}</>}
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
