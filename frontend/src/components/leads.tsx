"use client";

import Link from "next/link";
import { useState } from "react";
import { Badge } from "@/components/badge";
import { Button } from "@/components/button";
import { IconExternal } from "@/components/icons";
import { Loadable, SkeletonRows } from "@/components/states";
import { api } from "@/lib/api";
import { plural } from "@/lib/format";
import { useApi } from "@/lib/use-api";
import { apiErrorMessage } from "@/lib/use-job";

type ChainLead = {
  id: string; name: string; address: string; chain: string; kinds: string[]; events: number; usd: number;
  verified: boolean | null; proxy_impl: string; explorer: string;
};
type ListedLead = {
  id: string; name: string; slug: string; category: string; tvl: number; audits: number; website: string;
  github: string | null; security_contact: string | null;
};
type Leads = {
  listed: ListedLead[]; chain: ChainLead[]; note: string;
  radar: { scanned_to: number | null; contracts: number; classified: number };
};
type Found = { assets: { kind: string; value: string; chain: string | null; label: string }[]; more_addresses?: number };

const money = (n: number) => (n >= 1e9 ? `$${(n / 1e9).toFixed(1)}B` : n >= 1e6 ? `$${(n / 1e6).toFixed(1)}M` : `$${Math.round(n / 1e3)}K`);
const auditHref = (value: string, kind: string, chain: string | null) =>
  `/audit/new?${new URLSearchParams({ source: kind === "address" ? "chain" : "github", value, ...(chain ? { chain } : {}) })}`;

/** Protocols holding funds with no bug bounty anywhere: sales leads and monitoring targets, never promised a payout. */
export function LeadsPanel() {
  const data = useApi<Leads>("/api/leads?chain=Binance");
  const [tab, setTab] = useState<"chain" | "listed">("chain");
  const [maxTvl, setMaxTvl] = useState(3e8);
  return (
    <section className="rounded-lg border border-line bg-surface">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-3">
        <div className="min-w-0 max-w-3xl">
          <h2 className="text-sm font-semibold">Leads: BSC protocols with no bug bounty</h2>
          <p className="mt-0.5 text-xs text-faint">
            Protocols holding real funds where we found no bounty on any platform or their own site. Nothing pays for
            findings here: use them as audit sales leads and Monitor targets. Report privately to the team&apos;s security
            contact (SEAL 911 if an attack is live), never make disclosure conditional on payment, never test on mainnet.
          </p>
        </div>
        <select aria-label="Largest TVL shown" className="h-8 rounded-md border border-field bg-bg px-2 text-sm" value={maxTvl}
          onChange={(e) => setMaxTvl(Number(e.target.value))}>
          <option value={3e8}>Up to $300M</option>
          <option value={5e7}>Up to $50M</option>
          <option value={1e13}>Any size</option>
        </select>
      </div>
      <div className="flex gap-1 border-b border-line px-5 pt-2 text-sm">
        {(["chain", "listed"] as const).map((t) => (
          <button key={t} type="button" onClick={() => setTab(t)}
            className={`rounded-t-md px-3 py-1.5 ${tab === t ? "border border-b-0 border-line bg-bg font-medium" : "text-muted hover:text-fg"}`}>
            {t === "chain" ? "From the chain (BSC radar)" : "Listed protocols (DeFiLlama)"}
          </button>
        ))}
      </div>
      <Loadable state={data} skeleton={<div className="p-5"><SkeletonRows rows={4} /></div>} errorTitle="Could not load leads">
        {(d) => (
          <>
            <p className="px-5 pt-3 text-xs text-muted">
              {d.note} Import the Immunefi list in Discover first: leads that match any known program are removed.
            </p>
            {tab === "chain" ? (
              <>
                <p className="px-5 pt-1 text-xs text-faint">
                  Contracts emitting vault, lending, farm or perps events on BSC, with their verified name and the value they
                  hold. {d.radar.contracts} seen so far, scanned to block {d.radar.scanned_to ?? "–"}; the scheduled refresh
                  scans further each run (or run <code>scsi leads --radar 40000 --classify 300</code>).
                </p>
                <ul className="divide-y divide-line">
                  {d.chain.filter((l) => l.usd <= maxTvl).map((l) => <ChainRow key={l.id} lead={l} />)}
                  {d.chain.length === 0 && <li className="px-5 py-6 text-sm text-muted">No radar leads yet: run the radar.</li>}
                </ul>
              </>
            ) : (
              <ul className="divide-y divide-line">
                {d.listed.filter((l) => l.tvl <= maxTvl).map((l) => <ListedRow key={l.id} lead={l} />)}
              </ul>
            )}
          </>
        )}
      </Loadable>
    </section>
  );
}

function WatchButton({ chain, address, label }: { chain: string; address: string; label: string }) {
  const [state, setState] = useState<string | null>(null);
  async function watch() {
    try {
      await api("/api/monitor", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ chain, address, label: label.slice(0, 80) }) });
      setState("Watching");
    } catch (err) {
      setState(apiErrorMessage(err as Error));
    }
  }
  return state ? <span className="text-xs text-muted">{state}</span>
    : <Button size="sm" variant="secondary" onClick={watch}>Watch</Button>;
}

function ChainRow({ lead }: { lead: ChainLead }) {
  return (
    <li className="flex flex-wrap items-start gap-x-4 gap-y-2 px-5 py-3">
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <p className="font-medium">{lead.name}</p>
          <Badge tone="accent-soft">holds {money(lead.usd)}</Badge>
          {lead.kinds.map((k) => <Badge key={k} tone="muted">{k}</Badge>)}
          <Badge tone={lead.verified ? "ok" : "warn"}>{lead.verified ? "verified source" : "unverified"}</Badge>
          <Badge tone="warn">unpaid</Badge>
        </div>
        <p className="mt-1 font-mono text-xs text-faint">{lead.address}{lead.proxy_impl && <> → impl {lead.proxy_impl}</>} · {plural(lead.events, "event")}</p>
      </div>
      <div className="flex shrink-0 items-center gap-2">
        <a href={lead.explorer} target="_blank" rel="noreferrer" className="inline-flex h-8 items-center gap-1 rounded-md px-2 text-sm text-muted hover:bg-subtle hover:text-fg">
          BscScan <IconExternal size={13} />
        </a>
        <WatchButton chain="bsc" address={lead.address} label={`Lead: ${lead.name}`} />
        <Link href={auditHref(lead.address, "address", "bsc")} className="inline-flex h-8 items-center rounded-md border border-line-strong px-3 text-sm hover:bg-subtle">
          Audit (unpaid)
        </Link>
      </div>
    </li>
  );
}

function ListedRow({ lead }: { lead: ListedLead }) {
  const [found, setFound] = useState<Found | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function find() {
    setBusy(true);
    setError(null);
    try {
      setFound(await api<Found>("/api/leads/contracts", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ slug: lead.slug }) }));
    } catch (err) {
      setError(apiErrorMessage(err as Error));
    } finally {
      setBusy(false);
    }
  }
  return (
    <li className="px-5 py-3">
      <div className="flex flex-wrap items-start gap-x-4 gap-y-2">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <p className="font-medium">{lead.name}</p>
            <Badge tone="muted">{lead.category}</Badge>
            <Badge tone="accent-soft">TVL on BSC {money(lead.tvl)}</Badge>
            <Badge tone={lead.audits <= 1 ? "ok" : "muted"}>{plural(lead.audits, "public audit")}</Badge>
            <Badge tone="warn">unpaid</Badge>
          </div>
          <p className="mt-1 text-xs text-faint">
            {lead.website && <a href={lead.website} target="_blank" rel="noreferrer" className="hover:underline">{lead.website}</a>}
            {lead.security_contact
              ? <> · <a href={lead.security_contact} target="_blank" rel="noreferrer" className="text-accent-text hover:underline">security contact</a></>
              : <> · no security.txt: find the team&apos;s contact on their site</>}
          </p>
        </div>
        {!found && <Button size="sm" variant="secondary" onClick={find} disabled={busy}>{busy ? "Searching…" : "Find contracts"}</Button>}
      </div>
      {error && <p className="mt-2 text-xs text-critical-fg">{error}</p>}
      {found && (
        <ul className="mt-2 space-y-1.5 rounded-md border border-line bg-bg p-3 text-xs">
          {found.assets.length === 0 && <li className="text-muted">No contracts on their pages: check their docs by hand.</li>}
          {found.assets.map((a) => (
            <li key={`${a.kind}:${a.value}:${a.chain}`} className="flex flex-wrap items-center gap-2">
              <span className="font-mono">{a.value}</span>
              {a.chain && <Badge tone="muted">{a.chain}</Badge>}
              <span className="text-faint">{a.label}</span>
              <span className="ml-auto flex gap-2">
                {a.kind === "address" && a.chain && <WatchButton chain={a.chain} address={a.value} label={`Lead: ${lead.name}`} />}
                <Link href={auditHref(a.value, a.kind, a.chain)} className="inline-flex h-8 items-center rounded-md border border-line-strong px-3 hover:bg-subtle">
                  Audit (unpaid)
                </Link>
              </span>
            </li>
          ))}
          {found.more_addresses ? <li className="text-faint">{found.more_addresses} more addresses on their pages.</li> : null}
        </ul>
      )}
    </li>
  );
}
