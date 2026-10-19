"use client";

import Link from "next/link";
import { useEffect, useState, type FormEvent } from "react";
import { Badge, SeverityBadge } from "@/components/badge";
import { Button } from "@/components/button";
import { Card, Notice } from "@/components/card";
import { PageBody, PageHeader } from "@/components/section";
import { api, type FamilySummary, type SearchHit } from "@/lib/api";

const FIELD = "h-10 rounded-md border border-line-strong bg-surface px-3 text-sm text-fg placeholder:text-faint focus-visible:border-accent";

export default function Knowledge() {
  const [families, setFamilies] = useState<FamilySummary[] | null>(null);
  const [familiesError, setFamiliesError] = useState(false);
  const [q, setQ] = useState("");
  const [severity, setSeverity] = useState("");
  const [hits, setHits] = useState<SearchHit[] | null>(null);
  const [searching, setSearching] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);

  useEffect(() => {
    api<FamilySummary[]>("/api/kb/families")
      .then(setFamilies)
      .catch(() => setFamiliesError(true));
  }, []);

  async function search(event: FormEvent) {
    event.preventDefault();
    if (!q.trim()) return;
    setSearching(true);
    setSearchError(null);
    try {
      const params = new URLSearchParams({ q, limit: "30" });
      if (severity) params.append("severity", severity);
      setHits(await api<SearchHit[]>(`/api/kb/search?${params}`));
    } catch (e) {
      setSearchError((e as Error).message);
    } finally {
      setSearching(false);
    }
  }

  const visible = families?.filter((f) => f.id !== "hygiene") ?? [];
  const withCards = visible.filter((f) => f.has_cards);
  const pending = visible.filter((f) => !f.has_cards);

  return (
    <>
      <PageHeader
        eyebrow="Knowledge bank"
        title="What auditors have found and attackers have exploited"
        description="Past audit findings, real exploits and checklist items, distilled into heuristic cards per vulnerability family. Specialists are briefed from these cards during every audit."
      />
      <PageBody className="space-y-10">
        <Card title="Search" description="Full-text search over past findings, exploits and checklist items.">
          <form onSubmit={search} role="search" className="flex flex-col gap-2 sm:flex-row">
            <label htmlFor="kb-q" className="sr-only">Search query</label>
            <input id="kb-q" type="search" className={`${FIELD} min-w-0 flex-1`} placeholder="e.g. first depositor donation share price"
              value={q} onChange={(e) => setQ(e.target.value)} />
            <label htmlFor="kb-sev" className="sr-only">Severity</label>
            <select id="kb-sev" className={FIELD} value={severity} onChange={(e) => setSeverity(e.target.value)}>
              <option value="">Any severity</option>
              {["critical", "high", "medium", "low"].map((s) => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}
            </select>
            <Button type="submit" disabled={searching}>{searching ? "Searching…" : "Search"}</Button>
          </form>
          {searchError && <div className="mt-4"><Notice tone="error">{searchError}</Notice></div>}
          {hits && (
            <ul className="mt-5 divide-y divide-line border-t border-line" aria-live="polite">
              {hits.length === 0 && <li className="py-4 text-sm text-muted">No matches.</li>}
              {hits.map((h, i) => (
                <li key={(h.uid ?? h.title) + i} className="py-3.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge tone="muted">{h.kind}</Badge>
                    {h.severity && <SeverityBadge severity={h.severity} />}
                  </div>
                  <p className="mt-1.5 text-sm font-medium break-words">{h.title}</p>
                  <p className="mt-1 text-xs text-muted">
                    {[h.firm, h.protocol, h.report_date].filter(Boolean).join(" · ")}
                    {h.url && (
                      <>
                        {" · "}
                        <a className="text-accent hover:underline" href={h.url} target="_blank" rel="noreferrer">source</a>
                      </>
                    )}
                  </p>
                  {h.uid && <p className="mt-0.5 font-mono text-xs break-all text-faint">{h.uid}</p>}
                </li>
              ))}
            </ul>
          )}
        </Card>

        <section>
          <div className="mb-4 flex flex-wrap items-baseline justify-between gap-2">
            <h2 className="text-lg font-semibold tracking-tight">Vulnerability families</h2>
            {families && <p className="text-sm text-muted">{withCards.length} of {visible.length} with heuristic cards</p>}
          </div>
          {familiesError && <Notice tone="error">Could not load families. Is the SCSI API running?</Notice>}
          {!families && !familiesError && <p className="text-sm text-muted">Loading…</p>}
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {[...withCards, ...pending].map((f) => (
              <Link key={f.id} href={`/knowledge/${f.id}`}
                className="group flex min-w-0 flex-col rounded-lg border border-line bg-surface p-4 transition-colors hover:border-line-strong">
                <div className="flex items-start justify-between gap-3">
                  <span className="font-medium group-hover:text-accent">{f.name}</span>
                  {f.has_cards ? <Badge tone="accent-soft">{f.variants} variants</Badge> : <Badge tone="muted">pending</Badge>}
                </div>
                <p className="mt-1.5 line-clamp-3 text-sm text-muted">{f.scope}</p>
                <p className="mt-auto pt-3 font-mono text-xs text-faint">{f.id}</p>
              </Link>
            ))}
          </div>
        </section>
      </PageBody>
    </>
  );
}
