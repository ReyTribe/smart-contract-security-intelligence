"use client";

import Link from "next/link";
import { useState } from "react";
import { Badge, SeverityBadge } from "@/components/badge";
import { Button } from "@/components/button";
import { api, kbItemHref, type ContestResultsSummary } from "@/lib/api";
import { apiErrorMessage } from "@/lib/use-job";

const FIELD = "h-9 rounded-md border border-field bg-surface px-3 text-sm text-fg placeholder:text-faint focus-visible:border-accent";

function money(value: number | null) {
  return value === null ? "–" : `$${value.toLocaleString("en-US", { maximumFractionDigits: 0 })}`;
}

/** Paste a platform's final contest results; preview the match against the bank, then store payouts. */
export function KbResultsImport({ onDone }: { onDone?: () => void }) {
  const [text, setText] = useState("");
  const [contest, setContest] = useState("");
  const [platform, setPlatform] = useState("sherlock");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [summary, setSummary] = useState<ContestResultsSummary | null>(null);
  const [stored, setStored] = useState(false);

  async function send(action: "parse" | "import") {
    setBusy(true);
    setError(null);
    try {
      const result = await api<ContestResultsSummary>(`/api/kb/results/${action}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text, contest: contest.trim(), platform }),
      });
      setSummary(result);
      setStored(action === "import");
      if (action === "import") onDone?.();
    } catch (e) {
      setError(apiErrorMessage(e as Error));
    } finally {
      setBusy(false);
    }
  }

  const ready = text.trim().length > 0 && contest.trim().length > 1 && !busy;
  const matched = [...(summary?.matched ?? [])].sort((a, b) => (b.payout ?? 0) - (a.payout ?? 0));
  // One row per result: the same result matches a finding in each source document.
  const seen = new Set<string>();
  const rows = matched.filter((m) => {
    const key = `${m.issue}:${m.title}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  const facts = summary?.facts;

  return (
    <div className="rounded-lg border border-line bg-surface p-4">
      <p className="text-sm font-medium">Import contest results</p>
      <p className="text-xs text-muted">
        Copy the final results page of a contest (issue, title, severity, finder, payout) and paste it here. Payouts are stored on the
        matching findings; a high payout means few people found the issue.
      </p>
      <div className="mt-3 flex flex-col gap-2 sm:flex-row">
        <label htmlFor="cr-contest" className="sr-only">Contest slug</label>
        <input id="cr-contest" className={`${FIELD} min-w-0 flex-1`} placeholder="Contest slug, e.g. 2024-06-velocimeter"
          value={contest} onChange={(e) => setContest(e.target.value)} />
        <label htmlFor="cr-platform" className="sr-only">Platform</label>
        <select id="cr-platform" className={FIELD} value={platform} onChange={(e) => setPlatform(e.target.value)}>
          <option value="sherlock">Sherlock</option>
          <option value="code4rena">Code4rena</option>
          <option value="cantina">Cantina</option>
        </select>
      </div>
      <label htmlFor="cr-text" className="sr-only">Pasted results</label>
      <textarea id="cr-text" rows={5} className="mt-2 block w-full rounded-md border border-field bg-surface px-3 py-2 font-mono text-xs text-fg placeholder:text-faint focus-visible:border-accent"
        placeholder="Paste the results page here" value={text} onChange={(e) => { setText(e.target.value); setSummary(null); }} />
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <Button size="sm" variant="secondary" disabled={!ready} onClick={() => send("parse")}>Preview</Button>
        <Button size="sm" disabled={!ready || !summary || stored} onClick={() => send("import")}>{busy ? "Working…" : "Import"}</Button>
        {stored && <Badge tone="ok">stored</Badge>}
      </div>
      {error && <p className="mt-2 text-xs text-critical-fg">{error}</p>}
      {summary && facts && (
        <div className="mt-3 space-y-2 text-sm" aria-live="polite">
          <p className="text-xs text-muted">
            {[facts.name, facts.total_rewards !== null && `pot ${facts.total_rewards.toLocaleString("en-US")} ${facts.currency ?? ""}`,
              Object.entries(facts.counts).map(([k, v]) => `${v} ${k}`).join(", "), facts.nsloc !== null && `${facts.nsloc} nSLOC`,
              facts.start && `${facts.start.slice(0, 10)} – ${facts.end?.slice(0, 10) ?? "?"}`].filter(Boolean).join(" · ")}
          </p>
          <p className="text-xs text-muted">
            {summary.results} results; {rows.length} matched to {summary.bank_findings} bank findings in {summary.documents.length} documents;{" "}
            {summary.created.length} {stored ? "created" : "would be created"} as title-only findings.
          </p>
          {summary.warnings.map((w) => <p key={w} className="text-xs text-medium-fg">{w}</p>)}
          <ul className="divide-y divide-line rounded-md border border-line">
            {rows.map((m) => (
              <li key={`${m.issue}:${m.uid}`} className="flex flex-wrap items-center gap-2 px-3 py-2">
                <span className="num w-16 text-right font-medium">{money(m.payout)}</span>
                <SeverityBadge severity={m.severity} />
                <Link href={kbItemHref(m.uid)} className="min-w-0 flex-1 break-words hover:text-accent-text">{m.bank_title}</Link>
                <span className="text-xs text-faint">#{m.issue} · {m.finder} · {m.method}</span>
              </li>
            ))}
            {summary.created.map((c) => (
              <li key={`new:${c.issue}:${c.title}`} className="flex flex-wrap items-center gap-2 px-3 py-2">
                <span className="num w-16 text-right font-medium">{money(c.payout)}</span>
                <SeverityBadge severity={c.severity} />
                <span className="min-w-0 flex-1 break-words">{c.title}</span>
                <Badge tone="muted">title only</Badge>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
