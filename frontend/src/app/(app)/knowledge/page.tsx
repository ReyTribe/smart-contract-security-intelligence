"use client";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState, type FormEvent, type ReactNode } from "react";
import { AppBody, AppHeader, Metric, SectionTitle } from "@/components/app-page";
import { Badge, SeverityBadge } from "@/components/badge";
import { Button } from "@/components/button";
import { IconExternal } from "@/components/icons";
import { KbRefresh } from "@/components/kb-refresh";
import { KbResultsImport } from "@/components/kb-results-import";
import { EmptyState, Loadable, SkeletonRows, SkeletonTiles } from "@/components/states";
import { kbItemHref, type FamilySummary, type KbStats, type SearchHit } from "@/lib/api";
import { useApi } from "@/lib/use-api";

const FIELD = "h-9 rounded-md border border-field bg-surface px-3 text-sm text-fg placeholder:text-faint focus-visible:border-accent";
const KINDS = [
  { value: "finding", label: "Audit findings" },
  { value: "exploit", label: "Exploits" },
  { value: "checklist", label: "Checklist" },
];

/** Render a search snippet, where the backend marks matched terms as [term]. */
function Snippet({ text }: { text: string }) {
  const parts: ReactNode[] = [];
  const re = /\[([^\]]+)\]/g;
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    parts.push(text.slice(last, m.index));
    parts.push(
      <mark key={m.index} className="rounded-sm bg-accent-soft px-0.5 text-fg">
        {m[1]}
      </mark>,
    );
    last = m.index + m[0].length;
  }
  parts.push(text.slice(last));
  return <p className="mt-1 line-clamp-2 text-xs leading-relaxed text-muted">{parts}</p>;
}

export default function Page() {
  return (
    <Suspense fallback={<AppBody><SkeletonRows /></AppBody>}>
      <Knowledge />
    </Suspense>
  );
}

function Knowledge() {
  const router = useRouter();
  const pathname = usePathname();
  const params = useSearchParams();
  const q = params.get("q") ?? "";
  const kinds = params.get("kind")?.split(",").filter(Boolean) ?? KINDS.map((k) => k.value);
  const severity = params.get("severity") ?? "";

  const [draft, setDraft] = useState(q);
  const [draftKinds, setDraftKinds] = useState<string[]>(kinds);
  const [draftSeverity, setDraftSeverity] = useState(severity);

  const stats = useApi<KbStats>("/api/kb/stats");
  const families = useApi<FamilySummary[]>("/api/kb/families");

  const searchPath = q.trim()
    ? `/api/kb/search?${new URLSearchParams([
        ["q", q],
        ["limit", "50"],
        ...kinds.map((k) => ["kind", k]),
        ...(severity ? [["severity", severity]] : []),
      ])}`
    : null;
  const hits = useApi<SearchHit[]>(searchPath);

  function submit(event: FormEvent) {
    event.preventDefault();
    const sp = new URLSearchParams();
    if (draft.trim()) sp.set("q", draft.trim());
    if (draftKinds.length && draftKinds.length < KINDS.length) sp.set("kind", draftKinds.join(","));
    if (draftSeverity) sp.set("severity", draftSeverity);
    router.replace(`${pathname}?${sp}`, { scroll: false });
  }

  const visible = families.data?.filter((f) => f.id !== "hygiene") ?? [];
  const withCards = visible.filter((f) => f.has_cards);
  const pending = visible.filter((f) => !f.has_cards);

  return (
    <>
      <AppHeader
        title="Knowledge bank"
        description="Past audit findings, real exploits and checklist items, distilled into heuristic cards per vulnerability family. Hunters are briefed from these cards during every audit."
      />
      <AppBody className="space-y-8">
        <section>
          <SectionTitle title="Contents" hint="Counts from /api/kb/stats; they change when the sources are refreshed." />
          <Loadable state={stats} skeleton={<SkeletonTiles count={4} />} errorTitle="Could not load knowledge-bank counts">
            {(s) => (
              <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
                <Metric label="Audit findings (unique)" value={(s.findings - s.duplicates).toLocaleString("en-US")} scope={`${s.findings.toLocaleString("en-US")} including duplicates`} />
                <Metric label="Audit reports" value={s.reports.toLocaleString("en-US")} />
                <Metric label="Real exploits" value={s.exploits.toLocaleString("en-US")} scope={s.exploits_with_poc !== undefined ? `${s.exploits_with_poc} with a PoC` : undefined} />
                <Metric label="Checklist items" value={s.checklist.toLocaleString("en-US")} />
              </div>
            )}
          </Loadable>
          <div className="mt-3">
            <KbRefresh onDone={stats.reload} />
          </div>
          <div className="mt-3">
            <KbResultsImport onDone={stats.reload} />
          </div>
        </section>

        <section>
          <SectionTitle title="Search" hint="Full-text search over findings, exploits and checklist items" />
          <form onSubmit={submit} role="search" className="space-y-3 rounded-lg border border-line bg-surface p-3">
            <div className="flex flex-col gap-2 sm:flex-row">
              <label htmlFor="kb-q" className="sr-only">Search query</label>
              <input
                id="kb-q"
                type="search"
                className={`${FIELD} min-w-0 flex-1`}
                placeholder="e.g. first depositor donation share price"
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
              />
              <label htmlFor="kb-sev" className="sr-only">Severity</label>
              <select id="kb-sev" className={FIELD} value={draftSeverity} onChange={(e) => setDraftSeverity(e.target.value)}>
                <option value="">Any severity</option>
                {["critical", "high", "medium", "low"].map((s) => (
                  <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>
                ))}
              </select>
              <Button type="submit" size="sm" className="h-9">Search</Button>
            </div>
            <fieldset className="flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
              <legend className="sr-only">Kinds</legend>
              {KINDS.map((k) => (
                <label key={k.value} className="inline-flex items-center gap-2 text-muted">
                  <input
                    type="checkbox"
                    className="h-3.5 w-3.5 accent-[var(--accent)]"
                    checked={draftKinds.includes(k.value)}
                    onChange={(e) =>
                      setDraftKinds(e.target.checked ? [...draftKinds, k.value] : draftKinds.filter((x) => x !== k.value))
                    }
                  />
                  {k.label}
                </label>
              ))}
              <span className="text-xs text-faint">Severity applies to audit findings; exploits and checklist items have none.</span>
            </fieldset>
          </form>
          {searchPath && (
            <div className="mt-3" aria-live="polite">
              <Loadable state={hits} skeleton={<SkeletonRows rows={6} />} errorTitle="Search failed">
                {(list) =>
                  list.length === 0 ? (
                    <EmptyState title="No matches">Try fewer or different words.</EmptyState>
                  ) : (
                    <>
                      <p className="num mb-2 text-xs text-muted">{list.length} results{list.length === 50 ? " (first 50)" : ""}</p>
                      <ul className="divide-y divide-line rounded-lg border border-line bg-surface">
                        {list.map((h, i) => (
                          <li key={(h.uid ?? h.title) + i} className="px-4 py-3">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Badge tone="muted">{h.kind}</Badge>
                              {h.severity && <SeverityBadge severity={h.severity} />}
                              {h.payout != null && <Badge tone="accent-soft">${h.payout.toLocaleString("en-US", { maximumFractionDigits: 0 })} payout</Badge>}
                              <span className="text-xs text-faint">{[h.firm, h.protocol, h.report_date].filter(Boolean).join(" · ")}</span>
                            </div>
                            {h.uid ? (
                              <Link href={kbItemHref(h.uid)} className="mt-1 block text-sm font-medium break-words hover:text-accent-text">
                                {h.title}
                              </Link>
                            ) : (
                              <p className="mt-1 text-sm font-medium break-words">{h.title}</p>
                            )}
                            {h.snippet && <Snippet text={h.snippet} />}
                            <div className="mt-1 flex flex-wrap items-center gap-x-3 text-xs">
                              {h.uid && <span className="font-mono break-all text-faint">{h.uid}</span>}
                              {h.url && (
                                <a className="inline-flex items-center gap-1 text-accent-text hover:underline" href={h.url} target="_blank" rel="noreferrer">
                                  source <IconExternal size={11} />
                                </a>
                              )}
                            </div>
                          </li>
                        ))}
                      </ul>
                    </>
                  )
                }
              </Loadable>
            </div>
          )}
        </section>

        <section>
          <SectionTitle
            title="Vulnerability families"
            hint={families.data ? `${withCards.length} of ${visible.length} with heuristic cards` : undefined}
          />
          <Loadable state={families} skeleton={<SkeletonTiles count={8} />} errorTitle="Could not load families">
            {() => (
              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
                {[...withCards, ...pending].map((f) => (
                  <Link
                    key={f.id}
                    href={`/knowledge/${f.id}`}
                    className="group flex min-w-0 flex-col rounded-lg border border-line bg-surface p-4 transition-colors hover:border-line-strong"
                  >
                    <div className="flex items-start justify-between gap-3">
                      <span className="text-sm font-medium group-hover:text-accent-text">{f.name}</span>
                      {f.has_cards ? <Badge tone="neutral"><span className="num">{f.variants}</span> variants</Badge> : <Badge tone="muted">no cards yet</Badge>}
                    </div>
                    <p className="mt-1.5 line-clamp-2 text-sm text-muted">{f.scope}</p>
                    <p className="mt-auto pt-3 font-mono text-xs text-faint">{f.id}</p>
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
