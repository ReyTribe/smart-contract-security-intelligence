"use client";

import Link from "next/link";
import { useParams, usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { AppBody, AppHeader, SectionTitle } from "@/components/app-page";
import { Badge, SeverityBadge, StatusBadge } from "@/components/badge";
import { NEXT_STATUS, ProgramStatusBadge, SubmissionStatusBadge } from "@/components/bounty";
import { Button, buttonClass } from "@/components/button";
import { IconExternal, IconX } from "@/components/icons";
import { Markdown } from "@/components/markdown";
import { ScopeImport, ScopeTarget } from "@/components/program-scope";
import { EmptyState, ErrorState, Skeleton, SkeletonRows } from "@/components/states";
import { API_BASE, api, type Program, type ProgramAsset, type Run, type Submission, type SubmissionCheck } from "@/lib/api";
import { downloadFile, formatDateTime, plural } from "@/lib/format";
import { useApi } from "@/lib/use-api";
import { apiErrorMessage } from "@/lib/use-job";

const INPUT = "block w-full rounded-md border border-field bg-bg px-3 py-2 text-sm placeholder:text-faint focus-visible:border-accent";

export default function Page() {
  return (
    <Suspense fallback={<AppBody><SkeletonRows rows={8} /></AppBody>}>
      <ProgramPage />
    </Suspense>
  );
}

function ProgramPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const pathname = usePathname();
  const search = useSearchParams();
  const selected = search.get("sub");
  const program = useApi<Program>(`/api/programs/${encodeURIComponent(id)}`);
  const [error, setError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);

  async function remove() {
    setError(null);
    try {
      await api(`/api/programs/${id}`, { method: "DELETE" });
      router.push("/programs");
    } catch (e) {
      setError(apiErrorMessage(e as Error));
    }
  }

  async function patch(body: object) {
    setError(null);
    try {
      await api(`/api/programs/${id}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      program.reload();
    } catch (e) {
      setError(apiErrorMessage(e as Error));
    }
  }

  const p = program.data;
  if (!p)
    return (
      <>
      <AppHeader title={program.error?.startsWith("404") ? "Program not found" : "Program"} />
      <AppBody>
        {program.error ? (
          program.error.startsWith("404") ? (
            <EmptyState title="No program with this id" action={<Link href="/programs" className="text-sm text-accent-text hover:underline">All programs</Link>} />
          ) : (
            <ErrorState title="Could not load the program" error={program.error} onRetry={program.reload} />
          )
        ) : (
          <div className="space-y-4"><Skeleton className="h-24" /><SkeletonRows rows={6} /></div>
        )}
      </AppBody>
      </>
    );

  const sub = p.submissions.find((s) => s.id === selected) ?? null;
  const select = (sid: string | null) => router.replace(sid ? `${pathname}?sub=${sid}` : pathname, { scroll: false });

  return (
    <>
      <AppHeader
        meta={<><ProgramStatusBadge status={p.status} /><Badge tone="muted">{p.platform}</Badge></>}
        title={p.name}
        description={<span className="text-xs">Authorization: {p.authorization_note}</span>}
        actions={
          <>
            {p.url && (
              <a href={p.url} target="_blank" rel="noreferrer" className={buttonClass("secondary", "sm")}>
                Program page <IconExternal size={12} />
              </a>
            )}
            {p.status === "active" ? (
              <>
                <Button size="sm" variant="secondary" onClick={() => patch({ status: "paused" })}>Pause</Button>
                <Button size="sm" variant="ghost" onClick={() => patch({ status: "closed" })}>Close</Button>
              </>
            ) : (
              <Button size="sm" variant="secondary" onClick={() => patch({ status: "active" })}>Reopen</Button>
            )}
            {confirmDelete ? (
              <>
                <Button size="sm" variant="secondary" className="text-critical-fg" onClick={remove}>Delete program and its submissions</Button>
                <Button size="sm" variant="ghost" onClick={() => setConfirmDelete(false)}>Keep</Button>
              </>
            ) : (
              <Button size="sm" variant="ghost" onClick={() => setConfirmDelete(true)}>Delete</Button>
            )}
          </>
        }
      />
      <AppBody className="space-y-8">
        {error && <ErrorState title="Action failed" error={error} />}
        <div className="grid gap-8 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
          <Scope program={p} onChange={program.reload} />
          <section className="space-y-6">
            <div>
              <SectionTitle title="Out of scope" />
              {p.out_of_scope.length ? (
                <ul className="list-disc space-y-1 rounded-lg border border-line bg-surface p-4 pl-8 text-sm">
                  {p.out_of_scope.map((r, i) => <li key={i}>{r}</li>)}
                </ul>
              ) : (
                <p className="rounded-lg border border-line bg-surface p-4 text-sm text-muted">No rules recorded. Check the program page before submitting.</p>
              )}
            </div>
            {(p.impacts?.length || p.poc_required != null || p.primacy) ? (
              <div>
                <SectionTitle title="Impacts in scope" hint={[p.poc_required != null && (p.poc_required ? "PoC required" : "PoC not required"), p.primacy && `Primacy of ${p.primacy}`].filter(Boolean).join(" · ")} />
                {p.impacts?.length ? (
                  <ul className="space-y-1 rounded-lg border border-line bg-surface p-4 text-sm">
                    {p.impacts.map((i) => (
                      <li key={i.impact} className="flex items-start gap-2"><Badge tone="muted">{i.severity ?? "?"}</Badge><span>{i.impact}</span></li>
                    ))}
                  </ul>
                ) : (
                  <p className="rounded-lg border border-line bg-surface p-4 text-sm text-muted">No impacts recorded.</p>
                )}
              </div>
            ) : null}
            {p.rewards && (
              <div>
                <SectionTitle title="Rewards" />
                <p className="rounded-lg border border-line bg-surface p-4 text-sm whitespace-pre-wrap">{p.rewards}</p>
              </div>
            )}
          </section>
        </div>

        <section>
          <SectionTitle
            title="Submissions"
            hint="Drafted from audit findings (open a finding and choose Submit to a program). Platforms have no API: export the write-up and record the report link here."
          />
          {p.submissions.length === 0 ? (
            <EmptyState title="No submissions yet">Audit an in-scope asset, open a reported finding, and draft a submission from it.</EmptyState>
          ) : (
            <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)]">
              <ul className="divide-y divide-line self-start rounded-lg border border-line bg-surface">
                {[...p.submissions].reverse().map((s) => (
                  <li key={s.id}>
                    <button
                      type="button"
                      onClick={() => select(s.id)}
                      aria-current={s.id === selected ? "true" : undefined}
                      className={`w-full px-4 py-3 text-left transition-colors ${s.id === selected ? "bg-raised" : "hover:bg-raised/60"}`}
                    >
                      <div className="flex flex-wrap items-center gap-1.5">
                        <SubmissionStatusBadge status={s.status} />
                        <SeverityBadge severity={s.severity} />
                        {s.platform_ref && <span className="font-mono text-xs text-faint">{s.platform_ref}</span>}
                      </div>
                      <p className="mt-1 line-clamp-2 text-sm">{s.title}</p>
                      <p className="mt-0.5 font-mono text-[0.6875rem] text-faint">{s.finding_id} · {s.snapshot.run_label ?? s.run_id}</p>
                    </button>
                  </li>
                ))}
              </ul>
              {sub ? (
                <SubmissionPanel key={sub.id + sub.history.length} program={p} submission={sub} onChange={program.reload} onClose={() => select(null)} />
              ) : (
                <p className="self-start rounded-lg border border-dashed border-line-strong p-6 text-center text-sm text-muted">Select a submission to review, export or update it.</p>
              )}
            </div>
          )}
        </section>
      </AppBody>
    </>
  );
}

function Scope({ program, onChange }: { program: Program; onChange: () => void }) {
  const [adding, setAdding] = useState(false);
  const [importing, setImporting] = useState(false);
  const [kind, setKind] = useState<"address" | "github">("address");
  const [value, setValue] = useState("");
  const [chain, setChain] = useState("mainnet");
  const [error, setError] = useState<string | null>(null);

  async function add() {
    setError(null);
    try {
      await api(`/api/programs/${program.id}/assets`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ kind, value: value.trim(), chain: kind === "address" ? chain : null }),
      });
      setValue("");
      setAdding(false);
      onChange();
    } catch (e) {
      setError(apiErrorMessage(e as Error));
    }
  }

  async function remove(asset: ProgramAsset) {
    if (!window.confirm(`Remove ${asset.value} from this program's scope?`)) return;
    try {
      await api(`/api/programs/${program.id}/assets/${asset.id}`, { method: "DELETE" });
      onChange();
    } catch (e) {
      setError(apiErrorMessage(e as Error));
    }
  }

  return (
    <section>
      <SectionTitle
        title="In-scope assets"
        hint="Audit an asset to fetch its code and run the full pipeline; the run is linked here"
        actions={
          <span className="flex gap-3">
            {!importing && <button type="button" className="text-xs text-accent-text hover:underline" onClick={() => setImporting(true)}>Import scope</button>}
            {!adding && <button type="button" className="text-xs text-accent-text hover:underline" onClick={() => setAdding(true)}>+ Add asset</button>}
          </span>
        }
      />
      {importing && (
        <div className="mb-3">
          <ScopeImport program={program} onCancel={() => setImporting(false)} onDone={() => { setImporting(false); onChange(); }} />
        </div>
      )}
      <div className="mb-3 flex flex-wrap"><ScopeTarget key={program.assets.length} program={program} /></div>
      {adding && (
        <div className="mb-3 space-y-2 rounded-lg border border-line bg-surface p-3">
          <div className="grid grid-cols-[7rem_minmax(0,1fr)] gap-2 sm:grid-cols-[7rem_minmax(0,1fr)_8rem]">
            <select aria-label="Asset kind" className={INPUT} value={kind} onChange={(e) => setKind(e.target.value as "address" | "github")}>
              <option value="address">address</option>
              <option value="github">GitHub</option>
            </select>
            <input aria-label="Asset" className={`${INPUT} font-mono`} value={value} onChange={(e) => setValue(e.target.value)} placeholder={kind === "address" ? "0x…" : "https://github.com/owner/repo"} spellCheck={false} />
            {kind === "address" && (
              <select aria-label="Chain" className={INPUT} value={chain} onChange={(e) => setChain(e.target.value)}>
                {["mainnet", "optimism", "arbitrum", "base", "polygon", "bsc", "avalanche", "gnosis", "celo"].map((c) => <option key={c}>{c}</option>)}
              </select>
            )}
          </div>
          <div className="flex gap-2">
            <Button size="sm" onClick={add} disabled={!value.trim()}>Add</Button>
            <Button size="sm" variant="ghost" onClick={() => setAdding(false)}>Cancel</Button>
          </div>
          {error && <p className="text-xs text-critical-fg">{error}</p>}
        </div>
      )}
      {program.assets.length === 0 ? (
        <EmptyState title="No assets in scope">Add the contract addresses or repositories the program lists as in scope.</EmptyState>
      ) : (
        <ul className="space-y-3">
          {program.assets.map((a) => (
            <li key={a.id} className="rounded-lg border border-line bg-surface p-4">
              <div className="flex flex-wrap items-start gap-2">
                <Badge tone="muted">{a.kind}</Badge>
                {a.chain && <Badge tone="muted">{a.chain}</Badge>}
                <span className="min-w-0 flex-1 font-mono text-xs break-all">{a.value}</span>
                <Link
                  href={`/audit/new?${new URLSearchParams({ program: program.id, asset: a.id, source: a.kind === "address" ? "chain" : "github", value: a.value, ...(a.chain ? { chain: a.chain } : {}) })}`}
                  className={buttonClass("primary", "sm", program.status !== "active" ? "pointer-events-none opacity-50" : "")}
                  aria-disabled={program.status !== "active"}
                >
                  Audit
                </Link>
                <button type="button" aria-label={`Remove ${a.value}`} onClick={() => remove(a)} className="rounded p-1.5 text-muted hover:bg-raised hover:text-fg"><IconX size={14} /></button>
              </div>
              {a.run_details && a.run_details.length > 0 ? (
                <ul className="mt-3 space-y-1.5 border-t border-line pt-3">
                  {a.run_details.map((r: Run) => (
                    <li key={r.id} className="flex flex-wrap items-center gap-2 text-xs">
                      <StatusBadge status={r.status === "done" ? "complete" : r.status} />
                      <Link href={`/audits/${encodeURIComponent(r.id)}`} className="font-mono hover:text-accent-text">{r.id}</Link>
                      <span className="text-faint">
                        {plural((r.tiers.confirmed ?? 0) + (r.tiers.likely ?? 0), "reported finding")}
                        {r.tiers.confirmed ? `, ${r.tiers.confirmed} confirmed` : ""}
                      </span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-2 text-xs text-faint">Not audited yet.</p>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function SubmissionPanel({ program, submission, onChange, onClose }: { program: Program; submission: Submission; onChange: () => void; onClose: () => void }) {
  const [note, setNote] = useState("");
  const [platformRef, setPlatformRef] = useState(submission.platform_ref);
  const [reward, setReward] = useState(submission.reward);
  const [title, setTitle] = useState(submission.title);
  const [severity, setSeverity] = useState(submission.severity);
  const [impact, setImpact] = useState(submission.impact ?? "");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [markdown, setMarkdown] = useState<string | null>(null);
  const draft = submission.status === "draft";
  const reportUrl = `/api/programs/${program.id}/submissions/${submission.id}/report.md`;
  const check = useApi<SubmissionCheck>(
    `/api/programs/${program.id}/submissions/${submission.id}/check?v=${submission.severity}-${encodeURIComponent(submission.impact ?? "")}-${submission.status}`,
  );
  const impacts = check.data?.impacts ?? {};

  useEffect(() => {
    let cancelled = false;
    fetch(`${API_BASE}${reportUrl}`, { cache: "no-store" })
      .then((r) => (r.ok ? r.text() : Promise.reject(new Error(`${r.status}`))))
      .then((t) => !cancelled && setMarkdown(t))
      .catch(() => !cancelled && setMarkdown(""));
    return () => {
      cancelled = true;
    };
  }, [reportUrl, submission.title, submission.severity, submission.impact]);

  async function send(body: Record<string, unknown>) {
    setBusy(true);
    setError(null);
    try {
      await api(`/api/programs/${program.id}/submissions/${submission.id}`, {
        method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
      });
      setNote("");
      onChange();
    } catch (e) {
      setError(apiErrorMessage(e as Error));
    } finally {
      setBusy(false);
    }
  }

  const details = { platform_ref: platformRef, reward, ...(draft ? { title, severity, impact } : {}) };
  const dirty =
    platformRef !== submission.platform_ref ||
    reward !== submission.reward ||
    (draft && (title !== submission.title || severity !== submission.severity || impact !== (submission.impact ?? "")));

  return (
    <section className="min-w-0 space-y-4 rounded-lg border border-line bg-surface p-4" aria-label="Submission">
      <div className="flex items-start gap-2">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <SubmissionStatusBadge status={submission.status} />
            <Link href={`/findings/${encodeURIComponent(submission.run_id)}/${encodeURIComponent(submission.finding_id)}`} className="font-mono text-xs text-accent-text hover:underline">
              {submission.finding_id}
            </Link>
          </div>
          <p className="mt-1 text-xs text-faint">Drafted {formatDateTime(submission.created_at)} from {submission.snapshot.run_label ?? submission.run_id}</p>
        </div>
        <button type="button" aria-label="Close" onClick={onClose} className="rounded p-1 text-muted hover:bg-raised hover:text-fg"><IconX size={14} /></button>
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        {draft && (
          <>
            <label className="text-xs text-faint sm:col-span-2">Title
              <input className={`${INPUT} mt-1`} value={title} onChange={(e) => setTitle(e.target.value)} maxLength={300} />
            </label>
            <label className="text-xs text-faint">Severity
              <select className={`${INPUT} mt-1`} value={severity} onChange={(e) => setSeverity(e.target.value)}>
                {["critical", "high", "medium", "low", "info"].map((s) => <option key={s}>{s}</option>)}
              </select>
            </label>
            {Object.keys(impacts).length > 0 && (
              <label className="text-xs text-faint sm:col-span-2">Impact ({check.data?.scale})
                <select className={`${INPUT} mt-1`} value={impact} onChange={(e) => setImpact(e.target.value)}>
                  <option value="">Choose the impact the PoC demonstrates…</option>
                  {Object.entries(impacts).map(([level, list]) => (
                    <optgroup key={level} label={level}>
                      {list.map((i) => <option key={i} value={i}>{i}</option>)}
                    </optgroup>
                  ))}
                </select>
              </label>
            )}
          </>
        )}
        <label className="text-xs text-faint">Platform report id or link
          <input className={`${INPUT} mt-1 font-mono`} value={platformRef} onChange={(e) => setPlatformRef(e.target.value)} placeholder="e.g. #12345" />
        </label>
        <label className="text-xs text-faint">Reward
          <input className={`${INPUT} mt-1`} value={reward} onChange={(e) => setReward(e.target.value)} placeholder="e.g. $5,000" />
        </label>
      </div>
      {dirty && <Button size="sm" variant="secondary" onClick={() => send(details)} disabled={busy}>Save details</Button>}

      {check.data && (
        <div className="space-y-2 border-t border-line pt-4 text-xs">
          {check.data.blockers.length > 0 ? (
            <div role="status" className="rounded-md border border-medium/40 bg-medium/10 px-3 py-2">
              <p className="font-medium text-medium-fg">Before you submit to {check.data.platform}</p>
              <ul className="mt-1 list-disc space-y-0.5 pl-4 text-muted">
                {check.data.blockers.map((b) => <li key={b}>{b}</li>)}
              </ul>
            </div>
          ) : (
            <p role="status" className="text-ok-fg">Meets {check.data.platform}&apos;s known requirements. Read the program&apos;s own rules too.</p>
          )}
          <details>
            <summary className="cursor-pointer text-faint hover:text-fg">{check.data.platform} rules ({check.data.rules.length})</summary>
            <ul className="mt-2 list-disc space-y-1 pl-4 text-muted">
              {check.data.rules.map((r) => <li key={r}>{r}</li>)}
            </ul>
            {check.data.source && (
              <a href={check.data.source} target="_blank" rel="noreferrer" className="mt-2 inline-block text-accent-text hover:underline">Platform rules page</a>
            )}
          </details>
        </div>
      )}

      <div className="space-y-2 border-t border-line pt-4">
        <label htmlFor="sub-note" className="text-xs text-faint">Note for the history (optional)</label>
        <textarea id="sub-note" rows={2} className={INPUT} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Triager response, report link, why it was withdrawn…" />
        <div className="flex flex-wrap gap-2">
          {NEXT_STATUS[submission.status].map((s) => (
            <Button key={s} size="sm" variant={s === "submitted" || s === "accepted" || s === "paid" ? "primary" : "secondary"} onClick={() => send({ status: s, note, ...details })} disabled={busy}>
              Mark {s}
            </Button>
          ))}
          {NEXT_STATUS[submission.status].length === 0 && <span className="text-xs text-faint">Final state.</span>}
          {note.trim() && <Button size="sm" variant="ghost" onClick={() => send({ note })} disabled={busy}>Add note</Button>}
        </div>
        {error && <p className="text-xs text-critical-fg">{error}</p>}
      </div>

      <div className="border-t border-line pt-4">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-medium tracking-wide text-faint uppercase">Write-up</h3>
          <div className="flex gap-2">
            <Button size="sm" variant="secondary" disabled={!markdown} onClick={async () => {
              try { await navigator.clipboard.writeText(markdown ?? ""); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch { setCopied(false); }
            }}>{copied ? "Copied" : "Copy Markdown"}</Button>
            <Button size="sm" variant="secondary" onClick={() => downloadFile(`${API_BASE}${reportUrl}`, `${submission.finding_id}-${submission.id}.md`).catch(() => null)}>Download .md</Button>
          </div>
        </div>
        {markdown === null ? <SkeletonRows rows={4} /> : <div className="max-h-[28rem] overflow-y-auto rounded-md border border-line bg-bg p-4"><Markdown>{markdown}</Markdown></div>}
      </div>

      <div className="border-t border-line pt-4">
        <h3 className="mb-2 text-xs font-medium tracking-wide text-faint uppercase">History</h3>
        <ol className="space-y-2 text-sm">
          {[...submission.history].reverse().map((h, i) => (
            <li key={i} className="flex flex-wrap items-baseline gap-2">
              <SubmissionStatusBadge status={h.status} />
              <span className="text-xs text-faint">{formatDateTime(h.at)}</span>
              {h.note && <span className="w-full text-xs text-muted">{h.note}</span>}
            </li>
          ))}
        </ol>
      </div>
    </section>
  );
}

