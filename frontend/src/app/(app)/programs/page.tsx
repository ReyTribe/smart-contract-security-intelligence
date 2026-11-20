"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { AppBody, AppHeader } from "@/components/app-page";
import { Badge } from "@/components/badge";
import { PLATFORMS, ProgramStatusBadge } from "@/components/bounty";
import { Discover } from "@/components/discover";
import { LeadsPanel } from "@/components/leads";
import { Button } from "@/components/button";
import { IconPlus, IconX } from "@/components/icons";
import { EmptyState, ErrorState, Loadable, SkeletonRows } from "@/components/states";
import { api, type Program } from "@/lib/api";
import { formatDateTime, plural } from "@/lib/format";
import { useApi } from "@/lib/use-api";
import { apiErrorMessage } from "@/lib/use-job";

const CHAINS = ["mainnet", "optimism", "arbitrum", "base", "polygon", "bsc", "avalanche", "gnosis", "celo"];
const INPUT = "mt-1.5 block w-full rounded-md border border-field bg-bg px-3 py-2 text-sm placeholder:text-faint focus-visible:border-accent";
const LABEL = "block text-sm font-medium";

export default function ProgramsPage() {
  const programs = useApi<Program[]>("/api/programs");
  const [creating, setCreating] = useState(false);
  return (
    <>
      <AppHeader
        title="Programs"
        description="Bug-bounty and audit programs you are authorized to test: their scope, the audits of each in-scope asset, and the reports you submit from audit findings."
        actions={
          !creating && (
            <Button size="sm" onClick={() => setCreating(true)}>
              <IconPlus size={14} /> New program
            </Button>
          )
        }
      />
      <AppBody className="space-y-6">
        {creating && <NewProgram onCancel={() => setCreating(false)} />}
        <Discover />
        <LeadsPanel />
        <h2 className="text-sm font-semibold">Your programs</h2>
        <Loadable state={programs} skeleton={<SkeletonRows rows={4} />} errorTitle="Could not load programs">
          {(list) =>
            list.length === 0 ? (
              !creating && (
                <EmptyState title="No programs yet" action={<Button size="sm" onClick={() => setCreating(true)}>Add a program</Button>}>
                  Add a public bug bounty or a program you have written permission to test, then audit its in-scope contracts.
                </EmptyState>
              )
            ) : (
              <ul className="grid gap-3 md:grid-cols-2">
                {list.map((p) => {
                  const submitted = Object.entries(p.submission_counts).filter(([s]) => s !== "draft" && s !== "withdrawn").reduce((n, [, c]) => n + (c ?? 0), 0);
                  return (
                    <li key={p.id}>
                      <Link href={`/programs/${p.id}`} className="block rounded-lg border border-line bg-surface p-4 transition-colors hover:border-line-strong">
                        <div className="flex items-start justify-between gap-3">
                          <div className="min-w-0">
                            <p className="truncate font-medium">{p.name}</p>
                            <p className="mt-0.5 text-xs text-faint">{p.platform} · added {formatDateTime(p.created_at)}</p>
                          </div>
                          <ProgramStatusBadge status={p.status} />
                        </div>
                        <div className="mt-3 flex flex-wrap gap-1.5 text-xs">
                          <Badge tone="muted">{plural(p.assets.length, "asset")} in scope</Badge>
                          <Badge tone="muted">{plural(p.assets.reduce((n, a) => n + a.runs.length, 0), "audit")}</Badge>
                          {p.submission_counts.draft ? <Badge tone="muted">{plural(p.submission_counts.draft, "draft")}</Badge> : null}
                          {submitted > 0 && <Badge tone="accent-soft">{submitted} submitted</Badge>}
                          {p.submission_counts.accepted || p.submission_counts.paid ? (
                            <Badge tone="ok">{(p.submission_counts.accepted ?? 0) + (p.submission_counts.paid ?? 0)} accepted</Badge>
                          ) : null}
                        </div>
                      </Link>
                    </li>
                  );
                })}
              </ul>
            )
          }
        </Loadable>
      </AppBody>
    </>
  );
}

type AssetDraft = { kind: "address" | "github"; value: string; chain: string };

function NewProgram({ onCancel }: { onCancel: () => void }) {
  const router = useRouter();
  const [name, setName] = useState("");
  const [platform, setPlatform] = useState("immunefi");
  const [url, setUrl] = useState("");
  const [rewards, setRewards] = useState("");
  const [outOfScope, setOutOfScope] = useState("");
  const [note, setNote] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [assets, setAssets] = useState<AssetDraft[]>([{ kind: "address", value: "", chain: "mainnet" }]);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const program = await api<Program>("/api/programs", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name, platform, url, rewards, authorized, authorization_note: note,
          out_of_scope: outOfScope.split("\n").map((l) => l.trim()).filter(Boolean),
          assets: assets.filter((a) => a.value.trim()).map((a) => ({ kind: a.kind, value: a.value.trim(), chain: a.kind === "address" ? a.chain : null })),
        }),
      });
      router.push(`/programs/${program.id}`);
    } catch (err) {
      setError(apiErrorMessage(err as Error));
      setSaving(false);
    }
  }

  const setAsset = (i: number, patch: Partial<AssetDraft>) => setAssets((list) => list.map((a, j) => (j === i ? { ...a, ...patch } : a)));

  return (
    <form onSubmit={submit} className="rounded-lg border border-line bg-surface">
      <div className="flex items-center justify-between border-b border-line px-5 py-3">
        <h2 className="text-sm font-semibold">New program</h2>
        <button type="button" onClick={onCancel} aria-label="Cancel" className="rounded p-1 text-muted hover:bg-raised hover:text-fg"><IconX /></button>
      </div>
      <div className="grid gap-5 p-5 md:grid-cols-2">
        <div>
          <label htmlFor="p-name" className={LABEL}>Name</label>
          <input id="p-name" className={INPUT} value={name} onChange={(e) => setName(e.target.value)} placeholder="Protocol X bug bounty" required maxLength={120} />
        </div>
        <div className="grid grid-cols-[10rem_minmax(0,1fr)] gap-3">
          <div>
            <label htmlFor="p-platform" className={LABEL}>Platform</label>
            <select id="p-platform" className={INPUT} value={platform} onChange={(e) => setPlatform(e.target.value)}>
              {PLATFORMS.map((p) => <option key={p}>{p}</option>)}
            </select>
          </div>
          <div>
            <label htmlFor="p-url" className={LABEL}>Program page</label>
            <input id="p-url" className={INPUT} value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://…" type="url" />
          </div>
        </div>

        <fieldset className="md:col-span-2">
          <legend className={LABEL}>In-scope assets</legend>
          <ul className="mt-1.5 space-y-2">
            {assets.map((a, i) => (
              <li key={i} className="grid grid-cols-[7rem_minmax(0,1fr)_8rem_auto] gap-2">
                <select aria-label="Asset kind" className={`${INPUT} mt-0`} value={a.kind} onChange={(e) => setAsset(i, { kind: e.target.value as AssetDraft["kind"] })}>
                  <option value="address">address</option>
                  <option value="github">GitHub</option>
                </select>
                <input aria-label="Asset" className={`${INPUT} mt-0 font-mono`} value={a.value} onChange={(e) => setAsset(i, { value: e.target.value })}
                  placeholder={a.kind === "address" ? "0x…" : "https://github.com/owner/repo"} spellCheck={false} />
                <select aria-label="Chain" className={`${INPUT} mt-0`} value={a.chain} onChange={(e) => setAsset(i, { chain: e.target.value })} disabled={a.kind !== "address"}>
                  {CHAINS.map((c) => <option key={c}>{c}</option>)}
                </select>
                <button type="button" aria-label="Remove asset" onClick={() => setAssets((list) => list.filter((_, j) => j !== i))}
                  className="rounded px-2 text-muted hover:bg-raised hover:text-fg"><IconX size={14} /></button>
              </li>
            ))}
          </ul>
          <button type="button" onClick={() => setAssets((list) => [...list, { kind: "address", value: "", chain: "mainnet" }])}
            className="mt-2 text-xs text-accent-text hover:underline">+ Add asset</button>
        </fieldset>

        <div>
          <label htmlFor="p-oos" className={LABEL}>Out of scope <span className="font-normal text-faint">(one rule per line)</span></label>
          <textarea id="p-oos" rows={3} className={INPUT} value={outOfScope} onChange={(e) => setOutOfScope(e.target.value)} placeholder="Front-running, griefing without profit, …" />
        </div>
        <div>
          <label htmlFor="p-rewards" className={LABEL}>Rewards <span className="font-normal text-faint">(optional)</span></label>
          <textarea id="p-rewards" rows={3} className={INPUT} value={rewards} onChange={(e) => setRewards(e.target.value)} placeholder="Critical: up to $…" />
        </div>

        <div className="rounded-md border border-line-strong bg-bg p-4 md:col-span-2">
          <label htmlFor="p-note" className={LABEL}>Authorization</label>
          <input id="p-note" className={INPUT} value={note} onChange={(e) => setNote(e.target.value)} required maxLength={500}
            placeholder="Public bounty, rules read on …  /  written permission from …" />
          <label className="mt-3 flex items-start gap-2.5 text-sm">
            <input type="checkbox" className="mt-0.5 h-4 w-4 accent-[var(--accent)]" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
            <span>I am authorized to test these assets under the program&apos;s rules. Testing runs locally on fetched code and forks; nothing is sent to the deployed contracts.</span>
          </label>
        </div>
      </div>
      {error && <div className="px-5 pb-4"><ErrorState title="Program not saved" error={error} /></div>}
      <div className="flex gap-2 border-t border-line px-5 py-3">
        <Button type="submit" size="sm" disabled={!authorized || !name.trim() || !note.trim() || saving}>{saving ? "Saving…" : "Create program"}</Button>
        <Button type="button" size="sm" variant="ghost" onClick={onCancel}>Cancel</Button>
      </div>
    </form>
  );
}
