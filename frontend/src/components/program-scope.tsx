"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Badge } from "@/components/badge";
import { Button } from "@/components/button";
import { api, waitForJob, type Job, type Program, type ScopeProposal } from "@/lib/api";
import { plural } from "@/lib/format";
import { apiErrorMessage } from "@/lib/use-job";

const INPUT = "block w-full rounded-md border border-field bg-bg px-3 py-2 text-sm placeholder:text-faint focus-visible:border-accent";
const CHAINS = ["mainnet", "optimism", "arbitrum", "base", "polygon", "bsc", "avalanche", "gnosis", "celo"];
const JSON_EXAMPLE = '{"assets": [{"address": "0x…", "chain": "avalanche", "name": "Vault"}], "impacts": ["Protocol insolvency"], "rewards": {"critical": "$100k"}, "out_of_scope": ["…"], "poc_required": true}';

/**
 * Import a program's scope from text the user copied from the program page, or a JSON/CSV file.
 * Nothing is fetched from the platform (Immunefi has no API and forbids scraping); the parsed
 * proposal is shown for review and only saved when the user confirms.
 */
export function ScopeImport({ program, onDone, onCancel }: { program: Program; onDone: () => void; onCancel: () => void }) {
  const [text, setText] = useState("");
  const [filename, setFilename] = useState("");
  const [proposal, setProposal] = useState<ScopeProposal | null>(null);
  const [rewards, setRewards] = useState("");
  const [rules, setRules] = useState<{ rule: string; include: boolean }[]>([]);
  const [impacts, setImpacts] = useState<(ScopeProposal["impacts"][number] & { include: boolean })[]>([]);
  const [poc, setPoc] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function parse() {
    setBusy(true);
    setError(null);
    try {
      const result = await api<ScopeProposal>(`/api/programs/${program.id}/scope/parse`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text, filename }),
      });
      setProposal(result);
      setRewards(result.rewards_text);
      setRules(result.out_of_scope.map((rule) => ({ rule, include: true })));
      setImpacts(result.impacts.map((i) => ({ ...i, include: true })));
      setPoc(result.poc_required);
    } catch (e) {
      setError(apiErrorMessage(e as Error));
    } finally {
      setBusy(false);
    }
  }

  async function readFile(file: File | undefined) {
    if (!file) return;
    if (file.size > 2_000_000) return setError("The file is larger than 2 MB.");
    setFilename(file.name);
    setText(await file.text());
    setProposal(null);
  }

  function setAsset(index: number, change: Partial<ScopeProposal["assets"][number]>) {
    if (!proposal) return;
    const assets = proposal.assets.map((a, i) => (i === index ? { ...a, ...change } : a));
    setProposal({ ...proposal, assets });
  }

  async function save() {
    if (!proposal) return;
    setBusy(true);
    setError(null);
    try {
      await api(`/api/programs/${program.id}/scope/import`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          assets: proposal.assets,
          impacts: impacts.filter((i) => i.include).map(({ severity, impact }) => ({ severity, impact })),
          out_of_scope: rules.filter((r) => r.include).map((r) => r.rule),
          rewards, poc_required: poc, primacy: proposal.primacy,
        }),
      });
      onDone();
    } catch (e) {
      setError(apiErrorMessage(e as Error));
    } finally {
      setBusy(false);
    }
  }

  const chosen = proposal?.assets.filter((a) => a.include) ?? [];
  const missingChain = chosen.some((a) => a.kind === "address" && !CHAINS.includes(a.chain ?? ""));

  return (
    <section aria-label="Import scope" className="space-y-4 rounded-lg border border-line bg-surface p-4">
      <div>
        <h3 className="text-sm font-medium">Import scope</h3>
        <p className="mt-1 text-xs text-muted">
          Copy the program page&apos;s assets, impacts, rewards and out-of-scope sections and paste them here, or load a JSON/CSV
          file. Nothing is fetched from the platform. You review everything before it is saved.
        </p>
      </div>
      {!proposal ? (
        <>
          <textarea aria-label="Program scope text" rows={10} className={`${INPUT} font-mono text-xs`} value={text}
            onChange={(e) => { setText(e.target.value); setFilename(""); }}
            placeholder={"Assets in scope\nhttps://snowtrace.io/address/0x…  Smart Contract - Vault\n\nImpacts in scope\nCritical\nDirect theft of any user funds…\n\nOut of scope\n…"} spellCheck={false} />
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" onClick={parse} disabled={busy || !text.trim()}>{busy ? "Reading…" : "Parse"}</Button>
            <label className="cursor-pointer text-xs text-accent-text hover:underline">
              Load JSON or CSV file
              <input type="file" accept=".json,.csv,.txt,application/json,text/csv" className="sr-only" onChange={(e) => readFile(e.target.files?.[0])} />
            </label>
            {filename && <span className="font-mono text-xs text-faint">{filename}</span>}
            <Button size="sm" variant="ghost" onClick={onCancel}>Cancel</Button>
          </div>
          <details className="text-xs text-faint">
            <summary className="cursor-pointer hover:text-fg">File formats</summary>
            <p className="mt-1">CSV with a header row: <span className="font-mono">name,address,chain,type</span>. JSON:</p>
            <pre className="mt-1 overflow-x-auto rounded border border-line bg-bg p-2 font-mono">{JSON_EXAMPLE}</pre>
          </details>
        </>
      ) : (
        <div className="space-y-4">
          {proposal.warnings.length > 0 && (
            <ul role="status" className="list-disc space-y-0.5 rounded-md border border-medium/40 bg-medium/10 py-2 pr-3 pl-7 text-xs text-muted">
              {proposal.warnings.map((w) => <li key={w}>{w}</li>)}
            </ul>
          )}
          <div>
            <h4 className="mb-1 text-xs font-medium tracking-wide text-faint uppercase">Assets ({chosen.length} of {proposal.assets.length} selected)</h4>
            <ul className="divide-y divide-line rounded-md border border-line">
              {proposal.assets.map((a, i) => (
                <li key={`${a.kind}-${a.value}-${i}`} className="flex flex-wrap items-center gap-2 px-3 py-2 text-xs">
                  <input type="checkbox" aria-label={`Include ${a.value}`} checked={a.include} onChange={(e) => setAsset(i, { include: e.target.checked })} />
                  <Badge tone="muted">{a.kind}</Badge>
                  <span className="min-w-0 flex-1 font-mono break-all">{a.value}</span>
                  {a.kind === "address" && (
                    <select aria-label={`Chain of ${a.value}`} className="rounded border border-field bg-bg px-1.5 py-1 text-xs" value={a.chain ?? ""}
                      onChange={(e) => setAsset(i, { chain: e.target.value || null, problem: undefined })}>
                      <option value="">chain?</option>
                      {CHAINS.map((c) => <option key={c}>{c}</option>)}
                    </select>
                  )}
                  <input aria-label={`Name of ${a.value}`} className="w-36 rounded border border-field bg-bg px-1.5 py-1 text-xs" value={a.label}
                    onChange={(e) => setAsset(i, { label: e.target.value })} placeholder="name" />
                  <span className="text-faint">{a.type}</span>
                  {a.problem && <span className="w-full text-medium-fg">{a.problem}</span>}
                </li>
              ))}
            </ul>
          </div>
          {impacts.length > 0 && (
            <div>
              <h4 className="mb-1 text-xs font-medium tracking-wide text-faint uppercase">Impacts in scope</h4>
              <ul className="space-y-1 text-xs">
                {impacts.map((i, n) => (
                  <li key={i.impact} className="flex items-start gap-2">
                    <input type="checkbox" aria-label={`Include impact ${i.impact}`} checked={i.include}
                      onChange={(e) => setImpacts(impacts.map((x, m) => (m === n ? { ...x, include: e.target.checked } : x)))} />
                    <Badge tone="muted">{i.severity ?? "?"}</Badge>
                    <span className={i.known ? "" : "text-medium-fg"} title={i.known ? "Immunefi v2.3 impact" : "not on the Immunefi v2.3 list"}>{i.impact}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          <label className="block text-xs text-faint">Rewards
            <textarea rows={3} className={`${INPUT} mt-1`} value={rewards} onChange={(e) => setRewards(e.target.value)} placeholder="Not found in the text" />
          </label>
          {rules.length > 0 && (
            <div>
              <h4 className="mb-1 text-xs font-medium tracking-wide text-faint uppercase">Out of scope (added to the program&apos;s rules)</h4>
              <ul className="space-y-1 text-xs">
                {rules.map((r, n) => (
                  <li key={r.rule} className="flex items-start gap-2">
                    <input type="checkbox" aria-label={`Include rule ${r.rule}`} checked={r.include}
                      onChange={(e) => setRules(rules.map((x, m) => (m === n ? { ...x, include: e.target.checked } : x)))} />
                    <span>{r.rule}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <label className="flex items-center gap-1.5">PoC required
              <select className="rounded border border-field bg-bg px-1.5 py-1" value={poc === null ? "" : String(poc)}
                onChange={(e) => setPoc(e.target.value === "" ? null : e.target.value === "true")}>
                <option value="">not stated</option>
                <option value="true">yes</option>
                <option value="false">no</option>
              </select>
            </label>
            {proposal.primacy && <Badge tone="muted">Primacy of {proposal.primacy}</Badge>}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" onClick={save} disabled={busy || missingChain}>Save {plural(chosen.length, "asset")} and rules</Button>
            <Button size="sm" variant="secondary" onClick={() => setProposal(null)} disabled={busy}>Back to the text</Button>
            <Button size="sm" variant="ghost" onClick={onCancel} disabled={busy}>Cancel</Button>
          </div>
          {missingChain && <p className="text-xs text-medium-fg">Choose a chain for every selected address, or untick it.</p>}
        </div>
      )}
      {error && <p className="text-xs text-critical-fg">{error}</p>}
    </section>
  );
}

/**
 * Fetch several in-scope addresses as one target: one fork harness with a constant and an interface per
 * contract (verified or decompiled), so a PoC can span them. Runs recon, then opens the target to review
 * and start the audit.
 */
export function ScopeTarget({ program }: { program: Program }) {
  const router = useRouter();
  const addresses = program.assets.filter((a) => a.kind === "address");
  const counts = addresses.reduce<Record<string, number>>((acc, a) => ({ ...acc, [a.chain ?? "?"]: (acc[a.chain ?? "?"] ?? 0) + 1 }), {});
  const chains = Object.keys(counts).sort((a, b) => counts[b] - counts[a]);
  const [open, setOpen] = useState(false);
  const [chain, setChain] = useState(chains[0] ?? "");
  const [picked, setPicked] = useState<Set<string>>(() => new Set(addresses.map((a) => a.id)));
  const [job, setJob] = useState<Job | null>(null);
  const [phase, setPhase] = useState<"idle" | "fetching" | "recon">("idle");
  const [error, setError] = useState<string | null>(null);
  if (addresses.length < 2) return null;
  const onChain = addresses.filter((a) => a.chain === chain);
  const selected = onChain.filter((a) => picked.has(a.id));

  async function start() {
    setError(null);
    setPhase("fetching");
    try {
      const started = await api<{ job_id: string }>(`/api/programs/${program.id}/scope-target`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ chain, asset_ids: selected.map((a) => a.id) }),
      });
      const fetched = await waitForJob(started.job_id, setJob);
      const targetId = fetched.result?.target_id as string | undefined;
      if (fetched.status !== "done" || !targetId) throw new Error(fetched.error ?? "Fetching the contracts failed.");
      setPhase("recon");
      const recon = await api<{ job_id: string }>(`/api/targets/${encodeURIComponent(targetId)}/recon`, { method: "POST" });
      await waitForJob(recon.job_id, setJob);
      router.push(`/audits/${encodeURIComponent(targetId)}`);
    } catch (e) {
      setError(apiErrorMessage(e as Error));
      setPhase("idle");
    }
  }

  if (!open)
    return (
      <Button size="sm" variant="secondary" onClick={() => setOpen(true)} disabled={program.status !== "active"}>
        Audit scope as one target
      </Button>
    );
  const working = phase !== "idle";
  return (
    <section aria-label="Audit scope as one target" className="mb-3 w-full space-y-3 rounded-lg border border-line bg-surface p-3 text-xs">
      <p className="text-muted">
        One fork harness for the selected contracts: each gets a constant and an interface (verified source, or decompiled bytecode), so a
        proof of concept can call all of them. A fork is one chain; contracts on other chains need their own target.
      </p>
      <label className="flex items-center gap-2">Chain
        <select className="rounded border border-field bg-bg px-1.5 py-1" value={chain} onChange={(e) => setChain(e.target.value)} disabled={working}>
          {chains.map((c) => <option key={c} value={c}>{c} ({plural(counts[c], "contract")})</option>)}
        </select>
      </label>
      <ul className="space-y-1">
        {onChain.map((a) => (
          <li key={a.id} className="flex items-center gap-2">
            <input type="checkbox" aria-label={`Include ${a.value}`} checked={picked.has(a.id)} disabled={working}
              onChange={(e) => {
                const next = new Set(picked);
                if (e.target.checked) next.add(a.id);
                else next.delete(a.id);
                setPicked(next);
              }} />
            <span className="font-mono break-all">{a.value}</span>
            {a.notes && <span className="text-faint">{a.notes}</span>}
          </li>
        ))}
      </ul>
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" onClick={start} disabled={working || selected.length === 0}>
          {phase === "fetching" ? "Fetching contracts…" : phase === "recon" ? "Mapping…" : `Fetch ${plural(selected.length, "contract")}`}
        </Button>
        {!working && <Button size="sm" variant="ghost" onClick={() => setOpen(false)}>Cancel</Button>}
        {job && working && <span className="min-w-0 truncate font-mono text-faint">{job.log?.trim().split("\n").at(-1) ?? job.status}</span>}
      </div>
      {error && <p className="text-critical-fg">{error}</p>}
    </section>
  );
}
