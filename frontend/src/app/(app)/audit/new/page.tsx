"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useRef, useState, type DragEvent, type FormEvent, type ReactNode } from "react";
import { AppBody, AppHeader, Metric } from "@/components/app-page";
import { Badge, StatusBadge } from "@/components/badge";
import { Button } from "@/components/button";
import { LogBlock } from "@/components/card";
import { IconCheck, IconX } from "@/components/icons";
import { ErrorState } from "@/components/states";
import { compact } from "@/components/assurance";
import { API_BASE, api, waitForJob, type Job, type Target } from "@/lib/api";
import { plural } from "@/lib/format";
import { useApi } from "@/lib/use-api";
import { radioGroupKeys, radioTabIndex } from "@/lib/radio-group";
import { apiErrorMessage } from "@/lib/use-job";

type Source = "chain" | "upload" | "github";
type Phase = "source" | "fetching" | "recon" | "review";
type Plan = { family: string; name: string; score: number; reasons: string[]; has_heuristics: boolean };
type ContractMap = { name: string; path: string; kind: string; abstract: boolean; entry_points: string[] };
type AuditMap = { lines_of_code: number; compiled: boolean; sources: string[]; plan: Plan[]; contracts: ContractMap[]; ecosystem?: string };
type TargetDetail = Target & { audit_map?: AuditMap };
type Estimate = { runs: number; tokens?: number; agent_hours?: number; tokens_range?: [number, number]; lines_of_code_range?: [number, number] | null };

const SOURCES: { value: Source; label: string; hint: string }[] = [
  { value: "chain", label: "Contract address", hint: "Verified source from Sourcify or Etherscan" },
  { value: "upload", label: "Zip file", hint: "A Foundry or Hardhat project" },
  { value: "github", label: "GitHub", hint: "A repository at a branch, tag or commit" },
];
const SOURCE_VALUES = SOURCES.map((s) => s.value);
const CHAINS = ["mainnet", "optimism", "arbitrum", "base", "polygon", "bsc", "avalanche", "gnosis", "celo"];
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
// The archive itself (server: MAX_ZIP_BYTES). Generated folders inside it are skipped and the remaining
// source is limited separately, so a large zip of a small project is fine.
const MAX_ZIP_MB = 2000;

const INPUT =
  "mt-1.5 block w-full rounded-md border border-field bg-bg px-3 py-2 text-sm text-fg placeholder:text-faint focus-visible:border-accent";
const LABEL = "block text-sm font-medium";
const HINT = "mt-1.5 text-xs text-faint";

export default function Page() {
  return (
    <Suspense fallback={null}>
      <NewAudit />
    </Suspense>
  );
}

function NewAudit() {
  const router = useRouter();
  const params = useSearchParams();
  // Opened from a program's in-scope asset: prefilled, and the run is linked back to the asset.
  const programId = params.get("program");
  const assetId = params.get("asset");
  const presetSource = params.get("source") as Source | null;
  const presetValue = params.get("value") ?? "";
  const presetChain = params.get("chain");
  const [source, setSource] = useState<Source>(presetSource && ["chain", "upload", "github"].includes(presetSource) ? presetSource : "chain");
  const [address, setAddress] = useState(presetSource === "chain" ? presetValue : "");
  const [chain, setChain] = useState(presetChain ?? "mainnet");
  const [followProxy, setFollowProxy] = useState(true);
  // Defaults from Settings, applied once they load (the user can still change them per audit).
  const defaults = useApi<{ settings: { default_chain: string; follow_proxy: boolean } }>("/api/settings");
  const [appliedDefaults, setAppliedDefaults] = useState(false);
  if (defaults.data && !appliedDefaults) {
    setAppliedDefaults(true);
    if (!presetChain) setChain(defaults.data.settings.default_chain);
    setFollowProxy(defaults.data.settings.follow_proxy);
  }
  const [file, setFile] = useState<File | null>(null);
  const [url, setUrl] = useState(presetSource === "github" ? presetValue : "");
  const [ref, setRef] = useState("");

  const [phase, setPhase] = useState<Phase>("source");
  const [job, setJob] = useState<Job | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [target, setTarget] = useState<TargetDetail | null>(null);
  const [estimate, setEstimate] = useState<Estimate | null>(null);
  const [starting, setStarting] = useState(false);

  const addressValid = ADDRESS_RE.test(address.trim());
  const ready =
    source === "chain" ? addressValid : source === "upload" ? !!file && file.size <= MAX_ZIP_MB * 1e6 : /^https:\/\/\S+\/\S+\/\S+/.test(url.trim());

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!ready) return;
    setError(null);
    setTarget(null);
    setPhase("fetching");
    try {
      let started: { job_id: string };
      if (source === "upload") {
        const form = new FormData();
        form.append("file", file!);
        const response = await fetch(`${API_BASE}/api/targets/upload`, { method: "POST", body: form });
        if (!response.ok) throw new Error(`${response.status}: ${await response.text()}`);
        started = await response.json();
      } else {
        const body =
          source === "github" ? { source: url.trim(), ref: ref.trim() || null } : { source: address.trim(), chain, follow_proxy: followProxy };
        started = await api("/api/targets", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      }
      const fetched = await waitForJob(started.job_id, setJob);
      const targetId = fetched.result?.target_id as string | undefined;
      if (fetched.status !== "done" || !targetId) throw new Error(fetched.error ?? "Fetching the code failed.");
      if (programId && assetId) {
        await api(`/api/programs/${encodeURIComponent(programId)}/assets/${encodeURIComponent(assetId)}/runs`, {
          method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ run_id: targetId }),
        });
      }

      // Recon right away so the scope can be reviewed before anything is sent to the agents.
      setPhase("recon");
      const recon = await api<{ job_id: string }>(`/api/targets/${encodeURIComponent(targetId)}/recon`, { method: "POST" });
      const mapped = await waitForJob(recon.job_id, setJob);
      if (mapped.status !== "done") throw new Error(mapped.error ?? "Recon failed.");
      const detail = await api<TargetDetail>(`/api/targets/${encodeURIComponent(targetId)}`);
      setTarget(detail);
      setEstimate(await api<Estimate>("/api/estimate").catch(() => null));
      setPhase("review");
    } catch (e) {
      setError(apiErrorMessage(e as Error));
      setPhase(target ? "review" : "source");
    }
  }

  async function startAudit() {
    if (!target) return;
    setStarting(true);
    setError(null);
    try {
      await api(`/api/targets/${encodeURIComponent(target.id)}/audit`, { method: "POST" });
      router.push(`/audits/${encodeURIComponent(target.id)}`);
    } catch (e) {
      setError(apiErrorMessage(e as Error));
      setStarting(false);
    }
  }

  function reset() {
    setPhase("source");
    setTarget(null);
    setEstimate(null);
    setJob(null);
    setError(null);
  }

  const working = phase === "fetching" || phase === "recon";

  return (
    <>
      <AppHeader
        title="New audit"
        description="Give a deployed contract address or a project zip. The code is fetched and built locally, mapped, and shown to you for review before any agent reads it."
      />
      <AppBody>
        <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_18rem]">
          <div className="min-w-0 space-y-6">
            {programId && (
              <p className="rounded-md border border-line bg-surface px-4 py-2.5 text-sm text-muted">
                Auditing an in-scope asset of a program; the run will be linked to it.{" "}
                <Link href={`/programs/${programId}`} className="text-accent-text hover:underline">Back to the program</Link>
              </p>
            )}
            <Steps phase={phase} failed={!!error && !working} />

            {phase === "source" || working ? (
              <form onSubmit={submit} className="rounded-lg border border-line bg-surface" aria-busy={working}>
                <fieldset disabled={working} className="min-w-0">
                  <legend className="sr-only">Code to audit</legend>
                  <div
                    role="radiogroup"
                    aria-label="Source"
                    className="grid grid-cols-3 border-b border-line"
                    {...radioGroupKeys(SOURCE_VALUES, source, setSource)}
                  >
                    {SOURCES.map((s) => {
                      const active = s.value === source;
                      return (
                        <button
                          key={s.value}
                          type="button"
                          role="radio"
                          aria-checked={active}
                          tabIndex={radioTabIndex(SOURCE_VALUES, source, s.value)}
                          onClick={() => setSource(s.value)}
                          className={`relative px-4 py-3 text-left transition-colors first:rounded-tl-lg last:rounded-tr-lg ${active ? "bg-raised" : "hover:bg-raised/50"}`}
                        >
                          {active && <span aria-hidden="true" className="absolute inset-x-0 bottom-0 h-0.5 bg-accent" />}
                          <span className={`block text-sm font-medium ${active ? "text-fg" : "text-muted"}`}>{s.label}</span>
                          <span className="mt-0.5 hidden text-xs text-faint sm:block">{s.hint}</span>
                        </button>
                      );
                    })}
                  </div>

                  <div className="space-y-5 p-5">
                    {source === "chain" && (
                      <>
                        <div>
                          <label htmlFor="address" className={LABEL}>Contract address</label>
                          <input
                            id="address"
                            className={`${INPUT} font-mono`}
                            placeholder="0x…"
                            value={address}
                            onChange={(e) => setAddress(e.target.value)}
                            autoComplete="off"
                            spellCheck={false}
                            aria-invalid={address.trim() !== "" && !addressValid}
                            aria-describedby="address-hint"
                          />
                          <p id="address-hint" className={`${HINT} ${address.trim() && !addressValid ? "text-critical-fg" : ""}`}>
                            {address.trim() && !addressValid
                              ? "An address is 0x followed by 40 hex characters."
                              : "For a proxy, give the proxy address: it holds the funds, and the implementation is followed below."}
                          </p>
                        </div>
                        <div className="grid gap-5 sm:grid-cols-2">
                          <div>
                            <label htmlFor="chain" className={LABEL}>Chain</label>
                            <select id="chain" className={INPUT} value={chain} onChange={(e) => setChain(e.target.value)}>
                              {CHAINS.map((c) => <option key={c}>{c}</option>)}
                            </select>
                          </div>
                          <label className="flex items-start gap-2.5 self-end pb-2 text-sm">
                            <input type="checkbox" className="mt-0.5 h-4 w-4 accent-[var(--accent)]" checked={followProxy} onChange={(e) => setFollowProxy(e.target.checked)} />
                            <span>Follow EIP-1967 proxies to the implementation</span>
                          </label>
                        </div>
                      </>
                    )}

                    {source === "upload" && <DropZone file={file} onFile={setFile} />}

                    {source === "github" && (
                      <div className="grid gap-5 sm:grid-cols-[minmax(0,1fr)_12rem]">
                        <div>
                          <label htmlFor="repo-url" className={LABEL}>Repository URL</label>
                          <input id="repo-url" className={INPUT} placeholder="https://github.com/owner/repo" value={url} onChange={(e) => setUrl(e.target.value)} autoComplete="off" />
                        </div>
                        <div>
                          <label htmlFor="repo-ref" className={LABEL}>Ref <span className="font-normal text-faint">(optional)</span></label>
                          <input id="repo-ref" className={`${INPUT} font-mono`} placeholder="main" value={ref} onChange={(e) => setRef(e.target.value)} autoComplete="off" />
                        </div>
                      </div>
                    )}

                    <div className="flex flex-wrap items-center gap-3 border-t border-line pt-5">
                      <Button type="submit" disabled={!ready || working}>
                        {phase === "fetching" ? "Fetching and building…" : phase === "recon" ? "Mapping the code…" : "Fetch and map"}
                      </Button>
                      <span className="text-xs text-faint">Nothing is sent to the agents until you start the audit.</span>
                    </div>
                  </div>
                </fieldset>
              </form>
            ) : null}

            {error && (
              <ErrorState title={phase === "review" ? "Could not start the audit" : "Could not prepare this target"} error={error} onRetry={phase === "review" ? startAudit : undefined} />
            )}

            {working && job && (
              <section className="space-y-2">
                <p role="status" className="flex items-center gap-2 text-xs text-muted">
                  <span className="font-mono">{job.kind}</span>
                  <StatusBadge status={job.status} />
                </p>
                <LogBlock className="max-h-64">{job.log || "Starting…"}</LogBlock>
              </section>
            )}

            {phase === "review" && target && (
              <Review target={target} estimate={estimate} starting={starting} onStart={startAudit} onReset={reset} />
            )}
          </div>

          <aside className="space-y-4 text-sm">
            <div className="rounded-lg border border-line bg-surface p-4">
              <h2 className="text-sm font-semibold">What happens</h2>
              <ol className="mt-3 space-y-2.5 text-xs leading-relaxed text-muted">
                <li><span className="font-mono text-faint">1</span> The source is fetched and built with Foundry on this machine.</li>
                <li><span className="font-mono text-faint">2</span> Recon maps files, contracts and entry points and picks the specialists.</li>
                <li><span className="font-mono text-faint">3</span> You review the scope and the estimated cost.</li>
                <li><span className="font-mono text-faint">4</span> The audit runs: hunters, skeptics, fuzzing, and PoCs for what survives.</li>
              </ol>
            </div>
            <div className="rounded-lg border border-line bg-surface p-4 text-xs leading-relaxed text-muted">
              <h2 className="mb-2 text-sm font-semibold text-fg">Privacy</h2>
              Builds, fuzzing and PoCs run locally. During the audit, the source files the agents read are sent to Anthropic&apos;s API through
              your Claude Code account.
            </div>
          </aside>
        </div>
      </AppBody>
    </>
  );
}

function Steps({ phase, failed }: { phase: Phase; failed: boolean }) {
  const order: { key: Phase; label: string }[] = [
    { key: "source", label: "Source" },
    { key: "fetching", label: "Fetch & build" },
    { key: "recon", label: "Map" },
    { key: "review", label: "Review & start" },
  ];
  const current = order.findIndex((s) => s.key === phase);
  return (
    <ol className="flex flex-wrap items-center gap-x-2 gap-y-2 text-xs" aria-label="Progress">
      {order.map((s, i) => {
        const done = i < current;
        const active = i === current;
        return (
          <li key={s.key} className="flex items-center gap-2" aria-current={active ? "step" : undefined}>
            <span
              className={`flex h-5 w-5 items-center justify-center rounded-full border font-mono text-[0.625rem] ${
                done ? "border-ok text-ok-fg" : active ? (failed ? "border-critical text-critical-fg" : "border-accent text-accent-text") : "border-line-strong text-faint"
              }`}
            >
              {done ? <IconCheck size={10} /> : active && failed ? <IconX size={10} /> : i + 1}
            </span>
            <span className={active ? "font-medium text-fg" : "text-muted"}>{s.label}</span>
            {i < order.length - 1 && <span aria-hidden="true" className="mx-1 h-px w-6 bg-line-strong" />}
          </li>
        );
      })}
    </ol>
  );
}

function DropZone({ file, onFile }: { file: File | null; onFile: (f: File | null) => void }) {
  const input = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);
  const [rejected, setRejected] = useState<string | null>(null);
  const tooBig = !!file && file.size > MAX_ZIP_MB * 1e6;
  function drop(e: DragEvent) {
    e.preventDefault();
    setOver(false);
    const f = e.dataTransfer.files?.[0];
    if (!f) return;
    const isZip = f.name.toLowerCase().endsWith(".zip");
    setRejected(isZip ? null : f.name);
    onFile(isZip ? f : null);
  }
  return (
    <div>
      <span className={LABEL} id="zip-label">Project zip</span>
      <div
        role="button"
        tabIndex={0}
        aria-labelledby="zip-label"
        onClick={() => input.current?.click()}
        onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), input.current?.click())}
        onDragOver={(e) => (e.preventDefault(), setOver(true))}
        onDragLeave={() => setOver(false)}
        onDrop={drop}
        className={`mt-1.5 flex min-h-32 cursor-pointer flex-col items-center justify-center gap-1 rounded-md border border-dashed px-4 py-6 text-center transition-colors ${
          over ? "border-accent bg-accent-soft" : "border-field bg-bg hover:border-faint"
        }`}
      >
        {file ? (
          <>
            <span className="font-mono text-sm break-all">{file.name}</span>
            <span className={`num text-xs ${tooBig ? "text-critical-fg" : "text-faint"}`}>
              {(file.size / 1e6).toFixed(1)} MB{tooBig ? ` · larger than ${MAX_ZIP_MB} MB` : " · click to replace"}
            </span>
          </>
        ) : (
          <>
            <span className="text-sm">Drop a .zip here, or click to choose</span>
            <span className="text-xs text-faint">Foundry or Hardhat project; paths with .. and symlinks are rejected</span>
          </>
        )}
      </div>
      <input ref={input} type="file" accept=".zip" className="sr-only" tabIndex={-1} aria-hidden="true" onChange={(e) => { setRejected(null); onFile(e.target.files?.[0] ?? null); }} />
      {rejected && (
        <p role="alert" className="mt-1.5 text-xs text-critical-fg">
          <span className="font-mono">{rejected}</span> is not a .zip: zip the project folder and drop that.
        </p>
      )}
    </div>
  );
}

function Review({ target, estimate, starting, onStart, onReset }: { target: TargetDetail; estimate: Estimate | null; starting: boolean; onStart: () => void; onReset: () => void }) {
  const map = target.audit_map;
  const contracts = (map?.contracts ?? []).filter((c) => c.kind !== "interface" && !c.abstract);
  const entryPoints = contracts.reduce((n, c) => n + c.entry_points.length, 0);
  const specialists = (map?.plan ?? []).filter((p) => p.score >= 1.5);
  return (
    <section className="space-y-4" aria-labelledby="review-title">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 id="review-title" className="text-base font-semibold">Review the scope</h2>
          <p className="mt-0.5 font-mono text-xs break-all text-muted">
            {target.origin}
            {target.chain && ` · ${target.chain}`}
            {target.implementation && ` → ${target.implementation}`}
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="secondary" size="sm" onClick={onReset}>Change source</Button>
          <Link href={`/audits/${encodeURIComponent(target.id)}`} className="inline-flex h-8 items-center rounded-md px-3 text-sm text-muted hover:bg-subtle hover:text-fg">
            Open workspace
          </Link>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Metric label="Lines of code" value={map ? map.lines_of_code.toLocaleString("en-US") : "—"} scope={map ? plural(map.sources.length, "file") : undefined} />
        <Metric label="Contracts" value={contracts.length} scope={plural(entryPoints, "entry point")} />
        <Metric label="Specialists" value={specialists.length} scope="vulnerability families to hunt" />
        <Metric
          label="Typical cost"
          value={estimate?.tokens ? `~${compact(estimate.tokens)} tokens` : "—"}
          scope={
            estimate?.tokens_range
              ? `${compact(estimate.tokens_range[0])}–${compact(estimate.tokens_range[1])} over ${plural(estimate.runs, "past audit")}`
              : "no past audits recorded yet"
          }
        />
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <Panel title="Build">
          <p className="flex items-center gap-2 text-sm">
            {target.build_ok ? <Badge tone="ok">compiled</Badge> : target.build_ok === false ? <Badge tone="critical">build failed</Badge> : <Badge tone="muted">not built</Badge>}
            {target.framework && <Badge tone="muted">{target.framework}</Badge>}
          </p>
          {target.build_ok === false && (
            <p className="mt-2 text-xs leading-relaxed text-medium-fg">
              The audit can still read the code, but proofs of concept and fuzzing need a build. Fix the project and fetch it again for full verification.
            </p>
          )}
          {target.notes.length > 0 && (
            <ul className="mt-2 list-disc space-y-1 pl-4 text-xs text-muted">
              {target.notes.map((n, i) => <li key={i} className="break-words">{n}</li>)}
            </ul>
          )}
          {target.build_ok === false && target.build_log && (
            <details className="mt-3 text-xs">
              <summary className="cursor-pointer text-muted hover:text-fg">Why the build failed</summary>
              <ul className="mt-2 space-y-1.5">
                {buildErrors(target.build_log).map((e, i) => (
                  <li key={i} className="break-words font-mono text-[11px] leading-relaxed">
                    <span className="text-critical-fg">{e.message}</span>
                    {e.where && <span className="block text-faint">{e.where}</span>}
                  </li>
                ))}
              </ul>
              <pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap break-words rounded border border-line p-2 font-mono text-[11px] text-faint">{target.build_log}</pre>
            </details>
          )}
          {target.kind === "chain" && <p className="mt-2 text-xs text-faint">Funds at risk are priced from the contract&apos;s holdings when the audit starts.</p>}
        </Panel>
        <Panel title="Specialists">
          {specialists.length === 0 ? (
            <p className="text-sm text-muted">Recon found no family-specific signals; the baseline and gap hunters still run.</p>
          ) : (
            <ul className="flex flex-wrap gap-1.5">
              {specialists.map((p) => (
                <li key={p.family}>
                  <Link href={`/knowledge/${p.family}`} title={p.reasons.join("; ")}>
                    <Badge tone={p.has_heuristics ? "neutral" : "muted"}>{p.name || p.family}</Badge>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      <Panel title={`Contracts in scope (${contracts.length})`}>
        {contracts.length === 0 ? (
          <p className="text-sm text-muted">No deployable contracts found. Check that the zip contains the project sources.</p>
        ) : (
          <ul className="max-h-64 divide-y divide-line overflow-y-auto">
            {contracts.map((c) => (
              <li key={`${c.path}:${c.name}`} className="flex flex-wrap items-baseline gap-x-3 py-1.5 text-sm">
                <span className="font-medium">{c.name}</span>
                <span className="min-w-0 flex-1 truncate font-mono text-xs text-faint">{c.path}</span>
                <span className="num text-xs text-muted">{plural(c.entry_points.length, "entry point")}</span>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      <div className="flex flex-wrap items-center gap-3 rounded-lg border border-line bg-surface p-4">
        <Button onClick={onStart} disabled={starting}>{starting ? "Starting…" : "Start audit"}</Button>
        <p className="min-w-0 flex-1 text-xs leading-relaxed text-muted">
          {estimate?.agent_hours
            ? `Past audits${estimate.lines_of_code_range ? ` of ${estimate.lines_of_code_range[0].toLocaleString("en-US")}–${estimate.lines_of_code_range[1].toLocaleString("en-US")} lines` : ""} took about ${estimate.agent_hours} agent-hours, run in parallel; cost follows the number of specialists and findings more than code size. `
            : ""}
          You can follow every stage live and cancel at any time from the run workspace.
        </p>
      </div>
    </section>
  );
}

function Panel({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="rounded-lg border border-line bg-surface p-4">
      <h3 className="mb-2 text-xs font-medium tracking-wide text-faint uppercase">{title}</h3>
      {children}
    </div>
  );
}


/** Distinct compiler errors with their first location, most frequent first. */
function buildErrors(log: string): { message: string; where: string | null }[] {
  const lines = log.split("\n");
  const seen = new Map<string, { message: string; where: string | null; count: number }>();
  lines.forEach((line, i) => {
    const message = line.trim();
    if (!/^(Error|ParserError|TypeError|DeclarationError)\b/.test(message) && !/^Encountered invalid solc version/.test(message)) return;
    const where = lines.slice(i + 1, i + 3).find((l) => l.trim().startsWith("-->"))?.trim().slice(4) ?? null;
    const entry = seen.get(message);
    if (entry) entry.count += 1;
    else seen.set(message, { message, where, count: 1 });
  });
  return [...seen.values()].sort((a, b) => b.count - a.count).slice(0, 8);
}
