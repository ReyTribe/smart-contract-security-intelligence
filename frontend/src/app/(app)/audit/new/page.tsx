"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { JobStatus } from "@/components/badge";
import { Button } from "@/components/button";
import { LogBlock, Notice } from "@/components/card";
import { AppBody, AppHeader } from "@/components/app-page";
import { TabPanel, Tabs } from "@/components/tabs";
import { API_BASE, api, waitForJob, type Job } from "@/lib/api";

type Source = "github" | "chain" | "upload";
const TABS: { value: Source; label: string }[] = [
  { value: "github", label: "GitHub" },
  { value: "chain", label: "On-chain address" },
  { value: "upload", label: "Upload zip" },
];
const CHAINS = ["mainnet", "optimism", "arbitrum", "base", "polygon", "bsc", "avalanche", "gnosis", "celo"];

const INPUT =
  "mt-1.5 block w-full rounded-md border border-line-strong bg-surface px-3 py-2 text-sm text-fg placeholder:text-faint focus-visible:border-accent";
const LABEL = "block text-sm font-medium";
const HINT = "mt-1.5 text-xs text-faint";

export default function NewAudit() {
  const router = useRouter();
  const [tab, setTab] = useState<Source>("github");
  const [url, setUrl] = useState("");
  const [ref, setRef] = useState("");
  const [address, setAddress] = useState("");
  const [chain, setChain] = useState("mainnet");
  const [followProxy, setFollowProxy] = useState(true);
  const [file, setFile] = useState<File | null>(null);
  const [job, setJob] = useState<Job | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    try {
      let started: { job_id: string };
      if (tab === "upload") {
        if (!file) throw new Error("Choose a .zip file.");
        const form = new FormData();
        form.append("file", file);
        const response = await fetch(`${API_BASE}/api/targets/upload`, { method: "POST", body: form });
        if (!response.ok) throw new Error(await response.text());
        started = await response.json();
      } else {
        const body =
          tab === "github"
            ? { source: url.trim(), ref: ref.trim() || null }
            : { source: address.trim(), chain, follow_proxy: followProxy };
        started = await api("/api/targets", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
      }
      const finished = await waitForJob(started.job_id, setJob);
      const targetId = finished.result?.target_id as string | undefined;
      if (finished.status === "done" && targetId) router.push(`/audits/${targetId}`);
      else setError(finished.error ?? "Fetch failed.");
    } catch (e) {
      setError((e as Error).message);
    }
  }

  const busy = job !== null && ["queued", "running"].includes(job.status);

  return (
    <>
      <AppHeader
        title="New audit"
        description="The code is cloned or fetched, built with Foundry where possible, and recorded with its exact origin. Recon and the audit are started from the run workspace."
      />
      <AppBody>
        <div className="max-w-2xl">
          <form onSubmit={submit} className="rounded-lg border border-line bg-surface">
            <div className="px-5 pt-2">
              <Tabs items={TABS} value={tab} onChange={setTab} label="Source" idPrefix="source" />
            </div>
            <div className="px-5 pb-5">
              <TabPanel idPrefix="source" value={tab}>
                <div className="space-y-5">
                  {tab === "github" && (
                    <>
                      <div>
                        <label htmlFor="repo-url" className={LABEL}>Repository URL</label>
                        <input id="repo-url" className={INPUT} placeholder="https://github.com/owner/repo" value={url}
                          onChange={(e) => setUrl(e.target.value)} required autoComplete="off" />
                      </div>
                      <div>
                        <label htmlFor="repo-ref" className={LABEL}>
                          Branch, tag or commit <span className="font-normal text-faint">(optional)</span>
                        </label>
                        <input id="repo-ref" className={`${INPUT} font-mono`} placeholder="main or a commit hash" value={ref}
                          onChange={(e) => setRef(e.target.value)} autoComplete="off" />
                      </div>
                    </>
                  )}
                  {tab === "chain" && (
                    <>
                      <div>
                        <label htmlFor="address" className={LABEL}>Contract address</label>
                        <input id="address" className={`${INPUT} font-mono`} placeholder="0x…" value={address}
                          onChange={(e) => setAddress(e.target.value)} required autoComplete="off" spellCheck={false} />
                      </div>
                      <div>
                        <label htmlFor="chain" className={LABEL}>Chain</label>
                        <select id="chain" className={INPUT} value={chain} onChange={(e) => setChain(e.target.value)}>
                          {CHAINS.map((c) => <option key={c}>{c}</option>)}
                        </select>
                      </div>
                      <label className="flex items-start gap-2.5 text-sm">
                        <input type="checkbox" className="mt-0.5 h-4 w-4 accent-[var(--accent)]" checked={followProxy}
                          onChange={(e) => setFollowProxy(e.target.checked)} />
                        <span>Follow EIP-1967 proxies to the implementation</span>
                      </label>
                      <p className={HINT}>
                        Verified source comes from Sourcify (no key needed), or Etherscan when the server has ETHERSCAN_API_KEY set.
                      </p>
                    </>
                  )}
                  {tab === "upload" && (
                    <div>
                      <label htmlFor="zip" className={LABEL}>Project zip</label>
                      <input id="zip" className={`${INPUT} file:mr-3 file:rounded file:border-0 file:bg-raised file:px-2 file:py-1 file:text-sm file:text-fg`}
                        type="file" accept=".zip" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
                      <p className={HINT}>A Foundry or Hardhat project. The zip is stored locally; during an audit, the source files the agents read are sent to Anthropic&apos;s API through Claude Code.</p>
                    </div>
                  )}
                  <div className="flex items-center gap-3 border-t border-line pt-5">
                    <Button type="submit" disabled={busy}>{busy ? "Fetching…" : "Fetch and build"}</Button>
                    {job && (
                      <span className="flex items-center gap-2 text-sm text-muted">
                        <span className="font-mono text-xs">{job.id}</span>
                        <JobStatus status={job.status} />
                      </span>
                    )}
                  </div>
                </div>
              </TabPanel>
            </div>
          </form>
          <div className="mt-4 space-y-4" aria-live="polite">
            {job?.log && <LogBlock>{job.log}</LogBlock>}
            {error && <Notice tone="error">{error}</Notice>}
          </div>
        </div>
      </AppBody>
    </>
  );
}
