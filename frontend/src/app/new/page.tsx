"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button, Card, JobStatus } from "@/components/ui";
import { API_BASE, api, waitForJob, type Job } from "@/lib/api";

const TABS = ["github", "chain", "upload"] as const;
const LABEL = { github: "GitHub repository", chain: "Deployed contract", upload: "Upload zip" };
const CHAINS = ["mainnet", "optimism", "arbitrum", "base", "polygon", "bsc", "avalanche", "gnosis", "celo"];

export default function NewAudit() {
  const router = useRouter();
  const [tab, setTab] = useState<(typeof TABS)[number]>("github");
  const [url, setUrl] = useState("");
  const [ref, setRef] = useState("");
  const [address, setAddress] = useState("");
  const [chain, setChain] = useState("mainnet");
  const [followProxy, setFollowProxy] = useState(true);
  const [file, setFile] = useState<File | null>(null);
  const [job, setJob] = useState<Job | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function submit() {
    setError(null);
    try {
      let started: { job_id: string };
      if (tab === "upload") {
        if (!file) throw new Error("choose a .zip file");
        const form = new FormData();
        form.append("file", file);
        const response = await fetch(`${API_BASE}/api/targets/upload`, { method: "POST", body: form });
        if (!response.ok) throw new Error(await response.text());
        started = await response.json();
      } else {
        const body = tab === "github"
          ? { source: url.trim(), ref: ref.trim() || null }
          : { source: address.trim(), chain, follow_proxy: followProxy };
        started = await api("/api/targets", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      }
      const finished = await waitForJob(started.job_id, setJob);
      const targetId = finished.result?.target_id as string | undefined;
      if (finished.status === "done" && targetId) router.push(`/targets/${targetId}`);
      else setError(finished.error ?? "fetch failed");
    } catch (e) {
      setError((e as Error).message);
    }
  }

  const busy = job !== null && ["queued", "running"].includes(job.status);
  const input = "w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950";

  return (
    <div className="mx-auto max-w-2xl space-y-6">
      <div>
        <h1 className="text-2xl font-semibold">New audit</h1>
        <p className="text-sm text-slate-500">Bring in the code to audit. It is cloned or fetched, made buildable with Foundry, and recorded with its exact origin.</p>
      </div>
      <div className="flex gap-2">
        {TABS.map((t) => (
          <button key={t} onClick={() => setTab(t)}
            className={`rounded-md px-3 py-2 text-sm ${tab === t ? "bg-indigo-600 text-white" : "bg-white text-slate-700 ring-1 ring-slate-200 dark:bg-slate-900 dark:text-slate-200 dark:ring-slate-800"}`}>
            {LABEL[t]}
          </button>
        ))}
      </div>
      <Card>
        <div className="space-y-4">
          {tab === "github" && (<>
            <label className="block text-sm">Repository URL
              <input className={input} placeholder="https://github.com/owner/repo" value={url} onChange={(e) => setUrl(e.target.value)} />
            </label>
            <label className="block text-sm">Branch, tag or commit (optional)
              <input className={input} placeholder="main or a commit hash" value={ref} onChange={(e) => setRef(e.target.value)} />
            </label>
          </>)}
          {tab === "chain" && (<>
            <label className="block text-sm">Contract address
              <input className={`${input} font-mono`} placeholder="0x…" value={address} onChange={(e) => setAddress(e.target.value)} />
            </label>
            <label className="block text-sm">Chain
              <select className={input} value={chain} onChange={(e) => setChain(e.target.value)}>
                {CHAINS.map((c) => <option key={c}>{c}</option>)}
              </select>
            </label>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={followProxy} onChange={(e) => setFollowProxy(e.target.checked)} />
              Follow EIP-1967 proxies to the implementation
            </label>
            <p className="text-xs text-slate-500">Verified source comes from Sourcify (no key needed), or Etherscan when the server has ETHERSCAN_API_KEY set.</p>
          </>)}
          {tab === "upload" && (
            <label className="block text-sm">Project zip
              <input className={input} type="file" accept=".zip" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
            </label>
          )}
          <Button onClick={submit} disabled={busy}>{busy ? "Fetching…" : "Fetch and build"}</Button>
          {job && (
            <div className="space-y-2 text-sm">
              <div>Job {job.id}: <JobStatus status={job.status} /></div>
              {job.log && <pre className="max-h-64 overflow-auto rounded bg-slate-950 p-3 text-xs text-slate-200">{job.log}</pre>}
            </div>
          )}
          {error && <p className="text-sm text-red-600">{error}</p>}
        </div>
      </Card>
    </div>
  );
}
