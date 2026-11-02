"use client";

import { useState } from "react";
import { AppBody, AppHeader, SectionTitle, TABLE } from "@/components/app-page";
import { Badge, type Tone } from "@/components/badge";
import { Button } from "@/components/button";
import { IconStop } from "@/components/icons";
import { EmptyState, Loadable, SkeletonRows } from "@/components/states";
import { api, waitForJob } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { useApi } from "@/lib/use-api";

type Snapshot = { at: string; code_hash: string | null; values: Record<string, string | null>; balance_wei: number | null; errors: string[] };
type WatchRow = { key: string; chain: string; address: string; label: string; added_at: string; state: Snapshot | null };
type Alert = { at: string; watch: string; label: string; kind: string; severity: string; before: string | null; after: string | null; message: string };
// Alert kinds that signal an attack being prepared or under way (scsi.early_warning).
const EARLY_WARNING = new Set(["deploy", "flashloan", "probe"]);
type MonitorView = { chains: string[]; watchlist: WatchRow[]; alerts: Alert[] };

const INPUT =
  "mt-1.5 block w-full rounded-md border border-field bg-surface px-3 py-2 text-sm text-fg placeholder:text-faint focus-visible:border-accent";
const SEVERITY_TONE: Record<string, Tone> = { critical: "critical", high: "high", medium: "medium", info: "muted" };

function short(address: string | null | undefined) {
  return address ? `${address.slice(0, 8)}…${address.slice(-6)}` : "-";
}

export default function MonitorPage() {
  const view = useApi<MonitorView>("/api/monitor");
  const [address, setAddress] = useState("");
  const [chain, setChain] = useState("mainnet");
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [checkJob, setCheckJob] = useState<string | null>(null);  // the running check, so it can be cancelled
  const [cancelling, setCancelling] = useState(false);

  async function act(name: string, run: () => Promise<unknown>) {
    setBusy(name);
    setError(null);
    try {
      await run();
      view.reload();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  const add = () =>
    act("add", async () => {
      await api("/api/monitor", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ address, chain, label }) });
      setAddress("");
      setLabel("");
    });
  const check = () =>
    act("check", async () => {
      const { job_id } = await api<{ job_id: string }>("/api/monitor/check", { method: "POST" });
      setCheckJob(job_id);
      try {
        const job = await waitForJob(job_id);
        if (job.status !== "done" && job.status !== "cancelled") throw new Error(job.error ?? `check ${job.status}`);
      } finally {
        setCheckJob(null);
      }
    });
  async function cancelCheck() {
    if (!checkJob) return;
    setCancelling(true);
    try {
      await api(`/api/jobs/${checkJob}/cancel`, { method: "POST" });
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setCancelling(false);
    }
  }
  const remove = (key: string) => act(key, () => api(`/api/monitor/${encodeURIComponent(key)}`, { method: "DELETE" }));

  return (
    <>
      <AppHeader
        title="Monitor"
        description="Deployed contracts watched between audits: code changes, proxy upgrades, owner and pause changes, large outflows, oracle moves, and early warnings of an attack being prepared (an exploit contract deployed against the address, flash-loan funded calls, reverted probing). The first check records a baseline; later checks alert on any change."
        actions={
          <>
            <Button size="sm" onClick={check} disabled={!!busy || !view.data?.watchlist.length}>
              {busy === "check" ? "Checking…" : "Check now"}
            </Button>
            {checkJob && (
              <Button size="sm" variant="secondary" className="text-critical-fg" disabled={cancelling} onClick={cancelCheck}>
                <IconStop size={12} /> {cancelling ? "Cancelling…" : "Cancel"}
              </Button>
            )}
          </>
        }
      />
      <AppBody>
        <div className="space-y-8">
          <section>
            <SectionTitle title="Watch a contract" hint="Reads go over JSON-RPC (SCSI_RPC_<CHAIN> or a public node); nothing is sent anywhere else." />
            <form
              className="grid gap-3 rounded-lg border border-line bg-surface p-4 sm:grid-cols-[2fr_1fr_1.5fr_auto] sm:items-end"
              onSubmit={(e) => {
                e.preventDefault();
                add();
              }}
            >
              <label className="block text-sm font-medium">
                Address
                <input className={`${INPUT} font-mono`} placeholder="0x…" value={address} onChange={(e) => setAddress(e.target.value)} required spellCheck={false} autoComplete="off" />
              </label>
              <label className="block text-sm font-medium">
                Chain
                <select className={INPUT} value={chain} onChange={(e) => setChain(e.target.value)}>
                  {(view.data?.chains ?? ["mainnet"]).map((c) => (
                    <option key={c}>{c}</option>
                  ))}
                </select>
              </label>
              <label className="block text-sm font-medium">
                Label
                <input className={INPUT} placeholder="e.g. Vault proxy" value={label} onChange={(e) => setLabel(e.target.value)} autoComplete="off" />
              </label>
              <Button type="submit" disabled={!!busy || !address}>
                {busy === "add" ? "Adding…" : "Add"}
              </Button>
            </form>
            {error && <p className="mt-2 text-sm text-critical-fg" role="alert">{error}</p>}
          </section>

          <Loadable state={view} skeleton={<SkeletonRows rows={4} />} errorTitle="Could not load the monitor">
            {(v) => (
              <>
                <section>
                  <SectionTitle title="Watchlist" hint={`${v.watchlist.length} contract${v.watchlist.length === 1 ? "" : "s"}`} />
                  {v.watchlist.length === 0 ? (
                    <EmptyState title="Nothing watched yet">Add a deployed contract above, then run a check to record its baseline.</EmptyState>
                  ) : (
                    <div className={TABLE.wrap}>
                      <table className={TABLE.table}>
                        <thead className={TABLE.thead}>
                          <tr>
                            <th scope="col" className={TABLE.th}>Contract</th>
                            <th scope="col" className={TABLE.th}>Implementation</th>
                            <th scope="col" className={TABLE.th}>Owner / admin</th>
                            <th scope="col" className={TABLE.th}>Paused</th>
                            <th scope="col" className={TABLE.th}>Last check</th>
                            <th scope="col" className={TABLE.th}><span className="sr-only">Actions</span></th>
                          </tr>
                        </thead>
                        <tbody>
                          {v.watchlist.map((w) => (
                            <tr key={w.key} className={TABLE.tr}>
                              <td className={TABLE.td}>
                                <div className="font-medium">{w.label || short(w.address)}</div>
                                <div className="font-mono text-xs text-muted break-all">{w.chain}:{w.address}</div>
                              </td>
                              <td className={`${TABLE.td} font-mono text-xs`}>{w.state ? short(w.state.values.implementation) : "-"}</td>
                              <td className={`${TABLE.td} font-mono text-xs`}>
                                {w.state ? `${short(w.state.values.owner)} / ${short(w.state.values.admin)}` : "-"}
                              </td>
                              <td className={TABLE.td}>{w.state?.values.paused ?? "-"}</td>
                              <td className={`${TABLE.td} text-xs text-muted`}>{w.state ? formatDateTime(w.state.at) : <Badge tone="muted">no baseline</Badge>}</td>
                              <td className={`${TABLE.td} text-right`}>
                                <button type="button" className="text-sm text-muted hover:text-critical-fg" onClick={() => window.confirm(`Stop watching ${w.address}? Its baseline is deleted.`) && remove(w.key)} disabled={!!busy}>
                                  Remove
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </section>

                <section>
                  <SectionTitle title="Alerts" hint="Newest first" />
                  {v.alerts.length === 0 ? (
                    <EmptyState title="No alerts">Changes found by a check appear here.</EmptyState>
                  ) : (
                    <ul className="divide-y divide-line rounded-lg border border-line bg-surface">
                      {v.alerts.map((a, i) => (
                        <li key={`${a.at}-${a.watch}-${a.kind}-${i}`} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-4 py-3 text-sm">
                          <Badge tone={SEVERITY_TONE[a.severity] ?? "muted"}>{a.severity}</Badge>
                          <span className="font-medium">{a.label || a.watch}</span>
                          {EARLY_WARNING.has(a.kind) && <Badge tone="muted">early warning</Badge>}
                          <span className="min-w-0 flex-1 break-words">{a.message}</span>
                          <span className="text-xs text-faint">{formatDateTime(a.at)}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>
              </>
            )}
          </Loadable>
        </div>
      </AppBody>
    </>
  );
}
