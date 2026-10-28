"use client";

import Link from "next/link";
import { useState } from "react";
import { SubmissionStatusBadge } from "@/components/bounty";
import { Button } from "@/components/button";
import { api, type FindingRow, type Program, type Submission } from "@/lib/api";
import { useApi } from "@/lib/use-api";
import { apiErrorMessage } from "@/lib/use-job";

const SELECT = "block w-full rounded-md border border-line-strong bg-bg px-2.5 py-1.5 text-sm";

type Placed = Submission & { program_id: string; program_name: string };

/** Draft a bounty submission from this finding, and list where it was already submitted. */
export function SubmitToProgram({ finding }: { finding: FindingRow }) {
  const query = new URLSearchParams({ run_id: finding.run_id, finding_id: finding.id });
  const placed = useApi<Placed[]>(`/api/submissions?${query}`);
  const programs = useApi<Program[]>("/api/programs");
  const [programId, setProgramId] = useState("");
  const [assetId, setAssetId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<(Submission & { warnings?: string[] }) | null>(null);

  const active = (programs.data ?? []).filter((p) => p.status === "active");
  const program = active.find((p) => p.id === programId) ?? null;
  const linked = !!program?.assets.some((a) => a.runs.includes(finding.run_id));

  async function draft() {
    if (!program) return;
    setBusy(true);
    setError(null);
    try {
      if (!linked) {
        if (!assetId) throw new Error("Choose the in-scope asset this audit covers.");
        await api(`/api/programs/${program.id}/assets/${assetId}/runs`, {
          method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ run_id: finding.run_id }),
        });
      }
      const sub = await api<Submission & { warnings?: string[] }>(`/api/programs/${program.id}/submissions`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ run_id: finding.run_id, finding_id: finding.id }),
      });
      setCreated(sub);
      placed.reload();
      programs.reload();
    } catch (e) {
      setError(apiErrorMessage(e as Error));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="rounded-lg border border-line bg-surface p-4">
      <h2 className="mb-2 text-xs font-medium tracking-wide text-faint uppercase">Bounty submission</h2>
      {placed.data && placed.data.length > 0 && (
        <ul className="mb-3 space-y-1.5">
          {placed.data.map((s) => (
            <li key={s.id} className="flex flex-wrap items-center gap-2 text-sm">
              <SubmissionStatusBadge status={s.status} />
              <Link href={`/programs/${s.program_id}?sub=${s.id}`} className="hover:text-accent-text">{s.program_name}</Link>
            </li>
          ))}
        </ul>
      )}
      {created ? (
        <div className="space-y-2 text-sm">
          <p>Draft created.</p>
          {created.warnings && created.warnings.length > 0 && (
            <ul className="list-disc space-y-1 pl-5 text-xs text-medium-fg">
              {created.warnings.map((w, i) => <li key={i}>{w}</li>)}
            </ul>
          )}
          <Link href={`/programs/${programId}?sub=${created.id}`} className="text-accent-text hover:underline">Review and export the write-up</Link>
        </div>
      ) : programs.data && active.length === 0 ? (
        <p className="text-sm text-muted">
          No active programs. <Link href="/programs" className="text-accent-text hover:underline">Add the program</Link> this code belongs to first.
        </p>
      ) : (
        <div className="space-y-2">
          <select aria-label="Program" className={SELECT} value={programId} onChange={(e) => { setProgramId(e.target.value); setAssetId(""); setError(null); }}>
            <option value="">Choose a program…</option>
            {active.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
          </select>
          {program && !linked && (
            <div>
              <p className="mb-1 text-xs text-faint">This audit is not linked to the program yet. Which in-scope asset does it cover?</p>
              <select aria-label="In-scope asset" className={SELECT} value={assetId} onChange={(e) => setAssetId(e.target.value)}>
                <option value="">Choose an asset…</option>
                {program.assets.map((a) => <option key={a.id} value={a.id}>{a.value}{a.chain ? ` (${a.chain})` : ""}</option>)}
              </select>
            </div>
          )}
          <Button size="sm" onClick={draft} disabled={!program || busy || (!linked && !assetId)}>{busy ? "Drafting…" : "Draft submission"}</Button>
          {finding.tier !== "confirmed" && <p className="text-xs text-faint">No passing PoC yet: most programs require one for High and Critical.</p>}
          {error && <p className="text-xs text-critical-fg">{error}</p>}
        </div>
      )}
    </section>
  );
}
