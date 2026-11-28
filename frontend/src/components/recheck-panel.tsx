"use client";

import { useState } from "react";
import { Badge, type Tone } from "@/components/badge";
import { Button } from "@/components/button";
import { api, type FindingRow, type Lane } from "@/lib/api";
import { apiErrorMessage } from "@/lib/use-job";

export const LANE_LABEL: Record<Lane, string> = {
  submit: "Submit",
  recheck: "Recheck",
  lead: "Lead",
  rejected: "Rejected",
};

const LANE_TONE: Record<Lane, Tone> = { submit: "ok", recheck: "warn", lead: "muted", rejected: "neutral" };

const LANE_HELP: Record<Lane, string> = {
  submit: "Proven by a passing PoC, and nothing argues against it.",
  recheck: "The signals disagree or it is not proven yet: a recheck round gives it a fresh skeptic and a PoC attempt.",
  lead: "Low or informational. Kept for a human to look at.",
  rejected: "Refuted by a skeptic or a failed PoC. The reason is kept.",
};

export function LaneBadge({ lane }: { lane?: Lane }) {
  if (!lane) return null;
  return <Badge tone={LANE_TONE[lane]} title={LANE_HELP[lane]}>{LANE_LABEL[lane]}</Badge>;
}

/** Review lane of a finding, why it needs another look, and a way to ask for one. Nothing is ever dropped. */
export function RecheckPanel({ finding, onSaved }: { finding: FindingRow; onSaved: () => void }) {
  const lane = finding.lane ?? "lead";
  const reasons = finding.recheck_reasons ?? [];
  const requested = reasons.some((r) => r.startsWith("requested by a reviewer"));
  const [note, setNote] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function request() {
    setSaving(true);
    setError(null);
    try {
      await api(`/api/runs/${encodeURIComponent(finding.run_id)}/findings/${encodeURIComponent(finding.id)}/recheck`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ note }),
      });
      setNote("");
      onSaved();
    } catch (e) {
      setError(apiErrorMessage(e as Error));
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="rounded-lg border border-line bg-surface p-4 text-sm">
      <h2 className="mb-2 text-xs font-medium tracking-wide text-faint uppercase">Review lane</h2>
      <div className="flex flex-wrap items-center gap-2">
        <LaneBadge lane={lane} />
        {finding.rechecked && <span className="text-xs text-faint">rechecked once</span>}
        {typeof finding.validity === "number" && (
          <span className="text-xs text-muted" title="Noise filter: chance a contest judge would call it valid (advisory)">
            judge-valid {Math.round(finding.validity * 100)}%
          </span>
        )}
      </div>
      <p className="mt-2 text-xs text-muted">{LANE_HELP[lane]}</p>
      {reasons.length > 0 && (
        <ul className="mt-2 list-disc space-y-1 pl-4 text-xs">
          {reasons.map((r) => <li key={r}>{r}</li>)}
        </ul>
      )}
      {!requested && (
        <>
          <label className="mt-3 block text-xs text-muted" htmlFor="recheck-note">Ask for a recheck</label>
          <textarea
            id="recheck-note"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            rows={2}
            placeholder="What should the recheck look at? (optional)"
            className="mt-1 w-full rounded-md border border-field bg-raised px-2 py-1.5"
          />
          <div className="mt-2 flex items-center gap-3">
            <Button size="sm" variant="secondary" onClick={request} disabled={saving}>
              {saving ? "Queuing…" : "Queue recheck"}
            </Button>
            {error && <span role="alert" className="text-xs text-critical-fg">{error}</span>}
          </div>
        </>
      )}
      {requested && (
        <p className="mt-3 text-xs text-muted">
          Queued. Run the recheck round from the target page to give it a fresh skeptic and a PoC attempt.
        </p>
      )}
    </section>
  );
}

/** Findings still waiting for a recheck round: in the recheck lane and not rechecked yet, or asked for again. */
export function pendingRecheck(findings: FindingRow[]): FindingRow[] {
  return findings.filter((f) => f.lane === "recheck"
    && (!f.rechecked || (f.recheck_reasons ?? []).some((r) => r.startsWith("requested by a reviewer"))));
}

/** Start one recheck round for a target: a fresh skeptic and a PoC attempt for every queued finding. */
export function RecheckRound({ targetId, pending, onStarted }: {
  targetId: string;
  pending: FindingRow[];
  onStarted: (jobId: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function start() {
    setBusy(true);
    setError(null);
    try {
      const { job_id } = await api<{ job_id: string }>(`/api/targets/${encodeURIComponent(targetId)}/recheck`, { method: "POST" });
      onStarted(job_id);
    } catch (e) {
      setError(apiErrorMessage(e as Error));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="space-y-2 text-xs">
      <p className="leading-relaxed text-muted">
        {pending.length} finding{pending.length === 1 ? "" : "s"} waiting. Each gets a fresh skeptic and a PoC attempt, then the
        report is rewritten. Nothing is dropped.
      </p>
      <ul className="space-y-0.5 font-mono">
        {pending.map((f) => <li key={f.id} className="break-all">{f.id} <span className="font-sans text-faint">{f.title}</span></li>)}
      </ul>
      <Button size="sm" onClick={start} disabled={busy}>{busy ? "Starting…" : "Run recheck round"}</Button>
      {error && <p className="text-critical-fg">{error}</p>}
    </div>
  );
}
