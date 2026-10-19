"use client";

import { useState } from "react";
import { Button } from "@/components/button";
import { API_BASE, type FindingRow, type Triage } from "@/lib/api";

export const TRIAGE_LABEL: Record<Triage["status"], string> = {
  open: "Open",
  acknowledged: "Acknowledged",
  fixed: "Fixed",
  "accepted-risk": "Accepted risk",
  "false-positive": "False positive",
};

/** Human triage state of a finding: who decided what, kept as a history. */
export function TriagePanel({ finding, onSaved }: { finding: FindingRow; onSaved: () => void }) {
  const current = finding.triage ?? { status: "open", note: "", updated_at: null, history: [] };
  const [status, setStatus] = useState<Triage["status"]>(current.status);
  const [note, setNote] = useState(current.note ?? "");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function save() {
    setSaving(true);
    setError(null);
    try {
      const url = `${API_BASE}/api/runs/${encodeURIComponent(finding.run_id)}/findings/${encodeURIComponent(finding.id)}/triage`;
      const response = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status, note }),
      });
      if (!response.ok) throw new Error(`${response.status}: ${(await response.text()).slice(0, 200)}`);
      onSaved();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="rounded-lg border border-line bg-surface p-4 text-sm">
      <h2 className="mb-2 text-xs font-medium tracking-wide text-faint uppercase">Triage</h2>
      <label className="block text-xs text-muted" htmlFor="triage-status">Status</label>
      <select
        id="triage-status"
        value={status}
        onChange={(e) => setStatus(e.target.value as Triage["status"])}
        className="mt-1 w-full rounded-md border border-line bg-raised px-2 py-1.5"
      >
        {Object.entries(TRIAGE_LABEL).map(([value, label]) => (
          <option key={value} value={value}>{label}</option>
        ))}
      </select>
      <label className="mt-3 block text-xs text-muted" htmlFor="triage-note">Note</label>
      <textarea
        id="triage-note"
        value={note}
        onChange={(e) => setNote(e.target.value)}
        rows={3}
        placeholder="Why, fix commit, owner…"
        className="mt-1 w-full rounded-md border border-line bg-raised px-2 py-1.5"
      />
      <div className="mt-3 flex items-center gap-3">
        <Button size="sm" onClick={save} disabled={saving}>{saving ? "Saving…" : "Save"}</Button>
        {error && <span className="text-xs text-critical">{error}</span>}
      </div>
      {current.history.length > 0 && (
        <ol className="mt-4 space-y-1 border-t border-line pt-3 text-xs text-muted">
          {[...current.history].reverse().map((h, i) => (
            <li key={i}>
              <span className="font-medium text-fg">{TRIAGE_LABEL[h.status]}</span> · {new Date(h.at).toLocaleString()}
              {h.note && <span className="block text-faint">{h.note}</span>}
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
