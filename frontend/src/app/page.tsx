"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { Badge, Card, Stat } from "@/components/ui";
import { api, type Target } from "@/lib/api";

type Stats = { findings: number; duplicates: number; reports: number; exploits: number; checklist: number };
type Family = { id: string; variants: number; has_cards: boolean };

export default function Dashboard() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [families, setFamilies] = useState<Family[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([api<Stats>("/api/kb/stats"), api<Family[]>("/api/kb/families"), api<Target[]>("/api/targets")])
      .then(([s, f, t]) => { setStats(s); setFamilies(f); setTargets(t); })
      .catch((e: Error) => setError(e.message));
  }, []);

  const variants = families.reduce((sum, f) => sum + f.variants, 0);
  const withCards = families.filter((f) => f.has_cards).length;

  return (
    <div className="space-y-8">
      <div className="flex items-end justify-between">
        <div>
          <h1 className="text-2xl font-semibold">Dashboard</h1>
          <p className="text-sm text-slate-500">Knowledge bank and audit targets</p>
        </div>
        <Link href="/new" className="rounded-md bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500">
          New audit
        </Link>
      </div>
      {error && <p className="text-sm text-red-600">API unreachable ({error}). Start it with: uvicorn src.web.api:app --port 8000</p>}
      <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
        <Stat label="Unique findings" value={stats ? (stats.findings - stats.duplicates).toLocaleString() : "…"} />
        <Stat label="Audit reports" value={stats?.reports.toLocaleString() ?? "…"} />
        <Stat label="Real exploits" value={stats?.exploits.toLocaleString() ?? "…"} />
        <Stat label="Families with cards" value={families.length ? `${withCards}/${families.length - 1}` : "…"} />
        <Stat label="Heuristic variants" value={variants || "…"} />
      </div>
      <Card title="Targets">
        {targets.length === 0 ? (
          <p className="text-sm text-slate-500">No targets yet. Start a <Link className="text-indigo-600" href="/new">new audit</Link>.</p>
        ) : (
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase text-slate-500">
              <tr><th className="py-2">Target</th><th>Source</th><th>Build</th><th>Status</th><th>Findings</th></tr>
            </thead>
            <tbody>
              {targets.map((t) => (
                <tr key={t.id} className="border-t border-slate-100 dark:border-slate-800">
                  <td className="py-2"><Link className="text-indigo-600 hover:underline" href={`/targets/${t.id}`}>{t.id}</Link></td>
                  <td className="max-w-xs truncate font-mono text-xs">{t.kind}: {t.origin}</td>
                  <td>{t.build_ok ? <Badge tone="low">ok</Badge> : <Badge tone="critical">failed</Badge>}</td>
                  <td>{t.audit.report ? "audited" : t.audit.recon ? "recon done" : "fetched"}</td>
                  <td className="space-x-1">
                    {t.audit.tiers?.confirmed ? <Badge tone="high">{t.audit.tiers.confirmed} confirmed</Badge> : null}
                    {t.audit.tiers?.likely ? <Badge tone="medium">{t.audit.tiers.likely} likely</Badge> : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}
