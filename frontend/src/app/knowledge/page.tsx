"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { Badge, Button, Card } from "@/components/ui";
import { api } from "@/lib/api";

type Family = { id: string; name: string; scope: string; variants: number; has_cards: boolean };
type Hit = { kind: string; uid: string | null; title: string; severity: string | null; firm: string | null; protocol: string | null; report_date: string | null; url: string | null; tags: string[] | null };

export default function Knowledge() {
  const [families, setFamilies] = useState<Family[]>([]);
  const [q, setQ] = useState("");
  const [severity, setSeverity] = useState("");
  const [hits, setHits] = useState<Hit[] | null>(null);

  useEffect(() => { api<Family[]>("/api/kb/families").then(setFamilies).catch(() => undefined); }, []);

  async function search() {
    const params = new URLSearchParams({ q, limit: "30" });
    if (severity) params.append("severity", severity);
    setHits(await api<Hit[]>(`/api/kb/search?${params}`));
  }

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold">Knowledge bank</h1>
      <Card title="Search past findings, exploits and checklist items">
        <div className="flex gap-2">
          <input className="flex-1 rounded-md border border-slate-300 px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950"
            placeholder="e.g. first depositor donation share price" value={q} onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && search()} />
          <select className="rounded-md border border-slate-300 px-2 text-sm dark:border-slate-700 dark:bg-slate-950" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">any severity</option>
            {["critical", "high", "medium", "low"].map((s) => <option key={s}>{s}</option>)}
          </select>
          <Button onClick={search}>Search</Button>
        </div>
        {hits && (
          <ul className="mt-4 space-y-2 text-sm">
            {hits.length === 0 && <li className="text-slate-500">No matches.</li>}
            {hits.map((h, i) => (
              <li key={(h.uid ?? h.title) + i} className="rounded-md border border-slate-200 p-3 dark:border-slate-800">
                <div className="flex items-center gap-2">
                  <Badge>{h.kind}</Badge>{h.severity && <Badge tone={h.severity}>{h.severity}</Badge>}
                  <span className="font-medium">{h.title}</span>
                </div>
                <div className="mt-1 text-xs text-slate-500">{[h.firm, h.protocol, h.report_date].filter(Boolean).join(" / ")}
                  {h.url && <> · <a className="text-indigo-600" href={h.url} target="_blank" rel="noreferrer">source</a></>}</div>
              </li>
            ))}
          </ul>
        )}
      </Card>
      <Card title="Vulnerability families">
        <div className="grid gap-3 md:grid-cols-2">
          {families.filter((f) => f.id !== "hygiene").map((f) => (
            <Link key={f.id} href={`/knowledge/${f.id}`} className="rounded-md border border-slate-200 p-3 hover:border-indigo-400 dark:border-slate-800">
              <div className="flex items-center justify-between"><span className="font-medium">{f.name}</span>
                {f.has_cards ? <Badge tone="low">{f.variants} variants</Badge> : <Badge>pending</Badge>}</div>
              <p className="mt-1 text-xs text-slate-500">{f.scope}</p>
            </Link>
          ))}
        </div>
      </Card>
    </div>
  );
}
