"use client";

import { useEffect, useState } from "react";
import { Stat, StatGrid } from "@/components/stat";
import { api, type FamilySummary, type KbStats } from "@/lib/api";

type State = { stats: KbStats | null; families: FamilySummary[] | null; offline: boolean };

function compact(n: number) {
  return n >= 10_000 ? `${(n / 1000).toFixed(1).replace(/\.0$/, "")}k` : n.toLocaleString("en-US");
}

/** Knowledge-bank counts read from the API, with approximate fallbacks when it is offline. */
export function LiveStats() {
  const [state, setState] = useState<State>({ stats: null, families: null, offline: false });

  useEffect(() => {
    let cancelled = false;
    Promise.allSettled([api<KbStats>("/api/kb/stats"), api<FamilySummary[]>("/api/kb/families")]).then(([stats, families]) => {
      if (cancelled) return;
      setState({
        stats: stats.status === "fulfilled" ? stats.value : null,
        families: families.status === "fulfilled" ? families.value : null,
        offline: stats.status === "rejected",
      });
    });
    return () => {
      cancelled = true;
    };
  }, []);

  const { stats, families, offline } = state;
  const loading = !stats && !offline;
  const unique = stats ? stats.findings - stats.duplicates : null;
  const withCards = families?.filter((f) => f.has_cards).length;
  const familyTotal = families?.filter((f) => f.id !== "hygiene").length;
  const variants = families?.reduce((sum, f) => sum + f.variants, 0);

  return (
    <div>
      <StatGrid columns={4}>
        <Stat label="Past audit findings" value={unique !== null ? compact(unique) : loading ? "…" : "~42k"} />
        <Stat label="Real exploits" value={stats ? compact(stats.exploits) : loading ? "…" : "~900"} />
        <Stat
          label="Families with cards"
          value={withCards !== undefined && familyTotal ? `${withCards}/${familyTotal}` : loading ? "…" : "—"}
        />
        <Stat label="Heuristic variants" value={variants ? variants.toLocaleString("en-US") : loading ? "…" : "—"} />
      </StatGrid>
      {offline && (
        <p className="mt-3 text-xs text-faint">Knowledge-bank counts unavailable: the SCSI API is not reachable. Showing approximate figures.</p>
      )}
    </div>
  );
}
