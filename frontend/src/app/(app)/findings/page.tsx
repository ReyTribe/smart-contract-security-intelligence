"use client";

import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useMemo } from "react";
import { AppBody, AppHeader } from "@/components/app-page";
import { SEVERITY_LABEL, SEVERITY_ORDER, TIER_LABEL, TIER_ORDER, VERIFICATION_STATE_LABEL, normalizeSeverity } from "@/components/badge";
import { FindingsTable, sortFindings, type SortKey } from "@/components/findings-table";
import { EmptyState, Loadable, SkeletonRows } from "@/components/states";
import { TRIAGE_LABEL } from "@/components/triage-panel";
import { LANE_LABEL } from "@/components/recheck-panel";
import type { FindingRow, Lane } from "@/lib/api";
import { useApi } from "@/lib/use-api";

const FIELD =
  "h-8 min-w-0 rounded-md border border-field bg-surface px-2 text-sm text-fg placeholder:text-faint focus-visible:border-accent";

const LANE_ORDER: Lane[] = ["submit", "recheck", "lead", "rejected"];

type FilterKey = "severity" | "tier" | "lane" | "family" | "verification" | "run" | "poc" | "source" | "triage";
const FILTER_KEYS: FilterKey[] = ["severity", "tier", "lane", "family", "verification", "run", "poc", "source", "triage"];
const SOURCE_LABEL: Record<string, string> = { target: "Your audits", evaluation: "Evaluations" };

function valueOf(f: FindingRow, key: FilterKey): string {
  switch (key) {
    case "severity":
      return normalizeSeverity(f.final_severity);
    case "tier":
      return f.tier;
    case "lane":
      return f.lane ?? "lead";
    case "family":
      return f.family;
    case "verification":
      return f.verification;
    case "run":
      return f.run_id;
    case "poc":
      return f.poc_status;
    case "source":
      return f.run_kind;
    case "triage":
      return f.triage?.status ?? "open";
  }
}

export default function Page() {
  return (
    <Suspense fallback={<AppBody><SkeletonRows rows={10} /></AppBody>}>
      <FindingsExplorer />
    </Suspense>
  );
}

function FindingsExplorer() {
  const findings = useApi<FindingRow[]>("/api/findings");
  const router = useRouter();
  const pathname = usePathname();
  const params = useSearchParams();

  const q = params.get("q") ?? "";
  const filters = useMemo(() => {
    const out: Partial<Record<FilterKey, string[]>> = {};
    FILTER_KEYS.forEach((k) => {
      const v = params.get(k);
      if (v) out[k] = v.split(",");
    });
    return out;
  }, [params]);
  const sortKey = (params.get("sort") as SortKey | null) ?? "tier";
  const sortDir = params.get("dir") === "desc" ? "desc" : "asc";

  function update(next: Record<string, string | null>) {
    const sp = new URLSearchParams(params.toString());
    for (const [k, v] of Object.entries(next)) {
      if (v) sp.set(k, v);
      else sp.delete(k);
    }
    const qs = sp.toString();
    router.replace(qs ? `${pathname}?${qs}` : pathname, { scroll: false });
  }

  const all = useMemo(() => findings.data ?? [], [findings.data]);
  const options = useMemo(() => {
    const uniq = (k: FilterKey) => [...new Set(all.map((f) => valueOf(f, k)))].sort();
    const runs = new Map(all.map((f) => [f.run_id, f.run_label]));
    return {
      severity: SEVERITY_ORDER.map((s) => ({ value: s, label: SEVERITY_LABEL[s] })),
      tier: TIER_ORDER.map((t) => ({ value: t, label: TIER_LABEL[t] })),
      lane: LANE_ORDER.map((l) => ({ value: l, label: LANE_LABEL[l] })),
      family: uniq("family").map((v) => ({ value: v, label: v })),
      verification: uniq("verification").map((v) => ({ value: v, label: VERIFICATION_STATE_LABEL[v] ?? v })),
      run: [...runs].map(([value, label]) => ({ value, label })),
      poc: uniq("poc").map((v) => ({ value: v, label: v === "not-attempted" ? "not attempted" : v })),
      source: uniq("source").map((v) => ({ value: v, label: SOURCE_LABEL[v] ?? v })),
      triage: (Object.keys(TRIAGE_LABEL) as (keyof typeof TRIAGE_LABEL)[]).map((v) => ({ value: v, label: TRIAGE_LABEL[v] })),
    };
  }, [all]);

  const shown = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const rows = all.filter((f) => {
      for (const [k, values] of Object.entries(filters) as [FilterKey, string[]][]) {
        if (!values.includes(valueOf(f, k))) return false;
      }
      if (!needle) return true;
      return [f.title, f.id, f.family, f.variant, f.description, f.impact, ...f.locations].join("\n").toLowerCase().includes(needle);
    });
    return sortFindings(rows, { key: sortKey, dir: sortDir });
  }, [all, filters, q, sortKey, sortDir]);

  const active = Object.keys(filters).length + (q ? 1 : 0);

  const select = (key: FilterKey, label: string) => {
    const current = filters[key]?.join(",") ?? "";
    const opts = options[key];
    const custom = current && !opts.some((o) => o.value === current);
    return (
      <label className="flex min-w-0 flex-col gap-1 text-xs text-faint">
        {label}
        <select className={FIELD} value={current} onChange={(e) => update({ [key]: e.target.value || null })}>
          <option value="">Any</option>
          {custom && <option value={current}>{current.split(",").join(" or ")}</option>}
          {opts.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label} ({all.filter((f) => valueOf(f, key) === o.value).length})
            </option>
          ))}
        </select>
      </label>
    );
  };

  return (
    <>
      <AppHeader
        title="Findings"
        description="Every finding across all runs (targets and held-out evaluations), after merging duplicates. Rejected findings stay listed with the skeptic's reason; filter by tier to hide them. Filters are kept in the URL."
      />
      <AppBody className="space-y-4">
        <Loadable state={findings} skeleton={<SkeletonRows rows={10} />} errorTitle="Could not load findings">
          {() => (
            <>
              <div className="grid grid-cols-2 gap-3 rounded-lg border border-line bg-surface p-3 sm:grid-cols-4 xl:grid-cols-[minmax(14rem,2fr)_repeat(9,minmax(0,1fr))_auto]">
                <label className="col-span-2 flex min-w-0 flex-col gap-1 text-xs text-faint sm:col-span-4 xl:col-span-1">
                  Search
                  <input
                    type="search"
                    className={FIELD}
                    placeholder="Title, id, location, description…"
                    defaultValue={q}
                    onChange={(e) => update({ q: e.target.value || null })}
                  />
                </label>
                {select("source", "Source")}
                {select("severity", "Final severity")}
                {select("tier", "Tier")}
                {select("lane", "Review lane")}
                {select("verification", "Verification")}
                {select("poc", "PoC status")}
                {select("family", "Family")}
                {select("run", "Run")}
                {select("triage", "Your triage")}
                <div className="flex items-end">
                  <button
                    type="button"
                    disabled={!active}
                    onClick={() => router.replace(pathname, { scroll: false })}
                    className="h-8 rounded-md px-2 text-sm text-accent-text hover:underline disabled:text-faint disabled:no-underline"
                  >
                    Clear
                  </button>
                </div>
              </div>
              <p className="num text-xs text-muted">
                Showing {shown.length} of {all.length} findings{active ? ` (${active} filter${active > 1 ? "s" : ""})` : ""}. A passing PoC
                demonstrates that specific impact, not overall safety.
              </p>
              {shown.length === 0 ? (
                <EmptyState title={all.length ? "No findings match these filters" : "No findings yet"}>
                  {all.length ? "Clear a filter to widen the search." : "Findings appear once a run reaches the investigate stage."}
                </EmptyState>
              ) : (
                <FindingsTable
                  rows={shown}
                  sort={{ key: sortKey, dir: sortDir }}
                  onSort={(key) => update({ sort: key, dir: key === sortKey && sortDir === "asc" ? "desc" : null })}
                />
              )}
            </>
          )}
        </Loadable>
      </AppBody>
    </>
  );
}
