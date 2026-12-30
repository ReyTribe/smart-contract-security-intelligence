import Link from "next/link";
import { TRIAGE_LABEL } from "@/components/triage-panel";
import { LaneBadge } from "@/components/recheck-panel";
import { PocBadge, SEVERITY_ORDER, SeverityBadge, TIER_ORDER, TierBadge, VerificationBadge, normalizeSeverity } from "@/components/badge";
import { TABLE } from "@/components/app-page";
import { IconSort } from "@/components/icons";
import type { FindingRow } from "@/lib/api";
import { STAGE_TITLE } from "@/lib/format";

export type SortKey = "title" | "severity" | "tier" | "verification" | "family" | "location" | "stage" | "poc" | "run";
export type Sort = { key: SortKey; dir: "asc" | "desc" };

export function findingHref(f: Pick<FindingRow, "run_id" | "id">) {
  return `/findings/${encodeURIComponent(f.run_id)}/${encodeURIComponent(f.id)}`;
}

const POC_ORDER = ["confirmed", "failed", "error", "not-attempted"];

function sortValue(f: FindingRow, key: SortKey): string | number {
  switch (key) {
    case "severity":
      return SEVERITY_ORDER.indexOf(normalizeSeverity(f.final_severity));
    case "tier":
      return TIER_ORDER.indexOf(f.tier);
    case "verification":
      return f.verification;
    case "family":
      return `${f.family}/${f.variant}`;
    case "location":
      return f.locations[0] ?? "~";
    case "stage":
      return f.discovery_stage;
    case "poc":
      return POC_ORDER.indexOf(f.poc_status) === -1 ? 99 : POC_ORDER.indexOf(f.poc_status);
    case "run":
      return f.run_label;
    default:
      return f.title.toLowerCase();
  }
}

export function sortFindings(rows: FindingRow[], sort: Sort) {
  const factor = sort.dir === "asc" ? 1 : -1;
  return [...rows].sort((a, b) => {
    const va = sortValue(a, sort.key);
    const vb = sortValue(b, sort.key);
    const primary = typeof va === "number" && typeof vb === "number" ? va - vb : String(va).localeCompare(String(vb));
    if (primary) return primary * factor;
    return (
      TIER_ORDER.indexOf(a.tier) - TIER_ORDER.indexOf(b.tier) ||
      SEVERITY_ORDER.indexOf(normalizeSeverity(a.final_severity)) - SEVERITY_ORDER.indexOf(normalizeSeverity(b.final_severity))
    );
  });
}

const COLUMNS: { key: SortKey; label: string; className?: string }[] = [
  { key: "title", label: "Finding" },
  { key: "severity", label: "Severity" },
  { key: "tier", label: "Tier" },
  { key: "verification", label: "Verification" },
  { key: "family", label: "Family / raised in" },
  { key: "location", label: "Location" },
  { key: "poc", label: "PoC" },
  { key: "run", label: "Run" },
];

export function FindingsTable({
  rows,
  sort,
  onSort,
  showRun = true,
  compact = false,
}: {
  rows: FindingRow[];
  sort?: Sort;
  onSort?: (key: SortKey) => void;
  showRun?: boolean;
  /** Fewer columns, for narrow panes (family and location move under the title). */
  compact?: boolean;
}) {
  const hidden = new Set<SortKey>([...(showRun ? [] : ["run" as const]), ...(compact ? (["family", "location"] as const) : [])]);
  const columns = COLUMNS.filter((c) => !hidden.has(c.key));
  const show = (k: SortKey) => !hidden.has(k);
  return (
    <div className={TABLE.wrap}>
      <table className={`${TABLE.table} ${compact ? "min-w-[720px]" : "min-w-[980px]"}`}>
        <thead className={TABLE.thead}>
          <tr>
            {columns.map((c) => {
              const active = sort?.key === c.key;
              return (
                <th
                  key={c.key}
                  scope="col"
                  className={TABLE.th}
                  aria-sort={active ? (sort?.dir === "asc" ? "ascending" : "descending") : undefined}
                >
                  {onSort ? (
                    <button type="button" onClick={() => onSort(c.key)} className={`inline-flex items-center gap-1 hover:text-fg ${active ? "text-fg" : ""}`}>
                      {c.label}
                      <IconSort size={12} dir={active ? sort?.dir : null} className={active ? "" : "opacity-40"} />
                    </button>
                  ) : (
                    c.label
                  )}
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody>
          {rows.map((f) => (
            <tr key={`${f.run_id}/${f.id}`} className={`${TABLE.tr} ${f.tier === "rejected" ? "text-muted" : ""}`}>
              <td className={`${TABLE.td} min-w-[15rem] ${compact ? "max-w-[19rem]" : "max-w-[22rem]"}`}>
                <Link href={findingHref(f)} className="line-clamp-2 font-medium hover:text-accent-text">
                  {f.title}
                </Link>
                <span className="font-mono text-xs text-faint">{f.id}</span>
                {f.contested && <span className="ml-2 text-xs text-medium-fg">contested</span>}
                {compact && (
                  <div className="mt-0.5 truncate font-mono text-xs text-faint" title={f.locations.join("\n")}>
                    {f.family}/{f.variant}
                    {f.locations[0] ? ` · ${f.locations[0]}` : ""}
                  </div>
                )}
              </td>
              <td className={TABLE.td}>
                <SeverityBadge severity={f.final_severity} />
                {f.severity_disputed && <div className="mt-1 text-xs text-faint">disputed</div>}
              </td>
              <td className={TABLE.td}>
                <div className="flex flex-wrap gap-1">
                  <TierBadge tier={f.tier} />
                  {(f.lane === "submit" || f.lane === "recheck") && <LaneBadge lane={f.lane} />}
                </div>
              </td>
              <td className={TABLE.td}>
                <VerificationBadge state={f.verification} />
              </td>
              {show("family") && (
                <td className={`${TABLE.td} font-mono text-xs`}>
                  <div className="max-w-[9rem] truncate" title={f.family}>{f.family}</div>
                  <div className="text-faint">{f.variant}</div>
                  <div className="font-sans text-faint" title="Stage that raised the finding">{STAGE_TITLE[f.discovery_stage] ?? f.discovery_stage}</div>
                </td>
              )}
              {show("location") && (
                <td className={`${TABLE.td} max-w-[9rem] font-mono text-xs`}>
                  <span className="block truncate" title={f.locations.join("\n")}>
                    {f.locations[0]?.split("/").pop() ?? "—"}
                  </span>
                  {f.locations.length > 1 && <span className="text-faint">+{f.locations.length - 1} more</span>}
                </td>
              )}
              <td className={TABLE.td}>
                <PocBadge status={f.poc_status} />
                {f.triage && f.triage.status !== "open" && (
                  <span
                    className={`mt-1 block text-xs ${
                      f.triage.status === "submitted"
                        ? "font-medium text-emerald-600 dark:text-emerald-400"
                        : "text-muted"
                    }`}
                    title={f.triage.note || undefined}
                  >
                    {f.triage.status === "submitted" ? "✓ " : ""}
                    {TRIAGE_LABEL[f.triage.status]}
                  </span>
                )}
              </td>
              {show("run") && (
                <td className={`${TABLE.td} max-w-[8.5rem]`}>
                  <Link href={`/audits/${encodeURIComponent(f.run_id)}`} className="block truncate text-xs text-muted hover:text-accent-text" title={f.run_id}>
                    {f.run_label}
                  </Link>
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
