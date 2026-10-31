"use client";

import { AppBody, AppHeader, Metric, SectionTitle, TABLE } from "@/components/app-page";
import { Badge } from "@/components/badge";
import { Loadable, SkeletonTiles } from "@/components/states";
import { API_BASE, type SystemInfo } from "@/lib/api";
import { useApi } from "@/lib/use-api";

const KB_LABEL: Record<string, string> = {
  findings: "Audit findings (incl. duplicates)",
  duplicates: "Duplicates",
  exploits: "Exploits",
  exploits_with_poc: "Exploits with PoC",
  checklist: "Checklist items",
  documents: "Documents",
};

export default function SystemPage() {
  const system = useApi<SystemInfo>("/api/system");
  return (
    <>
      <AppHeader
        title="System"
        description={
          <>
            Tooling and data on this machine, as reported by the API at <span className="font-mono">{API_BASE}</span> when this page loaded.
          </>
        }
        actions={
          <button type="button" onClick={system.reload} className="text-sm text-accent-text hover:underline">
            Refresh
          </button>
        }
      />
      <AppBody>
        <Loadable state={system} skeleton={<SkeletonTiles count={8} />} errorTitle="Could not load system status">
          {(s) => (
            <div className="space-y-8">
              <section>
                <SectionTitle title="Privacy" />
                <p className="rounded-lg border border-line bg-surface px-4 py-3 text-sm leading-relaxed">{s.privacy}</p>
              </section>

              <section>
                <SectionTitle title="Tools" hint="Versions reported by forge --version and claude --version" />
                <div className={TABLE.wrap}>
                  <table className={`${TABLE.table} min-w-0`}>
                    <thead className={TABLE.thead}>
                      <tr>
                        <th scope="col" className={TABLE.th}>Tool</th>
                        <th scope="col" className={TABLE.th}>Used for</th>
                        <th scope="col" className={TABLE.th}>Version</th>
                      </tr>
                    </thead>
                    <tbody>
                      {[
                        ["Foundry (forge)", "builds, invariant fuzzing, proofs of concept", s.tools.forge, false],
                        ["Claude Code", "running the /scsi-audit agents", s.tools.claude, false],
                        ["Halmos", "symbolic checks of arithmetic and invariant properties", s.tools.halmos ?? null, true],
                        ["Echidna", "second, coverage-guided invariant fuzzer", s.tools.echidna ?? null, true],
                        ["heimdall-rs", "decompiling contracts that have no verified source (approximate code + control-flow graph)", s.tools.heimdall ?? null, true],
                      ].map(([name, use, version, optional]) => (
                        <tr key={name as string} className={TABLE.tr}>
                          <td className={`${TABLE.td} font-medium`}>{name as string}</td>
                          <td className={`${TABLE.td} text-muted`}>{use as string}</td>
                          <td className={TABLE.td}>
                            {version ? <span className="font-mono text-xs">{version as string}</span> : <Badge tone={optional ? "muted" : "critical"}>{optional ? "optional, not installed" : "not found"}</Badge>}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>

              <section>
                <SectionTitle title="Heuristic cards" hint="Validated by the API on each request" />
                <div className="grid grid-cols-2 gap-3 lg:grid-cols-3">
                  <Metric label="Families with cards" value={s.cards.families} />
                  <Metric label="Variants" value={s.cards.variants} />
                  <Metric
                    label="Families with validation errors"
                    value={s.cards.with_errors.length}
                    tone={s.cards.with_errors.length ? "critical" : "ok"}
                    scope={s.cards.with_errors.length ? s.cards.with_errors.join(", ") : "all cards valid"}
                  />
                </div>
              </section>

              <section>
                <SectionTitle title="Knowledge bank" hint="Static data; changes only when the bank is rebuilt" />
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
                  {Object.entries(s.knowledge_bank).map(([k, v]) => (
                    <Metric key={k} label={KB_LABEL[k] ?? k} value={v.toLocaleString("en-US")} />
                  ))}
                </div>
              </section>

              <section>
                <SectionTitle title="Jobs" hint="All background jobs recorded in data/jobs" />
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
                  {Object.entries(s.jobs).map(([k, v]) => (
                    <Metric
                      key={k}
                      label={k}
                      value={v}
                      tone={v && (k === "failed" || k === "interrupted") ? "critical" : v && k === "running" ? "accent" : undefined}
                    />
                  ))}
                </div>
              </section>
            </div>
          )}
        </Loadable>
      </AppBody>
    </>
  );
}
