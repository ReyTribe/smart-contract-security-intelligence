"use client";

import { useMemo, useState } from "react";
import { AppBody, AppHeader } from "@/components/app-page";
import { ButtonLink } from "@/components/button";
import { IconPlus } from "@/components/icons";
import { RunsTable } from "@/components/runs-table";
import { EmptyState, Loadable } from "@/components/states";
import { FilterChips } from "@/components/tabs";
import type { Run } from "@/lib/api";
import { isActive } from "@/lib/runs";
import { useApi } from "@/lib/use-api";

type KindFilter = "all" | "target" | "evaluation";

export default function AuditsPage() {
  const runs = useApi<Run[]>("/api/runs", 10000);
  const [kind, setKind] = useState<KindFilter>("all");
  const sorted = useMemo(
    () =>
      [...(runs.data ?? [])].sort(
        (a, b) => Number(isActive(b)) - Number(isActive(a)) || (b.created_at ?? "").localeCompare(a.created_at ?? ""),
      ),
    [runs.data],
  );
  const count = (k: KindFilter) => (k === "all" ? sorted.length : sorted.filter((r) => r.kind === k).length);

  return (
    <>
      <AppHeader
        title="Audits"
        description="Every run on this machine: targets fetched through the workbench and held-out evaluation runs. Open one for its pipeline, job log, findings and report."
        actions={
          <ButtonLink href="/audit/new">
            <IconPlus size={14} /> Start audit
          </ButtonLink>
        }
      />
      <AppBody className="space-y-4">
        <Loadable state={runs} errorTitle="Could not load runs">
          {(list) =>
            list.length === 0 ? (
              <EmptyState title="No runs yet" action={<ButtonLink href="/audit/new">Start audit</ButtonLink>}>
                Bring in a repository, an on-chain contract or a zip to get started.
              </EmptyState>
            ) : (
              <>
                <FilterChips<KindFilter>
                  label="Filter by kind"
                  value={kind}
                  onChange={setKind}
                  items={[
                    { value: "all", label: "All runs", count: count("all") },
                    { value: "target", label: "Targets", count: count("target") },
                    { value: "evaluation", label: "Held-out evaluations", count: count("evaluation") },
                  ]}
                />
                <RunsTable runs={sorted.filter((r) => kind === "all" || r.kind === kind)} />
              </>
            )
          }
        </Loadable>
      </AppBody>
    </>
  );
}
