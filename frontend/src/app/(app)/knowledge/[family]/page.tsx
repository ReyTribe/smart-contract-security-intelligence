"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { Badge, SEVERITY_ORDER, SeverityBadge, normalizeSeverity, type Severity } from "@/components/badge";
import { AppBody, AppHeader } from "@/components/app-page";
import { EmptyState, ErrorState, SkeletonRows } from "@/components/states";
import { FilterChips } from "@/components/tabs";
import { api, kbItemHref, type HeuristicFamily, type HeuristicVariant } from "@/lib/api";

function List({ title, items, ordered = false }: { title: string; items?: string[]; ordered?: boolean }) {
  if (!items?.length) return null;
  const Tag = ordered ? "ol" : "ul";
  return (
    <div>
      <h4 className="text-xs font-medium tracking-wide text-faint uppercase">{title}</h4>
      <Tag className={`mt-1.5 space-y-1 pl-5 text-sm leading-relaxed ${ordered ? "list-decimal" : "list-disc"}`}>
        {items.map((item, i) => <li key={i} className="break-words">{item}</li>)}
      </Tag>
    </div>
  );
}

function Text({ title, children }: { title: string; children?: string }) {
  if (!children) return null;
  return (
    <div>
      <h4 className="text-xs font-medium tracking-wide text-faint uppercase">{title}</h4>
      <p className="mt-1.5 text-sm leading-relaxed whitespace-pre-line break-words">{children}</p>
    </div>
  );
}

function VariantCard({ v }: { v: HeuristicVariant }) {
  return (
    <details className="group rounded-lg border border-line bg-surface">
      <summary className="flex cursor-pointer items-start gap-3 rounded-lg p-4 hover:bg-raised/60">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <SeverityBadge severity={v.severity} />
            {v.incidents?.length ? <Badge tone="muted">{v.incidents.length} real exploit{v.incidents.length > 1 ? "s" : ""}</Badge> : null}
            <span className="ml-auto font-mono text-xs text-faint">{v.id}</span>
          </div>
          <h3 className="mt-2 font-medium break-words">{v.name}</h3>
          <p className="mt-1 text-sm leading-relaxed text-muted break-words">{v.root_cause}</p>
        </div>
        <svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true"
          className="mt-1 shrink-0 text-faint transition-transform group-open:rotate-180">
          <path d="m4 6 4 4 4-4" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </summary>
      <div className="space-y-5 border-t border-line p-4 sm:p-5">
        <List title="Questions to ask while reading code" items={v.questions} />
        <List title="Code signals" items={v.code_signals} />
        <List title="Preconditions" items={v.preconditions} />
        <List title="When it is not a bug" items={v.false_positive_guards} />
        <Text title="Invariant">{v.invariant}</Text>
        <Text title="Exploit scenario">{v.exploit_scenario}</Text>
        <List title="Proof of concept recipe" items={v.poc_recipe} ordered />
        <Text title="Fix">{v.fix}</Text>
        {v.incidents?.length ? (
          <div>
            <h4 className="text-xs font-medium tracking-wide text-faint uppercase">Real exploits</h4>
            <ul className="mt-2 space-y-2">
              {v.incidents.map((inc) => (
                <li key={inc.uid} className="rounded-md border border-line bg-raised px-3 py-2.5">
                  <Link href={kbItemHref(inc.uid)} className="font-mono text-xs break-all text-accent-text hover:underline">{inc.uid}</Link>
                  {inc.note && <p className="mt-1 text-sm leading-relaxed text-muted">{inc.note}</p>}
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        {(v.protocol_types?.length || v.examples?.length) ? (
          <div className="space-y-1 border-t border-line pt-4 text-xs text-muted">
            {v.protocol_types?.length ? <p>Protocol types: {v.protocol_types.join(", ")}</p> : null}
            {v.examples?.length ? (
              <p className="break-all">
                Examples:{" "}
                {v.examples.map((ex, i) => (
                  <span key={ex}>
                    {i > 0 && ", "}
                    <Link href={kbItemHref(ex)} className="font-mono text-accent-text hover:underline">{ex}</Link>
                  </span>
                ))}
              </p>
            ) : null}
          </div>
        ) : null}
      </div>
    </details>
  );
}

export default function FamilyPage() {
  const { family } = useParams<{ family: string }>();
  const [data, setData] = useState<HeuristicFamily | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [severity, setSeverity] = useState<Severity | "all">("all");

  useEffect(() => {
    api<HeuristicFamily>(`/api/kb/heuristics/${family}`)
      .then(setData)
      .catch((e: Error) => setError(e.message));
  }, [family]);

  const counts = useMemo(() => {
    const out: Partial<Record<Severity, number>> = {};
    data?.variants.forEach((v) => {
      const s = normalizeSeverity(v.severity);
      out[s] = (out[s] ?? 0) + 1;
    });
    return out;
  }, [data]);

  if (!data)
    return (
      <>
        <AppHeader title={<span className="font-mono">{family}</span>} />
        <AppBody>
          {error ? (
            error.startsWith("404") ? (
              <EmptyState title="No heuristic cards for this family yet" />
            ) : (
              <ErrorState title="Could not load this family" error={error} onRetry={() => location.reload()} />
            )
          ) : (
            <SkeletonRows rows={8} />
          )}
        </AppBody>
      </>
    );

  const shown = data.variants.filter((v) => severity === "all" || normalizeSeverity(v.severity) === severity);

  return (
    <>
      <AppHeader title={data.family} description={data.summary}>
        {data.specialist_brief && (
          <div className="mt-4 max-w-3xl rounded-lg border border-line bg-surface p-4">
            <h2 className="text-xs font-medium tracking-wide text-faint uppercase">Specialist brief</h2>
            <p className="mt-1.5 text-sm leading-relaxed">{data.specialist_brief}</p>
          </div>
        )}
      </AppHeader>
      <AppBody className="space-y-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <h2 className="num text-sm font-semibold">{data.variants.length} variants</h2>
          <FilterChips<Severity | "all">
            label="Filter by severity"
            value={severity}
            onChange={setSeverity}
            items={[
              { value: "all", label: "All" },
              ...SEVERITY_ORDER.filter((s) => counts[s]).map((s) => ({ value: s, label: s[0].toUpperCase() + s.slice(1), count: counts[s] })),
            ]}
          />
        </div>
        <ul className="space-y-3">
          {shown.map((v) => (
            <li key={v.id}>
              <VariantCard v={v} />
            </li>
          ))}
        </ul>
      </AppBody>
    </>
  );
}
