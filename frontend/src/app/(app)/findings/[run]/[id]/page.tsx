"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import type { ReactNode } from "react";
import { AppBody, AppHeader, Field, SectionTitle } from "@/components/app-page";
import { Badge, PocBadge, SeverityBadge, TIER_LABEL, TierBadge, VerificationBadge } from "@/components/badge";
import { CodeEvidence } from "@/components/code-evidence";
import { findingHref } from "@/components/findings-table";
import { EmptyState, ErrorState, Skeleton, SkeletonRows } from "@/components/states";
import { kbItemHref, type FindingRow } from "@/lib/api";
import { STAGE_TITLE } from "@/lib/format";
import { useApi } from "@/lib/use-api";
import { SubmitToProgram } from "@/components/submit-to-program";
import { TriagePanel } from "@/components/triage-panel";
import { RecheckPanel } from "@/components/recheck-panel";

function Block({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="rounded-lg border border-line bg-surface p-4">
      <h2 className="mb-2 text-xs font-medium tracking-wide text-faint uppercase">{title}</h2>
      <div className="text-sm leading-relaxed">{children}</div>
    </section>
  );
}

type Step = { label: string; state: "ok" | "warn" | "bad" | "none"; body: ReactNode };

function trail(f: FindingRow): Step[] {
  const verdict = f.verdict;
  return [
    {
      label: "Raised",
      state: "ok",
      body: (
        <>
          by the <span className="font-mono">{f.family}</span> agent (variant <span className="font-mono">{f.variant}</span>) during{" "}
          {STAGE_TITLE[f.discovery_stage] ?? f.discovery_stage}; claimed severity {f.severity}, confidence {f.confidence}.
        </>
      ),
    },
    {
      label: "Merged",
      state: f.also_found_by.length ? "ok" : "none",
      body: f.also_found_by.length ? (
        <>
          with {f.also_found_by.length} duplicate{f.also_found_by.length > 1 ? "s" : ""} from other agents:{" "}
          <span className="font-mono text-xs break-all">{f.also_found_by.join(", ")}</span>
        </>
      ) : (
        "No other agent reported the same root cause."
      ),
    },
    {
      label: "Skeptic",
      state: !verdict ? "warn" : verdict.verdict === "valid" ? "ok" : verdict.verdict === "needs-poc" ? "warn" : "bad",
      body: verdict ? (
        <>
          verdict <span className="font-medium">{verdict.verdict}</span>
          {verdict.severity ? `, severity ${verdict.severity}` : ""}.
        </>
      ) : (
        "Not reviewed by a skeptic."
      ),
    },
    {
      label: "PoC",
      state: f.poc_status === "confirmed" ? "ok" : f.poc_status === "not-attempted" ? "none" : "bad",
      body: f.poc ? (
        <>
          {f.poc.status}
          {f.poc.test && (
            <>
              {" "}
              (<span className="font-mono text-xs break-all">{f.poc.test}</span>)
            </>
          )}
        </>
      ) : (
        "Not attempted."
      ),
    },
    {
      label: "Tier",
      state: f.tier === "confirmed" ? "ok" : f.tier === "rejected" ? "bad" : "none",
      body: (
        <>
          {TIER_LABEL[f.tier]}, final severity {f.final_severity}
          {f.severity_disputed ? " (severity disputed: hunter claimed medium or higher, skeptic graded it lower)" : ""}
          {f.contested ? " (contested: several hunters raised it but a skeptic rejected it; it stays reportable until a PoC settles it)" : ""}.
        </>
      ),
    },
  ];
}

const DOT: Record<Step["state"], string> = { ok: "bg-ok", warn: "bg-medium", bad: "bg-critical", none: "bg-line-strong" };

export default function FindingPage() {
  const { run, id } = useParams<{ run: string; id: string }>();
  const runId = decodeURIComponent(run);
  const findingId = decodeURIComponent(id);
  const rows = useApi<FindingRow[]>(`/api/runs/${encodeURIComponent(runId)}/findings`);
  const f = rows.data?.find((x) => x.id === findingId);

  if (!f)
    return (
      <>
        <AppHeader title={<span className="font-mono text-lg">{findingId}</span>} />
        <AppBody>
          {rows.error ? (
            <ErrorState title="Could not load this run's findings" error={rows.error} onRetry={rows.reload} />
          ) : rows.data ? (
            <EmptyState title="Finding not found" action={<Link href="/findings" className="text-sm text-accent-text hover:underline">All findings</Link>}>
              Run <span className="font-mono">{runId}</span> has no finding <span className="font-mono">{findingId}</span>.
            </EmptyState>
          ) : (
            <div className="space-y-3">
              <Skeleton className="h-20" />
              <SkeletonRows rows={6} />
            </div>
          )}
        </AppBody>
      </>
    );

  return (
    <>
      <AppHeader
        meta={
          <>
            <SeverityBadge severity={f.final_severity} />
            <TierBadge tier={f.tier} />
            <VerificationBadge state={f.verification} />
            {!f.verification.startsWith("poc-") && <PocBadge status={f.poc_status} />}
            {f.severity_disputed && <Badge tone="warn">severity disputed</Badge>}
            {f.contested && <Badge tone="warn">contested</Badge>}
          </>
        }
        title={f.title}
      >
        <dl className="mt-4 grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-4 xl:grid-cols-6">
          <Field label="Finding id" mono>{f.id}</Field>
          <Field label="Run">
            <Link href={`/audits/${encodeURIComponent(f.run_id)}`} className="text-accent-text hover:underline">{f.run_label}</Link>
            {f.run_kind === "evaluation" && <span className="text-faint"> (held-out)</span>}
          </Field>
          <Field label="Family / variant" mono>
            <Link href={`/knowledge/${f.family}`} className="hover:text-accent-text">{f.family}</Link> / {f.variant}
          </Field>
          <Field label="Claimed severity">{f.severity}</Field>
          <Field label="Confidence">{f.confidence}</Field>
          <Field label="Raised in">{STAGE_TITLE[f.discovery_stage] ?? f.discovery_stage}</Field>
        </dl>
      </AppHeader>
      <AppBody className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_24rem]">
        <div className="min-w-0 space-y-4">
          {f.tier === "rejected" && (
            <p className="tone-muted rounded-lg border px-4 py-3 text-sm">
              Rejected findings are kept so they can be reviewed and overruled. The reason is in the skeptic verdict below.
            </p>
          )}
          {f.description && (
            <Block title="Summary">
              <p className="whitespace-pre-wrap">{f.description}</p>
            </Block>
          )}
          {f.locations.length > 0 && <CodeEvidence runId={f.run_id} locations={f.locations} />}
          {f.preconditions.length > 0 && (
            <Block title="Preconditions">
              <ul className="list-disc space-y-1 pl-5">
                {f.preconditions.map((p, i) => <li key={i}>{p}</li>)}
              </ul>
            </Block>
          )}
          {f.attack_path.length > 0 && (
            <Block title="Attack path">
              <ol className="list-decimal space-y-1.5 pl-5 marker:font-mono marker:text-faint">
                {f.attack_path.map((s, i) => <li key={i}>{s}</li>)}
              </ol>
            </Block>
          )}
          {f.impact && <Block title="Impact"><p className="whitespace-pre-wrap">{f.impact}</p></Block>}
          {f.recommendation && <Block title="Recommendation"><p className="whitespace-pre-wrap">{f.recommendation}</p></Block>}
          <Block title="Skeptic verdict">
            {f.verdict ? (
              <>
                <p className="mb-1.5">
                  <span className="font-medium">{f.verdict.verdict}</span>
                  {f.verdict.severity ? ` · severity ${f.verdict.severity}` : ""}
                </p>
                {f.verdict.reason && <p className="whitespace-pre-wrap text-muted">{f.verdict.reason}</p>}
              </>
            ) : (
              <p className="text-muted">No skeptic verdict recorded.</p>
            )}
          </Block>
          <Block title="Proof of concept">
            {f.poc ? (
              <>
                <div className="flex flex-wrap items-center gap-2">
                  <PocBadge status={f.poc.status} />
                  {f.poc.test && <code className="font-mono text-xs break-all">{f.poc.test}</code>}
                </div>
                {f.poc.notes && <p className="mt-2 whitespace-pre-wrap text-muted">{f.poc.notes}</p>}
                <p className="mt-3 text-xs text-faint">
                  A passing PoC demonstrates the specific impact its test asserts. It does not show that the rest of the code is safe.
                </p>
              </>
            ) : (
              <>
                <p className="text-muted">No PoC was attempted for this finding.</p>
                {f.poc_plan && <p className="mt-2 text-xs whitespace-pre-wrap text-faint">Planned: {f.poc_plan}</p>}
              </>
            )}
          </Block>
        </div>
        <aside className="min-w-0 space-y-4">
          <RecheckPanel key={`recheck/${f.run_id}/${f.id}/${f.lane}/${(f.recheck_reasons ?? []).length}`} finding={f} onSaved={rows.reload} />
          <TriagePanel key={`${f.run_id}/${f.id}/${f.triage?.updated_at ?? ""}`} finding={f} onSaved={rows.reload} />
          {f.tier !== "rejected" && <SubmitToProgram finding={f} />}
          <section>
            <SectionTitle title="Audit trail" hint="Derived from the run's artifacts" />
            <ol className="rounded-lg border border-line bg-surface p-4">
              {trail(f).map((s, i, arr) => (
                <li key={s.label} className="relative flex gap-3 pb-4 last:pb-0">
                  {i < arr.length - 1 && <span aria-hidden="true" className="absolute top-3 bottom-0 left-[4px] w-px bg-line" />}
                  <span aria-hidden="true" className={`relative mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full ${DOT[s.state]}`} />
                  <div className="min-w-0 text-sm">
                    <p className="text-xs font-medium tracking-wide text-faint uppercase">{s.label}</p>
                    <p className="mt-0.5 leading-relaxed">{s.body}</p>
                  </div>
                </li>
              ))}
            </ol>
          </section>
          <section>
            <SectionTitle title="Related findings" hint="Knowledge-bank entries and related findings the hunter cited" />
            {f.related_findings.length ? (
              <ul className="divide-y divide-line rounded-lg border border-line bg-surface">
                {f.related_findings.map((uid) => (
                  <li key={uid}>
                    {/* Knowledge-bank uids are "<source>:..."; plain ids refer to other findings in this run. */}
                    <Link
                      href={uid.includes(":") ? kbItemHref(uid) : findingHref({ run_id: f.run_id, id: uid })}
                      className="block px-4 py-2 font-mono text-xs break-all text-accent-text hover:bg-raised"
                    >
                      {uid}
                      {!uid.includes(":") && <span className="ml-2 font-sans text-faint">(finding in this run)</span>}
                    </Link>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="rounded-lg border border-line bg-surface px-4 py-3 text-sm text-muted">None cited.</p>
            )}
          </section>
        </aside>
      </AppBody>
    </>
  );
}
