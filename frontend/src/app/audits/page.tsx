"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { Badge, TierBadge } from "@/components/badge";
import { ArrowRight, ButtonLink } from "@/components/button";
import { Notice } from "@/components/card";
import { PageBody, PageHeader } from "@/components/section";
import { api, type Target, type Tier } from "@/lib/api";

function BuildBadge({ ok }: { ok: boolean | null }) {
  if (ok === null) return <Badge tone="muted">unknown</Badge>;
  return ok ? <Badge tone="ok">builds</Badge> : <Badge tone="critical">failed</Badge>;
}

function StageBadge({ done, label }: { done: boolean; label: string }) {
  return <Badge tone={done ? "ok" : "muted"}>{label}{done ? "" : " pending"}</Badge>;
}

function TierCounts({ tiers }: { tiers?: Record<string, number> }) {
  const shown = (["confirmed", "likely", "informational"] as Tier[]).filter((t) => tiers?.[t]);
  if (!shown.length) return <span className="text-sm text-faint">None yet</span>;
  return (
    <div className="flex flex-wrap gap-1.5">
      {shown.map((t) => (
        <span key={t} className="inline-flex items-center gap-1">
          <span className="font-mono text-sm tabular-nums">{tiers?.[t]}</span>
          <TierBadge tier={t} />
        </span>
      ))}
    </div>
  );
}

function source(t: Target) {
  return `${t.kind}: ${t.origin}${t.chain ? ` (${t.chain})` : ""}`;
}

export default function AuditsPage() {
  const [targets, setTargets] = useState<Target[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api<Target[]>("/api/targets")
      .then(setTargets)
      .catch((e: Error) => setError(e.message));
  }, []);

  return (
    <>
      <PageHeader
        eyebrow="Audits"
        title="Targets"
        description="Every codebase brought into SCSI, with its build, recon and report status."
        actions={
          <ButtonLink href="/audit/new">
            Start an audit <ArrowRight />
          </ButtonLink>
        }
      />
      <PageBody>
        {error && (
          <Notice tone="error">
            API unreachable ({error}). Start it with <code className="font-mono">uvicorn scsi.web.api:app --port 8000</code>.
          </Notice>
        )}
        {!error && !targets && <p className="text-sm text-muted">Loading…</p>}
        {targets && targets.length === 0 && (
          <div className="rounded-lg border border-dashed border-line-strong p-10 text-center">
            <p className="font-medium">No targets yet</p>
            <p className="mt-1 text-sm text-muted">Bring in a repository, an on-chain contract or a zip to get started.</p>
            <ButtonLink href="/audit/new" className="mt-5">Start an audit</ButtonLink>
          </div>
        )}
        {targets && targets.length > 0 && (
          <>
            {/* Table on larger screens */}
            <div className="hidden overflow-hidden rounded-lg border border-line bg-surface md:block">
              <table className="w-full table-fixed text-sm">
                <thead className="border-b border-line bg-subtle text-left text-xs text-muted">
                  <tr>
                    <th scope="col" className="w-[28%] px-4 py-2.5 font-medium">Target</th>
                    <th scope="col" className="w-[26%] px-4 py-2.5 font-medium">Source</th>
                    <th scope="col" className="px-4 py-2.5 font-medium">Status</th>
                    <th scope="col" className="w-[26%] px-4 py-2.5 font-medium">Findings</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {targets.map((t) => (
                    <tr key={t.id} className="align-top hover:bg-subtle/60">
                      <td className="px-4 py-3">
                        <Link href={`/audits/${t.id}`} className="font-medium break-all text-fg hover:text-accent">
                          {t.id}
                        </Link>
                        {t.framework && <div className="mt-0.5 text-xs text-faint">{t.framework}</div>}
                      </td>
                      <td className="px-4 py-3">
                        <div className="truncate font-mono text-xs text-muted" title={source(t)}>{source(t)}</div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap gap-1.5">
                          <BuildBadge ok={t.build_ok} />
                          <StageBadge done={t.audit.recon} label="recon" />
                          <StageBadge done={t.audit.report} label="report" />
                        </div>
                      </td>
                      <td className="px-4 py-3"><TierCounts tiers={t.audit.tiers} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {/* Cards on small screens */}
            <ul className="space-y-3 md:hidden">
              {targets.map((t) => (
                <li key={t.id} className="rounded-lg border border-line bg-surface p-4">
                  <Link href={`/audits/${t.id}`} className="font-medium break-all hover:text-accent">{t.id}</Link>
                  <div className="mt-1 truncate font-mono text-xs text-muted">{source(t)}</div>
                  <div className="mt-3 flex flex-wrap gap-1.5">
                    <BuildBadge ok={t.build_ok} />
                    <StageBadge done={t.audit.recon} label="recon" />
                    <StageBadge done={t.audit.report} label="report" />
                  </div>
                  <div className="mt-3"><TierCounts tiers={t.audit.tiers} /></div>
                </li>
              ))}
            </ul>
          </>
        )}
      </PageBody>
    </>
  );
}
