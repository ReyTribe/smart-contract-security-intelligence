"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { AppBody, AppHeader, Field, SectionTitle } from "@/components/app-page";
import { Badge, SeverityBadge } from "@/components/badge";
import { IconExternal } from "@/components/icons";
import { Markdown } from "@/components/markdown";
import { EmptyState, ErrorState, Skeleton, SkeletonRows } from "@/components/states";
import type { KbExploit, KbFinding } from "@/lib/api";
import { useApi } from "@/lib/use-api";

function safeDecode(s: string) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

function ExternalLink({ href, children }: { href: string; children: React.ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 break-all text-accent-text hover:underline">
      {children} <IconExternal size={11} className="shrink-0" />
    </a>
  );
}

export default function KnowledgeItemPage() {
  const params = useParams<{ uid: string[] }>();
  const segments = Array.isArray(params.uid) ? params.uid : [params.uid];
  const uid = segments.map(safeDecode).join("/");
  const isExploit = uid.startsWith("defihacklabs:");
  const path = `/api/kb/${isExploit ? "exploits" : "findings"}/${uid.split("/").map(encodeURIComponent).join("/")}`;
  const item = useApi<KbExploit | KbFinding>(path);

  if (!item.data)
    return (
      <>
        <AppHeader title={<span className="font-mono text-base break-all">{uid}</span>} />
        <AppBody>
          {item.error ? (
            item.error.startsWith("404") ? (
              <EmptyState title="Not in the knowledge bank" action={<Link href="/knowledge" className="text-sm text-accent-text hover:underline">Search the knowledge bank</Link>}>
                No {isExploit ? "exploit" : "finding"} has the uid <span className="font-mono break-all">{uid}</span>.
              </EmptyState>
            ) : (
              <ErrorState error={item.error} onRetry={item.reload} />
            )
          ) : (
            <div className="space-y-3">
              <Skeleton className="h-16" />
              <SkeletonRows rows={6} />
            </div>
          )}
        </AppBody>
      </>
    );

  if (isExploit) {
    const e = item.data as KbExploit;
    return (
      <>
        <AppHeader
          meta={<Badge tone="critical">Real exploit</Badge>}
          title={e.name}
          description={e.root_cause ?? undefined}
        >
          <dl className="mt-4 grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-4">
            <Field label="Incident date"><span className="num">{e.incident_date ?? "—"}</span></Field>
            <Field label="Loss">{e.loss ?? "—"}</Field>
            <Field label="Source">{e.poc_url ? <ExternalLink href={e.poc_url}>DeFiHackLabs</ExternalLink> : "—"}</Field>
            <Field label="uid" mono><span className="break-all">{e.uid}</span></Field>
          </dl>
        </AppHeader>
        <AppBody className="space-y-6">
          {e.body && (
            <section>
              <SectionTitle title="Write-up" />
              <div className="rounded-lg border border-line bg-surface p-5">
                <Markdown>{e.body}</Markdown>
              </div>
            </section>
          )}
          <section>
            <SectionTitle title="Proof of concept" hint="Foundry test from DeFiHackLabs reproducing the exploit" />
            {e.poc_code ? (
              <pre className="max-h-[36rem] overflow-auto rounded-lg border border-line bg-[var(--code-bg)] p-4 font-mono text-xs leading-relaxed">
                <code>{e.poc_code}</code>
              </pre>
            ) : (
              <p className="rounded-lg border border-line bg-surface px-4 py-3 text-sm text-muted">No PoC code stored for this exploit.</p>
            )}
          </section>
        </AppBody>
      </>
    );
  }

  const f = item.data as KbFinding;
  return (
    <>
      <AppHeader meta={<><Badge tone="muted">Past audit finding</Badge>{f.severity && <SeverityBadge severity={f.severity} />}</>} title={f.title}>
        <dl className="mt-4 grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-4">
          <Field label="Firm">{f.firm ?? "—"}</Field>
          <Field label="Protocol / report">{f.protocol ?? "—"}</Field>
          <Field label="Report date"><span className="num">{f.report_date ?? "—"}</span></Field>
          <Field label="Source">{f.url ? <ExternalLink href={f.url}>original</ExternalLink> : "—"}</Field>
          <Field label="uid" mono><span className="break-all">{f.uid}</span></Field>
          {f.document && <Field label="Document" mono><span className="break-all">{f.document}</span></Field>}
        </dl>
      </AppHeader>
      <AppBody>
        {f.body ? (
          <div className="rounded-lg border border-line bg-surface p-5 sm:p-8">
            <Markdown>{f.body}</Markdown>
          </div>
        ) : (
          <p className="text-sm text-muted">No body text stored for this finding.</p>
        )}
      </AppBody>
    </>
  );
}
