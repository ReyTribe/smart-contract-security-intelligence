"use client";

import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { useEffect, useState } from "react";
import { useParams, useRouter } from "next/navigation";

type Finding = {
  id: number;
  external_finding_id: string | null;
  title: string;
  severity: string | null;
  category: string | null;
  description: string | null;
  impact: string | null;
  root_cause: string | null;
  recommendation: string | null;
  code_location: string | null;
  attack_path: string | null;
  poc: string | null;
  report: {
    id: number;
    audit_firm: string | null;
    protocol: string | null;
    title: string | null;
    url: string | null;
    publication_date: string | null;
    raw_path: string | null;
    parser_version: string | null;
  };
};

function severityLabel(severity: string | null) {
  if (severity === "C") return "Critical";
  if (severity === "H") return "High";
  if (severity === "M") return "Medium";
  if (severity === "L") return "Low";
  return "Unknown";
}

function severityClass(severity: string | null) {
  if (severity === "C") return "border-red-500/40 bg-red-500/10 text-red-400";
  if (severity === "H") return "border-orange-500/40 bg-orange-500/10 text-orange-400";
  if (severity === "M") return "border-yellow-500/40 bg-yellow-500/10 text-yellow-400";
  if (severity === "L") return "border-blue-500/40 bg-blue-500/10 text-blue-400";
  return "border-slate-700 bg-slate-800 text-slate-300";
}

function MarkdownContent({ content }: { content: string | null }) {
  if (!content) {
    return (
      <p className="text-sm text-slate-500">
        No information was extracted for this section.
      </p>
    );
  }

  return (
    <div className="prose prose-invert max-w-none prose-headings:text-slate-100 prose-p:text-slate-300 prose-li:text-slate-300 prose-strong:text-slate-100 prose-code:text-cyan-300">
      <ReactMarkdown remarkPlugins={[remarkGfm]}>
        {content}
      </ReactMarkdown>
    </div>
  );
}

export default function FindingDetailPage() {
  const params = useParams();
  const router = useRouter();

  const id = params.id;

  const [finding, setFinding] = useState<Finding | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    async function loadFinding() {
      try {
        const response = await fetch(
          `http://127.0.0.1:8000/api/findings/${id}`
        );

        if (!response.ok) {
          throw new Error("Failed to load finding");
        }

        const data = await response.json();

        if (data.error) {
          throw new Error(data.error);
        }

        setFinding(data);
      } catch (err) {
        setError(
          err instanceof Error ? err.message : "Unable to load finding"
        );
      } finally {
        setLoading(false);
      }
    }

    if (id) {
      loadFinding();
    }
  }, [id]);

  if (loading) {
    return (
      <main className="min-h-screen bg-slate-950 px-6 py-10 text-slate-100">
        <div className="mx-auto max-w-6xl">
          <p className="text-sm text-slate-400">Loading finding...</p>
        </div>
      </main>
    );
  }

  if (error || !finding) {
    return (
      <main className="min-h-screen bg-slate-950 px-6 py-10 text-slate-100">
        <div className="mx-auto max-w-6xl">
          <button
            onClick={() => router.back()}
            className="text-sm text-cyan-400 hover:text-cyan-300"
          >
            ← Back to Findings
          </button>

          <div className="mt-8 rounded-xl border border-red-500/30 bg-red-500/10 p-6">
            <h1 className="text-lg font-semibold text-red-400">
              Finding could not be loaded
            </h1>
            <p className="mt-2 text-sm text-slate-400">
              {error || "Unknown error"}
            </p>
          </div>
        </div>
      </main>
    );
  }

  return (
    <main className="min-h-screen bg-slate-950 px-6 py-10 text-slate-100">
      <div className="mx-auto max-w-6xl">

        <button
          onClick={() => router.back()}
          className="mb-8 text-sm text-slate-500 hover:text-cyan-400"
        >
          ← Back to Findings
        </button>

        <header className="mb-8">
          <div className="mb-4 flex flex-wrap items-center gap-3">
            <span
              className={`rounded-full border px-3 py-1 text-xs font-semibold ${severityClass(
                finding.severity
              )}`}
            >
              {severityLabel(finding.severity)}
            </span>

            {finding.external_finding_id && (
              <span className="rounded-full border border-slate-700 bg-slate-900 px-3 py-1 text-xs text-slate-300">
                {finding.external_finding_id}
              </span>
            )}
          </div>

          <h1 className="max-w-4xl text-3xl font-bold tracking-tight text-white">
            {finding.title}
          </h1>

          <p className="mt-3 text-sm text-slate-500">
            Finding #{finding.id} ·{" "}
            {finding.report.audit_firm || "Unknown audit firm"}
          </p>
        </header>

        <div className="grid gap-6 lg:grid-cols-[1fr_320px]">

          <div className="space-y-6">

            <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-6">
              <h2 className="mb-4 text-lg font-semibold text-white">
                Description
              </h2>
              <MarkdownContent content={finding.description} />
            </section>

            <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-6">
              <h2 className="mb-4 text-lg font-semibold text-white">
                Impact
              </h2>
              <MarkdownContent content={finding.impact} />
            </section>

            <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-6">
              <h2 className="mb-4 text-lg font-semibold text-white">
                Root Cause
              </h2>
              <MarkdownContent content={finding.root_cause} />
            </section>

            <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-6">
              <h2 className="mb-4 text-lg font-semibold text-white">
                Recommendation
              </h2>
              <MarkdownContent content={finding.recommendation} />
            </section>

            <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-6">
              <h2 className="mb-4 text-lg font-semibold text-white">
                Code Location
              </h2>
              <MarkdownContent content={finding.code_location} />
            </section>

            <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-6">
              <h2 className="mb-4 text-lg font-semibold text-white">
                Attack Path
              </h2>
              <MarkdownContent content={finding.attack_path} />
            </section>

            <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-6">
              <h2 className="mb-4 text-lg font-semibold text-white">
                Proof of Concept
              </h2>
              <MarkdownContent content={finding.poc} />
            </section>

          </div>

          <aside className="space-y-6">

            <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
              <h2 className="mb-4 text-sm font-semibold uppercase tracking-wider text-slate-400">
                Source Report
              </h2>

              <dl className="space-y-4 text-sm">

                <div>
                  <dt className="text-slate-500">Audit Firm</dt>
                  <dd className="mt-1 text-slate-200">
                    {finding.report.audit_firm || "Unknown"}
                  </dd>
                </div>

                <div>
                  <dt className="text-slate-500">Protocol</dt>
                  <dd className="mt-1 text-slate-200">
                    {finding.report.protocol || "Not specified"}
                  </dd>
                </div>

                <div>
                  <dt className="text-slate-500">Report</dt>
                  <dd className="mt-1 text-slate-200">
                    {finding.report.title || "Unknown report"}
                  </dd>
                </div>

                <div>
                  <dt className="text-slate-500">Publication Date</dt>
                  <dd className="mt-1 text-slate-200">
                    {finding.report.publication_date || "Not available"}
                  </dd>
                </div>

              </dl>

              {finding.report.url && (
                <a
                  href={finding.report.url}
                  target="_blank"
                  rel="noreferrer"
                  className="mt-6 block rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-4 py-3 text-center text-sm font-medium text-cyan-400 hover:bg-cyan-500/20"
                >
                  Open Source Report ↗
                </a>
              )}
            </section>

            <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
              <h2 className="mb-4 text-sm font-semibold uppercase tracking-wider text-slate-400">
                Evidence Metadata
              </h2>

              <dl className="space-y-4 text-sm">

                <div>
                  <dt className="text-slate-500">Finding ID</dt>
                  <dd className="mt-1 text-slate-200">
                    {finding.id}
                  </dd>
                </div>

                <div>
                  <dt className="text-slate-500">External ID</dt>
                  <dd className="mt-1 text-slate-200">
                    {finding.external_finding_id || "Not available"}
                  </dd>
                </div>

                <div>
                  <dt className="text-slate-500">Parser Version</dt>
                  <dd className="mt-1 text-slate-200">
                    {finding.report.parser_version || "Unknown"}
                  </dd>
                </div>

                <div>
                  <dt className="text-slate-500">Raw Evidence</dt>
                  <dd className="mt-1 break-all text-xs text-slate-400">
                    {finding.report.raw_path || "Not available"}
                  </dd>
                </div>

              </dl>
            </section>

          </aside>
        </div>
      </div>
    </main>
  );
}
