"use client";

import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { useEffect, useState } from "react";

type Finding = {
  id: number;
  external_finding_id: string;
  title: string;
  severity: string;
  category: string | null;
  description: string | null;
  impact: string | null;
  recommendation: string | null;
  report: {
    id: number;
    audit_firm: string | null;
    protocol: string | null;
    title: string;
    url: string;
  };
};

type FindingsResponse = {
  total: number;
  limit: number;
  offset: number;
  items: Finding[];
};

const severityLabels: Record<string, string> = {
  C: "Critical",
  H: "High",
  M: "Medium",
  L: "Low",
};

function severityClasses(severity: string) {
  switch (severity) {
    case "C":
      return "border-red-500/30 bg-red-500/10 text-red-300";
    case "H":
      return "border-orange-500/30 bg-orange-500/10 text-orange-300";
    case "M":
      return "border-yellow-500/30 bg-yellow-500/10 text-yellow-300";
    case "L":
      return "border-slate-500/30 bg-slate-500/10 text-slate-300";
    default:
      return "border-slate-700 bg-slate-800 text-slate-300";
  }
}

function markdownComponents() {
  return {
    h1: ({ children }: { children?: React.ReactNode }) => (
      <h3 className="mb-3 mt-5 text-base font-semibold text-white">
        {children}
      </h3>
    ),

    h2: ({ children }: { children?: React.ReactNode }) => (
      <h3 className="mb-3 mt-5 text-base font-semibold text-white">
        {children}
      </h3>
    ),

    h3: ({ children }: { children?: React.ReactNode }) => (
      <h3 className="mb-2 mt-4 text-sm font-semibold text-slate-200">
        {children}
      </h3>
    ),

    p: ({ children }: { children?: React.ReactNode }) => (
      <p className="mb-3 text-sm leading-6 text-slate-400">
        {children}
      </p>
    ),

    ul: ({ children }: { children?: React.ReactNode }) => (
      <ul className="mb-3 ml-5 list-disc space-y-1 text-sm leading-6 text-slate-400">
        {children}
      </ul>
    ),

    ol: ({ children }: { children?: React.ReactNode }) => (
      <ol className="mb-3 ml-5 list-decimal space-y-1 text-sm leading-6 text-slate-400">
        {children}
      </ol>
    ),

    li: ({ children }: { children?: React.ReactNode }) => (
      <li>{children}</li>
    ),

    strong: ({ children }: { children?: React.ReactNode }) => (
      <strong className="font-semibold text-slate-200">
        {children}
      </strong>
    ),

    code: ({
      children,
      className,
    }: {
      children?: React.ReactNode;
      className?: string;
    }) => {
      const isBlock = Boolean(className);

      if (isBlock) {
        return (
          <code className="block overflow-x-auto text-xs leading-6 text-slate-300">
            {children}
          </code>
        );
      }

      return (
        <code className="rounded-md border border-slate-700 bg-slate-950 px-1.5 py-0.5 font-mono text-xs text-cyan-300">
          {children}
        </code>
      );
    },

    pre: ({ children }: { children?: React.ReactNode }) => (
      <pre className="mb-4 overflow-x-auto rounded-xl border border-slate-800 bg-slate-950 p-4">
        {children}
      </pre>
    ),

    blockquote: ({ children }: { children?: React.ReactNode }) => (
      <blockquote className="mb-4 border-l-2 border-cyan-500/50 pl-4 text-sm text-slate-400">
        {children}
      </blockquote>
    ),

    a: ({
      children,
      href,
    }: {
      children?: React.ReactNode;
      href?: string;
    }) => (
      <a
        href={href}
        target="_blank"
        rel="noopener noreferrer"
        className="text-cyan-400 underline decoration-cyan-500/30 underline-offset-2 hover:text-cyan-300"
      >
        {children}
      </a>
    ),
  };
}

export default function FindingsPage() {
  const [data, setData] = useState<FindingsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [page, setPage] = useState(1);

  const limit = 20;

  useEffect(() => {
    async function loadFindings() {
      try {
        setLoading(true);
        setError(null);

        const params = new URLSearchParams();

        params.set("limit", String(limit));
        params.set("offset", String((page - 1) * limit));

        if (search.trim()) {
          params.set("search", search.trim());
        }

        if (severity) {
          params.set("severity", severity);
        }

        const response = await fetch(
          `http://127.0.0.1:8000/api/findings?${params.toString()}`
        );

        if (!response.ok) {
          throw new Error("Failed to load findings");
        }

        const result: FindingsResponse = await response.json();

        setData(result);
      } catch (err) {
        setError(
          err instanceof Error
            ? err.message
            : "Unable to connect to the API"
        );
      } finally {
        setLoading(false);
      }
    }

    loadFindings();
  }, [page, search, severity]);

  const totalPages = data
    ? Math.ceil(data.total / limit)
    : 0;

  return (
    <main className="min-h-screen bg-slate-950 text-white">
      <div className="mx-auto max-w-7xl px-6 py-8">

        {/* Header */}
        <div className="mb-8">
          <div className="mb-3 flex items-center gap-3">
            <span className="h-2 w-2 rounded-full bg-cyan-400" />

            <p className="text-sm font-medium text-cyan-400">
              Security Intelligence
            </p>
          </div>

          <h1 className="text-3xl font-semibold tracking-tight">
            Findings
          </h1>

          <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-400">
            Investigate historical smart-contract security findings
            collected from public audit reports.
          </p>
        </div>

        {/* Corpus banner */}
        <div className="mb-6 flex flex-col justify-between gap-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 md:flex-row md:items-center">
          <div>
            <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
              Corpus
            </p>

            <p className="mt-1 text-sm font-semibold text-white">
              Pashov Security Reports
            </p>
          </div>

          <div className="flex flex-wrap gap-3 text-xs text-slate-500">
            <span>
              Historical evidence
            </span>

            <span className="text-slate-700">•</span>

            <span>
              3,183 findings
            </span>

            <span className="text-slate-700">•</span>

            <span>
              246 reports
            </span>
          </div>
        </div>

        {/* Filters */}
        <div className="mb-6 rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex flex-col gap-4 md:flex-row">

            {/* Search */}
            <div className="flex-1">
              <label className="mb-2 block text-xs font-medium uppercase tracking-wide text-slate-500">
                Search findings
              </label>

              <div className="relative">
                <input
                  type="text"
                  value={search}
                  onChange={(event) => {
                    setSearch(event.target.value);
                    setPage(1);
                  }}
                  placeholder="Search title, description, impact..."
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-4 py-3 text-sm text-white outline-none placeholder:text-slate-600 transition focus:border-cyan-500/70 focus:ring-2 focus:ring-cyan-500/10"
                />
              </div>
            </div>

            {/* Severity */}
            <div className="md:w-56">
              <label className="mb-2 block text-xs font-medium uppercase tracking-wide text-slate-500">
                Severity
              </label>

              <select
                value={severity}
                onChange={(event) => {
                  setSeverity(event.target.value);
                  setPage(1);
                }}
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-4 py-3 text-sm text-white outline-none transition focus:border-cyan-500/70 focus:ring-2 focus:ring-cyan-500/10"
              >
                <option value="">All severities</option>
                <option value="C">Critical</option>
                <option value="H">High</option>
                <option value="M">Medium</option>
                <option value="L">Low</option>
              </select>
            </div>
          </div>
        </div>

        {/* Results header */}
        <div className="mb-4 flex flex-col gap-2 md:flex-row md:items-center md:justify-between">
          <div>
            <p className="text-sm font-medium text-slate-300">
              {loading
                ? "Loading findings..."
                : `${data?.total.toLocaleString() ?? 0} findings`}
            </p>

            {!loading && data && (
              <p className="mt-1 text-xs text-slate-600">
                Showing {data.total === 0 ? 0 : (page - 1) * limit + 1}
                {"–"}
                {Math.min(page * limit, data.total)} of{" "}
                {data.total.toLocaleString()}
              </p>
            )}
          </div>

          {data && totalPages > 0 && (
            <p className="text-xs text-slate-600">
              Page {page} of {totalPages}
            </p>
          )}
        </div>

        {/* Error */}
        {error && (
          <div className="mb-6 rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-300">
            {error}
          </div>
        )}

        {/* Loading */}
        {loading && (
          <div className="rounded-2xl border border-slate-800 bg-slate-900 p-10 text-center">
            <div className="mx-auto mb-3 h-5 w-5 animate-spin rounded-full border-2 border-slate-700 border-t-cyan-400" />

            <p className="text-sm text-slate-400">
              Loading security findings...
            </p>
          </div>
        )}

        {/* Findings */}
        {!loading && data && (
          <div className="space-y-4">

            {data.items.map((finding) => (
              <article
                key={finding.id}
                className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/70 transition hover:border-slate-700"
              >
                {/* Finding header */}
                <div className="border-b border-slate-800 px-5 py-5">
                  <div className="flex flex-col gap-4 md:flex-row md:items-start md:justify-between">

                    <div className="min-w-0 flex-1">

                      <div className="mb-3 flex flex-wrap items-center gap-2">

                        <span
                          className={`rounded-full border px-2.5 py-1 text-xs font-semibold ${severityClasses(
                            finding.severity
                          )}`}
                        >
                          {severityLabels[finding.severity] ??
                            finding.severity}
                        </span>

                        <span className="rounded-md border border-slate-800 bg-slate-950 px-2 py-1 font-mono text-xs text-slate-500">
                          {finding.external_finding_id}
                        </span>
                      </div>

                      <h2 className="text-lg font-semibold leading-7 text-white">
                        {finding.title}
                      </h2>
                    </div>

                    <a
                      href={finding.report.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="shrink-0 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-medium text-slate-300 transition hover:border-cyan-500/40 hover:text-cyan-300"
                    >
                      Source report ↗
                    </a>
                  </div>
                </div>

                {/* Description */}
                {finding.description && (
                  <div className="px-5 py-5">
                    <div className="mb-3 flex items-center gap-2">
                      <div className="h-1.5 w-1.5 rounded-full bg-cyan-400" />

                      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                        Description
                      </h3>
                    </div>

                    <div className="max-w-none">
                      <ReactMarkdown
                        remarkPlugins={[remarkGfm]}
                        components={markdownComponents()}
                      >
                        {finding.description}
                      </ReactMarkdown>
                    </div>
                  </div>
                )}

                {/* Impact */}
                {finding.impact && (
                  <div className="border-t border-slate-800 px-5 py-5">
                    <div className="mb-3 flex items-center gap-2">
                      <div className="h-1.5 w-1.5 rounded-full bg-orange-400" />

                      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                        Impact
                      </h3>
                    </div>

                    <div className="text-sm leading-6 text-slate-400">
                      <ReactMarkdown
                        remarkPlugins={[remarkGfm]}
                        components={markdownComponents()}
                      >
                        {finding.impact}
                      </ReactMarkdown>
                    </div>
                  </div>
                )}

                {/* Recommendation */}
                {finding.recommendation && (
                  <div className="border-t border-slate-800 px-5 py-5">
                    <div className="mb-3 flex items-center gap-2">
                      <div className="h-1.5 w-1.5 rounded-full bg-emerald-400" />

                      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                        Recommendation
                      </h3>
                    </div>

                    <div className="text-sm leading-6 text-slate-400">
                      <ReactMarkdown
                        remarkPlugins={[remarkGfm]}
                        components={markdownComponents()}
                      >
                        {finding.recommendation}
                      </ReactMarkdown>
                    </div>
                  </div>
                )}

                {/* Metadata */}
                <div className="border-t border-slate-800 bg-slate-950/40 px-5 py-4">
                  <div className="flex flex-wrap gap-x-6 gap-y-3 text-xs">

                    <div>
                      <span className="text-slate-600">
                        Audit firm
                      </span>

                      <span className="ml-2 text-slate-300">
                        {finding.report.audit_firm ?? "Unknown"}
                      </span>
                    </div>

                    <div>
                      <span className="text-slate-600">
                        Report
                      </span>

                      <span className="ml-2 text-slate-300">
                        {finding.report.title}
                      </span>
                    </div>

                    {finding.report.protocol && (
                      <div>
                        <span className="text-slate-600">
                          Protocol
                        </span>

                        <span className="ml-2 text-slate-300">
                          {finding.report.protocol}
                        </span>
                      </div>
                    )}

                    {finding.category && (
                      <div>
                        <span className="text-slate-600">
                          Category
                        </span>

                        <span className="ml-2 text-slate-300">
                          {finding.category}
                        </span>
                      </div>
                    )}

                    <div>
                      <span className="text-slate-600">
                        Finding
                      </span>

                      <span className="ml-2 font-mono text-slate-300">
                        #{finding.id}
                      </span>
                    </div>
                  </div>
                </div>
              </article>
            ))}

            {data.items.length === 0 && (
              <div className="rounded-2xl border border-slate-800 bg-slate-900 p-12 text-center">
                <p className="text-sm font-medium text-slate-300">
                  No findings found
                </p>

                <p className="mt-2 text-sm text-slate-600">
                  Try changing the search term or severity filter.
                </p>
              </div>
            )}
          </div>
        )}

        {/* Pagination */}
        {!loading && data && totalPages > 1 && (
          <div className="mt-8 flex items-center justify-between rounded-2xl border border-slate-800 bg-slate-900/70 p-4">

            <button
              onClick={() =>
                setPage((current) => Math.max(1, current - 1))
              }
              disabled={page === 1}
              className="rounded-xl border border-slate-700 bg-slate-950 px-4 py-2 text-sm text-slate-300 transition hover:border-slate-600 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-30"
            >
              ← Previous
            </button>

            <div className="text-center">
              <p className="text-sm font-medium text-slate-300">
                Page {page}
              </p>

              <p className="mt-1 text-xs text-slate-600">
                of {totalPages}
              </p>
            </div>

            <button
              onClick={() =>
                setPage((current) =>
                  Math.min(totalPages, current + 1)
                )
              }
              disabled={page === totalPages}
              className="rounded-xl border border-slate-700 bg-slate-950 px-4 py-2 text-sm text-slate-300 transition hover:border-slate-600 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-30"
            >
              Next →
            </button>
          </div>
        )}

      </div>
    </main>
  );
}