"use client";

import { useEffect, useState } from "react";

type OverviewData = {
  source_items: number;
  reports: number;
  findings: number;
  severity: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
};

export default function Home() {
  const [data, setData] = useState<OverviewData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    async function loadOverview() {
      try {
        const response = await fetch(
          "http://127.0.0.1:8000/api/overview"
        );

        if (!response.ok) {
          throw new Error("Failed to load overview data");
        }

        const result: OverviewData = await response.json();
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

    loadOverview();
  }, []);

  const formatNumber = (value: number) =>
    new Intl.NumberFormat("en-US").format(value);

  const totalFindings = data?.findings ?? 0;

  const percentages = data
    ? {
        critical: (data.severity.critical / totalFindings) * 100,
        high: (data.severity.high / totalFindings) * 100,
        medium: (data.severity.medium / totalFindings) * 100,
        low: (data.severity.low / totalFindings) * 100,
      }
    : {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
      };

  return (
    <main className="min-h-screen bg-slate-950 text-white">
      <div className="flex min-h-screen">

        {/* Sidebar */}

        <aside className="hidden w-64 border-r border-slate-800 bg-slate-950 p-6 md:block">
          <div className="mb-10">
            <div className="text-xl font-bold">
              SCSI
            </div>

            <div className="mt-1 text-xs text-slate-500">
              Security Intelligence
            </div>
          </div>

          <nav className="space-y-2 text-sm">
            <div className="rounded-lg bg-slate-800 px-4 py-3 font-medium">
              Overview
            </div>

            <a
              href="/findings"
              className="block rounded-lg px-4 py-3 text-slate-400 hover:bg-slate-900"
            >
              Historical Findings
            </a>

            <a
              href="/security-findings"
              className="block rounded-lg px-4 py-3 text-cyan-400 hover:bg-slate-900"
            >
              Security Findings
            </a>

            <div className="rounded-lg px-4 py-3 text-slate-400 hover:bg-slate-900">
              Reports
            </div>

            <div className="rounded-lg px-4 py-3 text-slate-400 hover:bg-slate-900">
              Patterns
            </div>

            <div className="rounded-lg px-4 py-3 text-slate-400 hover:bg-slate-900">
              Heuristics
            </div>

            <div className="rounded-lg px-4 py-3 text-slate-400 hover:bg-slate-900">
              Analysis
            </div>

            <div className="rounded-lg px-4 py-3 text-slate-400 hover:bg-slate-900">
              Sources
            </div>

            <div className="rounded-lg px-4 py-3 text-slate-400 hover:bg-slate-900">
              AI Analysis
            </div>
          </nav>
        </aside>

        {/* Main content */}

        <section className="flex-1">

          {/* Header */}

          <header className="border-b border-slate-800 px-6 py-5 md:px-10">
            <div className="flex items-center justify-between">

              <div>
                <p className="text-sm text-slate-500">
                  Security Intelligence
                </p>

                <h1 className="mt-1 text-2xl font-semibold">
                  Overview
                </h1>
              </div>

              <div className="rounded-lg border border-slate-800 px-4 py-2 text-sm text-slate-400">
                Pashov Corpus
              </div>

            </div>
          </header>

          {/* Dashboard */}

          <main className="p-6 md:p-10">

            <div className="mb-8">
              <h2 className="text-xl font-semibold">
                Security Intelligence Overview
              </h2>

              <p className="mt-2 text-sm text-slate-400">
                Historical smart-contract security findings collected
                from public audit reports.
              </p>
            </div>

            {/* Loading */}

            {loading && (
              <div className="mb-8 rounded-xl border border-slate-800 bg-slate-900/60 p-6">
                <p className="text-sm text-slate-400">
                  Loading security intelligence...
                </p>
              </div>
            )}

            {/* Error */}

            {error && (
              <div className="mb-8 rounded-xl border border-red-900 bg-red-950/30 p-6">
                <p className="text-sm font-medium text-red-400">
                  API Connection Error
                </p>

                <p className="mt-2 text-sm text-red-300">
                  {error}
                </p>

                <p className="mt-2 text-xs text-slate-500">
                  Make sure FastAPI is running on port 8000.
                </p>
              </div>
            )}

            {/* Metrics */}

            {data && (
              <>
                <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">

                  <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
                    <p className="text-sm text-slate-400">
                      Total Findings
                    </p>

                    <p className="mt-3 text-3xl font-semibold">
                      {formatNumber(data.findings)}
                    </p>

                    <p className="mt-2 text-xs text-slate-500">
                      Across collected reports
                    </p>
                  </div>

                  <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
                    <p className="text-sm text-slate-400">
                      Reports
                    </p>

                    <p className="mt-3 text-3xl font-semibold">
                      {formatNumber(data.reports)}
                    </p>

                    <p className="mt-2 text-xs text-slate-500">
                      Public audit reports
                    </p>
                  </div>

                  <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
                    <p className="text-sm text-slate-400">
                      High Severity
                    </p>

                    <p className="mt-3 text-3xl font-semibold">
                      {formatNumber(data.severity.high)}
                    </p>

                    <p className="mt-2 text-xs text-slate-500">
                      High-severity findings
                    </p>
                  </div>

                  <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
                    <p className="text-sm text-slate-400">
                      Critical
                    </p>

                    <p className="mt-3 text-3xl font-semibold">
                      {formatNumber(data.severity.critical)}
                    </p>

                    <p className="mt-2 text-xs text-slate-500">
                      Critical findings
                    </p>
                  </div>

                </div>

                {/* Severity distribution */}

                <div className="mt-8 rounded-xl border border-slate-800 bg-slate-900/60 p-6">

                  <div className="mb-6">
                    <h3 className="font-semibold">
                      Severity Distribution
                    </h3>

                    <p className="mt-1 text-sm text-slate-500">
                      Current distribution across the collected corpus.
                    </p>
                  </div>

                  <div className="space-y-5">

                    <div>
                      <div className="mb-2 flex justify-between text-sm">
                        <span>Critical</span>

                        <span className="text-slate-400">
                          {formatNumber(data.severity.critical)}
                        </span>
                      </div>

                      <div className="h-2 rounded-full bg-slate-800">
                        <div
                          className="h-2 rounded-full bg-red-500"
                          style={{
                            width: `${percentages.critical}%`,
                          }}
                        />
                      </div>
                    </div>

                    <div>
                      <div className="mb-2 flex justify-between text-sm">
                        <span>High</span>

                        <span className="text-slate-400">
                          {formatNumber(data.severity.high)}
                        </span>
                      </div>

                      <div className="h-2 rounded-full bg-slate-800">
                        <div
                          className="h-2 rounded-full bg-orange-500"
                          style={{
                            width: `${percentages.high}%`,
                          }}
                        />
                      </div>
                    </div>

                    <div>
                      <div className="mb-2 flex justify-between text-sm">
                        <span>Medium</span>

                        <span className="text-slate-400">
                          {formatNumber(data.severity.medium)}
                        </span>
                      </div>

                      <div className="h-2 rounded-full bg-slate-800">
                        <div
                          className="h-2 rounded-full bg-yellow-500"
                          style={{
                            width: `${percentages.medium}%`,
                          }}
                        />
                      </div>
                    </div>

                    <div>
                      <div className="mb-2 flex justify-between text-sm">
                        <span>Low</span>

                        <span className="text-slate-400">
                          {formatNumber(data.severity.low)}
                        </span>
                      </div>

                      <div className="h-2 rounded-full bg-slate-800">
                        <div
                          className="h-2 rounded-full bg-blue-500"
                          style={{
                            width: `${percentages.low}%`,
                          }}
                        />
                      </div>
                    </div>

                  </div>
                </div>

                {/* Intelligence Pipeline */}

                <div className="mt-8 rounded-xl border border-slate-800 bg-slate-900/60 p-6">

                  <h3 className="font-semibold">
                    Intelligence Pipeline
                  </h3>

                  <div className="mt-6 space-y-4">

                    <div className="flex items-center justify-between border-b border-slate-800 pb-4">

                      <div>
                        <p className="text-sm font-medium">
                          Pashov ingestion
                        </p>

                        <p className="text-xs text-slate-500">
                          {formatNumber(data.source_items)} source items collected
                        </p>
                      </div>

                      <span className="text-xs text-green-400">
                        Complete
                      </span>

                    </div>

                    <div className="flex items-center justify-between border-b border-slate-800 pb-4">

                      <div>
                        <p className="text-sm font-medium">
                          Finding extraction
                        </p>

                        <p className="text-xs text-slate-500">
                          {formatNumber(data.findings)} findings identified
                        </p>
                      </div>

                      <span className="text-xs text-green-400">
                        Complete
                      </span>

                    </div>

                    <div className="flex items-center justify-between">

                      <div>
                        <p className="text-sm font-medium">
                          Pattern discovery
                        </p>

                        <p className="text-xs text-slate-500">
                          Security taxonomy and recurring patterns
                        </p>
                      </div>

                      <span className="text-xs text-slate-500">
                        Pending
                      </span>

                    </div>

                  </div>
                </div>
              </>
            )}

          </main>
        </section>
      </div>
    </main>
  );
}