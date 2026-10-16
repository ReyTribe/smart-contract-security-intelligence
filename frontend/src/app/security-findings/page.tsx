"use client";

import { useEffect, useState } from "react";

type Evidence = {
  signal?: string;
  value?: string | boolean;
  type?: string;
};

type SecurityFinding = {
  id: number;
  project_path: string;
  source_path: string;
  contract_name: string;
  pattern_id: string;
  pattern_name: string;
  status: string;
  severity: string | null;
  confidence: number;
  static_evidence: Evidence[];
  verification_evidence: Evidence[];
  explanation: string;
  created_at: string;
};

type SecurityFindingsResponse = {
  total: number;
  limit: number;
  offset: number;
  items: SecurityFinding[];
};

function statusClasses(status: string) {
  if (status === "CONFIRMED") {
    return "border-red-500/30 bg-red-500/10 text-red-300";
  }

  if (status === "REJECTED") {
    return "border-emerald-500/30 bg-emerald-500/10 text-emerald-300";
  }

  if (status === "INCONCLUSIVE") {
    return "border-yellow-500/30 bg-yellow-500/10 text-yellow-300";
  }

  return "border-slate-700 bg-slate-800 text-slate-300";
}

function severityClasses(severity: string | null) {
  if (severity === "C") {
    return "border-red-500/30 bg-red-500/10 text-red-300";
  }

  if (severity === "H") {
    return "border-orange-500/30 bg-orange-500/10 text-orange-300";
  }

  if (severity === "M") {
    return "border-yellow-500/30 bg-yellow-500/10 text-yellow-300";
  }

  if (severity === "L") {
    return "border-slate-500/30 bg-slate-500/10 text-slate-300";
  }

  return "border-slate-700 bg-slate-800 text-slate-400";
}

function severityLabel(severity: string | null) {
  if (severity === "C") return "Critical";
  if (severity === "H") return "High";
  if (severity === "M") return "Medium";
  if (severity === "L") return "Low";
  return "Not assigned";
}

function evidenceLabel(evidence: Evidence) {
  return evidence.signal ?? evidence.type ?? "Evidence";
}

function evidenceValue(evidence: Evidence) {
  if (evidence.value === true) return "Yes";
  if (evidence.value === false) return "No";
  return evidence.value ?? "—";
}

export default function SecurityFindingsPage() {
  const [data, setData] = useState<SecurityFindingsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    async function loadSecurityFindings() {
      try {
        setLoading(true);
        setError(null);

        const response = await fetch(
          "http://127.0.0.1:8000/api/security-findings"
        );

        if (!response.ok) {
          throw new Error("Failed to load security findings");
        }

        const result: SecurityFindingsResponse =
          await response.json();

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

    loadSecurityFindings();
  }, []);

  const confirmedCount =
    data?.items.filter(
      (finding) => finding.status === "CONFIRMED"
    ).length ?? 0;

  const patternCount = data
    ? new Set(
        data.items.map((finding) => finding.pattern_id)
      ).size
    : 0;

  const projectCount = data
    ? new Set(
        data.items.map((finding) => finding.project_path)
      ).size
    : 0;

  return (
    <main className="min-h-screen bg-slate-950 text-white">
      <div className="mx-auto max-w-7xl px-6 py-8 md:px-10">

        <header className="mb-8">
          <div className="mb-3 flex items-center gap-3">
            <span className="h-2 w-2 rounded-full bg-cyan-400" />

            <p className="text-sm font-medium text-cyan-400">
              Security Intelligence
            </p>
          </div>

          <h1 className="text-3xl font-semibold tracking-tight">
            Security Findings
          </h1>

          <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-400">
            Findings produced by the security intelligence analysis
            pipeline after static analysis and verification.
          </p>
        </header>

        <section className="mb-8 rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <p className="mb-4 text-xs font-semibold uppercase tracking-wider text-slate-500">
            Analysis Pipeline
          </p>

          <div className="flex flex-wrap items-center gap-3 text-xs">
            <span className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-300">
              AST Analysis
            </span>

            <span className="text-slate-600">→</span>

            <span className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-300">
              Security Heuristic
            </span>

            <span className="text-slate-600">→</span>

            <span className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-300">
              Attack Hypothesis
            </span>

            <span className="text-slate-600">→</span>

            <span className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 text-cyan-300">
              Foundry Verification
            </span>
          </div>
        </section>

        {error && (
          <div className="mb-6 rounded-2xl border border-red-500/30 bg-red-500/10 p-5">
            <p className="text-sm font-medium text-red-300">
              API Connection Error
            </p>

            <p className="mt-2 text-sm text-red-400">
              {error}
            </p>
          </div>
        )}

        {loading && (
          <div className="rounded-2xl border border-slate-800 bg-slate-900 p-10 text-center">
            <div className="mx-auto mb-3 h-5 w-5 animate-spin rounded-full border-2 border-slate-700 border-t-cyan-400" />

            <p className="text-sm text-slate-400">
              Loading verified security findings...
            </p>
          </div>
        )}

        {!loading && data && (
          <>
            <section className="mb-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">

              <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
                <p className="text-xs uppercase tracking-wider text-slate-500">
                  Findings
                </p>

                <p className="mt-3 text-3xl font-semibold">
                  {data.total}
                </p>

                <p className="mt-2 text-xs text-slate-600">
                  Generated by the scanner
                </p>
              </div>

              <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
                <p className="text-xs uppercase tracking-wider text-slate-500">
                  Confirmed
                </p>

                <p className="mt-3 text-3xl font-semibold text-red-300">
                  {confirmedCount}
                </p>

                <p className="mt-2 text-xs text-slate-600">
                  Verification reproduced the issue
                </p>
              </div>

              <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
                <p className="text-xs uppercase tracking-wider text-slate-500">
                  Patterns
                </p>

                <p className="mt-3 text-3xl font-semibold">
                  {patternCount}
                </p>

                <p className="mt-2 text-xs text-slate-600">
                  Security patterns detected
                </p>
              </div>

              <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
                <p className="text-xs uppercase tracking-wider text-slate-500">
                  Projects
                </p>

                <p className="mt-3 text-3xl font-semibold">
                  {projectCount}
                </p>

                <p className="mt-2 text-xs text-slate-600">
                  Analyzed projects
                </p>
              </div>

            </section>

            <section className="space-y-6">

              {data.items.map((finding) => (
                <article
                  key={finding.id}
                  className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/70"
                >

                  <div className="border-b border-slate-800 px-6 py-6">
                    <div className="flex flex-col gap-5 md:flex-row md:items-start md:justify-between">

                      <div className="min-w-0">

                        <div className="mb-3 flex flex-wrap items-center gap-2">

                          <span
                            className={`rounded-full border px-3 py-1 text-xs font-semibold ${statusClasses(
                              finding.status
                            )}`}
                          >
                            {finding.status}
                          </span>

                          <span
                            className={`rounded-full border px-3 py-1 text-xs font-semibold ${severityClasses(
                              finding.severity
                            )}`}
                          >
                            {severityLabel(finding.severity)}
                          </span>

                          <span className="rounded-md border border-slate-800 bg-slate-950 px-2 py-1 font-mono text-xs text-cyan-400">
                            {finding.pattern_id}
                          </span>

                        </div>

                        <h2 className="text-xl font-semibold leading-8 text-white">
                          {finding.pattern_name}
                        </h2>

                        <p className="mt-2 text-sm text-slate-500">
                          {finding.contract_name}
                        </p>

                      </div>

                      <div className="shrink-0 rounded-xl border border-slate-800 bg-slate-950 px-4 py-3 text-right">

                        <p className="text-xs uppercase tracking-wider text-slate-600">
                          Confidence
                        </p>

                        <p className="mt-1 text-xl font-semibold text-cyan-300">
                          {Math.round(finding.confidence * 100)}%
                        </p>

                      </div>

                    </div>
                  </div>

                  <div className="grid gap-4 border-b border-slate-800 px-6 py-5 md:grid-cols-2">

                    <div>
                      <p className="text-xs uppercase tracking-wider text-slate-600">
                        Project
                      </p>

                      <p className="mt-2 break-all font-mono text-sm text-slate-300">
                        {finding.project_path}
                      </p>
                    </div>

                    <div>
                      <p className="text-xs uppercase tracking-wider text-slate-600">
                        Source
                      </p>

                      <p className="mt-2 break-all font-mono text-sm text-slate-300">
                        {finding.source_path}
                      </p>
                    </div>

                  </div>

                  <div className="border-b border-slate-800 px-6 py-6">

                    <div className="mb-3 flex items-center gap-2">
                      <div className="h-1.5 w-1.5 rounded-full bg-cyan-400" />

                      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                        Security Explanation
                      </h3>
                    </div>

                    <p className="max-w-4xl text-sm leading-7 text-slate-300">
                      {finding.explanation}
                    </p>

                  </div>

                  <div className="border-b border-slate-800 px-6 py-6">

                    <div className="mb-4">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                        Static Evidence
                      </h3>

                      <p className="mt-1 text-xs text-slate-600">
                        Signals detected during semantic analysis.
                      </p>
                    </div>

                    <div className="overflow-hidden rounded-xl border border-slate-800">

                      {finding.static_evidence.map(
                        (evidence, index) => (
                          <div
                            key={index}
                            className="flex flex-col gap-2 border-b border-slate-800 px-4 py-3 last:border-b-0 md:flex-row md:items-center md:justify-between"
                          >
                            <span className="text-sm text-slate-400">
                              {evidenceLabel(evidence)}
                            </span>

                            <span className="font-mono text-xs text-slate-300">
                              {String(evidenceValue(evidence))}
                            </span>
                          </div>
                        )
                      )}

                    </div>
                  </div>

                  <div className="border-b border-slate-800 px-6 py-6">

                    <div className="mb-4">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                        Verification Evidence
                      </h3>

                      <p className="mt-1 text-xs text-slate-600">
                        Evidence produced by the Foundry verification layer.
                      </p>
                    </div>

                    <div className="grid gap-3 md:grid-cols-2">

                      {finding.verification_evidence.map(
                        (evidence, index) => (
                          <div
                            key={index}
                            className="rounded-xl border border-slate-800 bg-slate-950/60 p-4"
                          >
                            <p className="text-xs uppercase tracking-wider text-slate-600">
                              {evidenceLabel(evidence)}
                            </p>

                            <p className="mt-2 break-all font-mono text-xs text-slate-300">
                              {String(evidenceValue(evidence))}
                            </p>
                          </div>
                        )
                      )}

                    </div>
                  </div>

                  <div className="bg-slate-950/40 px-6 py-4">

                    <div className="flex flex-wrap gap-x-6 gap-y-2 text-xs">

                      <div>
                        <span className="text-slate-600">
                          Finding
                        </span>

                        <span className="ml-2 font-mono text-slate-300">
                          #{finding.id}
                        </span>
                      </div>

                      <div>
                        <span className="text-slate-600">
                          Pattern
                        </span>

                        <span className="ml-2 font-mono text-slate-300">
                          {finding.pattern_id}
                        </span>
                      </div>

                      <div>
                        <span className="text-slate-600">
                          Created
                        </span>

                        <span className="ml-2 text-slate-300">
                          {new Date(
                            finding.created_at
                          ).toLocaleString()}
                        </span>
                      </div>

                    </div>
                  </div>

                </article>
              ))}

              {data.items.length === 0 && (
                <div className="rounded-2xl border border-slate-800 bg-slate-900 p-12 text-center">

                  <p className="text-sm font-medium text-slate-300">
                    No security findings yet
                  </p>

                  <p className="mt-2 text-sm text-slate-600">
                    Run the security analysis pipeline to generate findings.
                  </p>

                </div>
              )}

            </section>
          </>
        )}

      </div>
    </main>
  );
}
