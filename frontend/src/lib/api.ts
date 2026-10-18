export const API_BASE = process.env.NEXT_PUBLIC_API_BASE ?? "http://localhost:8000";

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, { cache: "no-store", ...init });
  if (!response.ok) {
    const body = await response.text();
    throw new Error(`${response.status}: ${body.slice(0, 300)}`);
  }
  return response.json() as Promise<T>;
}

export type Job = {
  id: string;
  kind: string;
  status: "queued" | "running" | "done" | "failed" | "interrupted";
  created_at: string;
  finished_at: string | null;
  error: string | null;
  result: Record<string, unknown>;
  target_id: string | null;
  log?: string;
};

export type Target = {
  id: string;
  kind: "github" | "chain" | "upload";
  origin: string;
  root: string;
  created_at: string;
  ref: string | null;
  commit: string | null;
  chain: string | null;
  implementation: string | null;
  framework: string | null;
  build_ok: boolean | null;
  build_log: string | null;
  notes: string[];
  audit: { recon: boolean; report: boolean; tiers?: Record<string, number> };
};

export type Hypothesis = {
  id: string;
  family: string;
  variant: string;
  title: string;
  severity: string;
  final_severity: string;
  confidence: string;
  tier: "confirmed" | "likely" | "informational" | "rejected";
  severity_disputed: boolean;
  locations: string[];
  description: string;
  attack_path: string[];
  preconditions: string[];
  impact: string;
  related_findings: string[];
  also_found_by: string[];
  verdict: { verdict: string; reason?: string; severity?: string } | null;
  poc: { status: string; test?: string; notes?: string } | null;
};

export async function waitForJob(jobId: string, onUpdate?: (job: Job) => void): Promise<Job> {
  for (;;) {
    const job = await api<Job>(`/api/jobs/${jobId}`);
    onUpdate?.(job);
    if (!["queued", "running"].includes(job.status)) return job;
    await new Promise((resolve) => setTimeout(resolve, 1500));
  }
}
