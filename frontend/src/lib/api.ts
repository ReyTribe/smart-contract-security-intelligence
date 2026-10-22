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
  status: "queued" | "running" | "done" | "failed" | "cancelled" | "interrupted";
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

export type Tier = "confirmed" | "likely" | "informational" | "rejected";

export type Hypothesis = {
  id: string;
  family: string;
  variant: string;
  title: string;
  severity: string;
  final_severity: string;
  confidence: string;
  tier: Tier;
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
  recommendation?: string | null;
  poc_plan?: string | null;
};

/** A run: a fetched target or a held-out evaluation clone (GET /api/runs). */
export type RunKind = "target" | "evaluation";
export type RunStatus = "queued" | "running" | "done" | "failed" | "cancelled" | "interrupted" | "complete" | "idle";
export type Run = {
  id: string;
  kind: RunKind;
  label: string;
  origin: string;
  root: string;
  created_at: string;
  ecosystem: string;
  build_ok: boolean | null;
  verification: string[];
  commit: string | null;
  chain: string | null;
  notes: string[];
  audit_dir: string;
  status: RunStatus;
  job_id: string | null;
  current_stage: string | null;
  stages_done: number;
  stage_count: number;
  tiers: Partial<Record<Tier, number>>;
  updated_at: string | null;
};

export type StageStatus = "pending" | "in_progress" | "done" | "failed" | "cancelled" | "interrupted";
export type PipelineStage = {
  key: string;
  title: string;
  status: StageStatus;
  updated_at: string | null;
  detail: Record<string, unknown>;
};

/** GET /api/runs/{id} */
export type RunDetail = Run & { pipeline: PipelineStage[]; unexplained_entry_points?: string[] };

/** Human triage of a finding (POST /api/runs/{id}/findings/{fid}/triage). */
export type Triage = {
  status: "open" | "acknowledged" | "fixed" | "accepted-risk" | "false-positive";
  note: string;
  updated_at: string | null;
  history: { status: Triage["status"]; note: string; at: string }[];
};

/** GET /api/findings and /api/runs/{id}/findings */
export type FindingRow = Hypothesis & {
  triage?: Triage;
  contested: boolean;
  verification: string;
  discovery_stage: string;
  poc_status: string;
  run_id: string;
  run_label: string;
  run_kind: RunKind;
};

/** GET /api/system */
export type SystemInfo = {
  tools: { forge: string | null; claude: string | null; halmos?: string | null; echidna?: string | null };
  knowledge_bank: Record<string, number>;
  cards: { families: number; variants: number; with_errors: string[] };
  jobs: Record<string, number>;
  privacy: string;
};

/** GET /api/kb/findings/{uid} */
export type KbFinding = {
  uid: string;
  title: string;
  severity: string | null;
  body: string | null;
  url: string | null;
  firm: string | null;
  protocol: string | null;
  report_date: string | null;
  document: string | null;
};

/** GET /api/kb/exploits/{uid} */
export type KbExploit = {
  uid: string;
  name: string;
  incident_date: string | null;
  loss: string | null;
  root_cause: string | null;
  poc_url: string | null;
  body: string | null;
  poc_code: string | null;
};

/** GET /api/kb/stats (subset of fields used by the UI). */
export type KbStats = {
  documents: number;
  reports: number;
  findings: number;
  duplicates: number;
  exploits: number;
  exploits_with_poc?: number;
  checklist: number;
};

/** GET /api/kb/families */
export type FamilySummary = { id: string; name: string; scope: string; variants: number; has_cards: boolean };

/** GET /api/kb/search */
export type SearchHit = {
  kind: string;
  uid: string | null;
  title: string;
  severity: string | null;
  firm: string | null;
  protocol: string | null;
  report_date: string | null;
  url: string | null;
  tags: string[] | null;
  snippet?: string | null;
  categories?: string[] | null;
};

/** A real exploit a heuristic variant was distilled from. */
export type Incident = { uid: string; note?: string };

export type HeuristicVariant = {
  id: string;
  name: string;
  severity: string;
  root_cause: string;
  preconditions?: string[];
  code_signals?: string[];
  questions?: string[];
  invariant?: string;
  false_positive_guards?: string[];
  exploit_scenario?: string;
  poc_recipe?: string[];
  fix?: string;
  protocol_types?: string[];
  examples?: string[];
  incidents?: Incident[];
};

/** GET /api/kb/heuristics/{family} */
export type HeuristicFamily = {
  family: string;
  summary: string;
  specialist_brief: string;
  triggers?: string[];
  variants: HeuristicVariant[];
};

/** GET /api/evaluations */
export type EvaluationSummary = {
  slug: string;
  title: string;
  contest: string;
  platform: string;
  date: string;
  official_total: number;
  found_any: number;
  found_reported: number;
  reported: number;
  confirmed: number;
  summary: string;
};

/** GET /api/evaluations/{slug} */
export type EvaluationDetail = EvaluationSummary & {
  notes_markdown: string | null;
  report_markdown: string | null;
};

export type EvaluationResult = "full" | "partial" | "none" | "clean";

/** Classify an evaluation by how many official findings the report contained. */
export function evaluationResult(e: Pick<EvaluationSummary, "official_total" | "found_reported">): EvaluationResult {
  if (e.official_total === 0) return "clean"; // false-positive test: no official issue to find
  if (e.found_reported >= e.official_total) return "full";
  if (e.found_reported > 0) return "partial";
  return "none";
}

/** Knowledge-bank item route: uids may contain "/" so each segment is encoded. */
export function kbItemHref(uid: string) {
  return `/knowledge/item/${uid.split("/").map(encodeURIComponent).join("/")}`;
}

/** Evaluation run ids are "eval-<contest slug>". */
export function evaluationSlug(runId: string) {
  return runId.startsWith("eval-") ? runId.slice(5) : null;
}

export async function waitForJob(jobId: string, onUpdate?: (job: Job) => void): Promise<Job> {
  for (;;) {
    const job = await api<Job>(`/api/jobs/${jobId}`);
    onUpdate?.(job);
    if (!["queued", "running"].includes(job.status)) return job;
    await new Promise((resolve) => setTimeout(resolve, 1500));
  }
}
