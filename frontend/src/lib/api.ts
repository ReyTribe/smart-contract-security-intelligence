export const API_BASE = process.env.NEXT_PUBLIC_API_BASE ?? "http://127.0.0.1:8000"; // the API binds to 127.0.0.1; "localhost" can resolve to ::1 first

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
  status: "queued" | "running" | "done" | "failed" | "cancelled" | "interrupted" | "paused";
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
export type RunStatus = "queued" | "running" | "done" | "failed" | "cancelled" | "interrupted" | "paused" | "complete" | "idle";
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

/** Agent cost of a run (usage.json summary). */
export type UsageSummary = {
  agents: number;
  tokens: number;
  agent_hours: number;
  failed_or_stopped: number;
  by_stage: Record<string, { agents: number; tokens: number; duration_ms: number }>;
};
export type UsageRecord = { stage: string; agent: string; tokens: number; duration_ms: number; status: string; at?: string };

/** GET /api/runs/{id} */
export type RunDetail = Run & { pipeline: PipelineStage[]; unexplained_entry_points?: string[]; usage?: UsageSummary | null };

/** A Halmos or Echidna result (formal/results.json). */
export type FormalResult = {
  tool: string;
  file?: string;
  contract?: string;
  property: string;
  status: string;
  invariant: string | null;
  detail?: string;
};

/** One invariant of the ledger with what was run against it. */
export type Invariant = {
  id: string;
  statement: string;
  kind?: string;
  functions?: string[];
  testable?: boolean;
  fuzz: { status: string; test?: string; runs?: number; notes?: string } | null;
  formal: FormalResult[];
};

export type Impact = {
  chain: string;
  addresses: string[];
  at: string;
  holdings: { address: string; asset: string; amount: number; usd: number | null }[];
  total_usd: number;
  unpriced: string[];
  errors: string[];
};

export type DiffScope = {
  base: string;
  head: string;
  changed_files: string[];
  removed_files: string[];
  changed_functions: string[];
  affected_entry_points: string[];
  unmapped_changes: string[];
};

/** GET /api/runs/{id}/assurance */
export type Assurance = {
  invariants: Invariant[];
  unlinked_results: FormalResult[];
  coverage: { entry_points: number; covered: number; rows: { entry_point: string; hunters: string[] }[] };
  impact: Impact | null;
  diff: DiffScope | null;
  usage: { summary: UsageSummary; records: UsageRecord[] } | null;
  workspace: boolean;
};

/** Human triage of a finding (POST /api/runs/{id}/findings/{fid}/triage). */
export type Triage = {
  status: "open" | "submitted" | "not-submitting" | "acknowledged" | "fixed" | "accepted-risk" | "false-positive";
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
  /** Review lane on top of the tier: nothing is dropped; "recheck" gets a fresh skeptic and a PoC attempt. */
  lane?: Lane;
  recheck_reasons?: string[];
  rechecked?: boolean;
  /** Noise filter: probability a judge would call it valid (advisory; absent without a trained model). */
  validity?: number | null;
};

export type Lane = "submit" | "recheck" | "lead" | "rejected";

/** GET /api/system */
export type SystemInfo = {
  tools: { forge: string | null; claude: string | null; halmos?: string | null; echidna?: string | null; heimdall?: string | null };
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
  /** Largest contest payout on the finding (imported contest results). */
  payout?: number | null;
};

/** POST /api/kb/results/parse and /api/kb/results/import */
export type ContestResult = { issue: number | null; title: string; severity: string; finder: string | null; payout: number | null };
export type ContestResultsSummary = {
  platform: string;
  contest: string;
  facts: {
    name: string | null; counts: Record<string, number>; total_rewards: number | null; currency: string | null;
    nsloc: number | null; start: string | null; end: string | null; commit: string | null;
  };
  results: number;
  bank_findings: number;
  documents: string[];
  matched: (ContestResult & { uid: string; bank_title: string; method: string; score: number })[];
  created: (ContestResult & { uid?: string })[];
  warnings: string[];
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

/** Bug-bounty programs (GET /api/programs). */
export type ProgramAsset = { id: string; kind: "address" | "github" | "zip" | "other"; value: string; chain: string | null; notes: string; runs: string[]; run_details?: Run[] };
export type SubmissionStatus = "draft" | "submitted" | "acknowledged" | "duplicate" | "rejected" | "accepted" | "paid" | "withdrawn";
export type Submission = {
  id: string;
  run_id: string;
  finding_id: string;
  title: string;
  severity: string;
  status: SubmissionStatus;
  created_at: string;
  snapshot: Partial<FindingRow> & { run_label?: string };
  platform_ref: string;
  reward: string;
  impact: string;
  history: { status: SubmissionStatus; note: string; at: string }[];
  warnings?: string[];
};
/** What the program's platform requires and what still blocks a submission. */
export type SubmissionCheck = {
  blockers: string[];
  platform: string;
  min_severity: string;
  poc_required: "all" | "high+" | "recommended";
  scale: string;
  rules: string[];
  source: string;
  impacts: Record<string, string[]>;
};
export type Program = {
  id: string;
  name: string;
  platform: string;
  url: string;
  status: "active" | "paused" | "closed";
  authorized: boolean;
  authorization_note: string;
  created_at: string;
  rewards: string;
  out_of_scope: string[];
  assets: ProgramAsset[];
  submissions: Submission[];
  submission_counts: Partial<Record<SubmissionStatus, number>>;
  /** In-scope impacts, the PoC rule and Immunefi primacy, from a scope import. */
  impacts?: { severity: string | null; impact: string }[];
  poc_required?: boolean | null;
  primacy?: "impact" | "rules" | null;
};
/** A scope proposal parsed from pasted program text or a JSON/CSV file (POST /api/programs/{id}/scope/parse). */
export type ScopeAsset = {
  kind: "address" | "github" | "other";
  value: string;
  chain: string | null;
  label: string;
  type: string;
  include: boolean;
  problem?: string;
};
export type ScopeProposal = {
  assets: ScopeAsset[];
  impacts: { severity: string | null; impact: string; known: boolean }[];
  rewards: { severity: string; reward: string }[];
  rewards_text: string;
  out_of_scope: string[];
  poc_required: boolean | null;
  primacy: "impact" | "rules" | null;
  warnings: string[];
};
