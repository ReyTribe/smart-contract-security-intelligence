import type { ReactNode } from "react";
import type { EvaluationResult, StageStatus, Tier } from "@/lib/api";

export type Tone =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info"
  | "ok"
  | "warn"
  | "accent"
  | "accent-soft"
  | "neutral"
  | "muted";

export function Badge({
  children,
  tone = "info",
  className = "",
  title,
}: {
  children: ReactNode;
  tone?: Tone;
  className?: string;
  title?: string;
}) {
  return (
    <span
      title={title}
      className={`tone-${tone} inline-flex shrink-0 items-center gap-1 rounded-md border px-1.5 py-0.5 text-xs font-medium leading-4 whitespace-nowrap ${className}`}
    >
      {children}
    </span>
  );
}

export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITY_ORDER)[number];

/** Map backend severity strings (informational, gas, none...) onto the five display levels. */
export function normalizeSeverity(value: string | null | undefined): Severity {
  const v = (value ?? "").toLowerCase();
  if (v === "critical" || v === "high" || v === "medium" || v === "low") return v;
  return "info";
}

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

/** Solid colour per severity, for bars and dots. */
export const SEVERITY_BAR: Record<Severity, string> = {
  critical: "bg-critical",
  high: "bg-high",
  medium: "bg-medium",
  low: "bg-low",
  info: "bg-info",
};

export function SeverityBadge({ severity }: { severity: string | null | undefined }) {
  const level = normalizeSeverity(severity);
  const raw = (severity ?? "").toLowerCase();
  const label = level === "info" && raw && raw !== "info" ? raw.charAt(0).toUpperCase() + raw.slice(1) : SEVERITY_LABEL[level];
  return <Badge tone={level}>{label}</Badge>;
}

export const TIER_ORDER: Tier[] = ["confirmed", "likely", "informational", "rejected"];

export const TIER_LABEL: Record<Tier, string> = {
  confirmed: "Confirmed by PoC",
  likely: "Likely",
  informational: "Informational",
  rejected: "Rejected",
};

const TIER_TONE: Record<Tier, Tone> = {
  confirmed: "ok",
  likely: "neutral",
  informational: "info",
  rejected: "muted",
};

export function TierBadge({ tier }: { tier: Tier }) {
  return <Badge tone={TIER_TONE[tier] ?? "info"}>{TIER_LABEL[tier] ?? tier}</Badge>;
}

export const VERIFICATION_STATE_LABEL: Record<string, string> = {
  "poc-confirmed": "PoC confirmed",
  "poc-failed": "PoC failed",
  "poc-error": "PoC error",
  "skeptic-valid": "Skeptic: valid",
  "skeptic-invalid": "Skeptic: invalid",
  "skeptic-duplicate": "Skeptic: duplicate",
  "skeptic-needs-poc": "Skeptic: needs PoC",
  unreviewed: "Unreviewed",
};

export function verificationTone(state: string): Tone {
  if (state === "poc-confirmed") return "ok";
  if (state === "poc-failed" || state === "poc-error") return "critical";
  if (state === "unreviewed" || state === "skeptic-needs-poc") return "warn";
  if (state === "skeptic-valid") return "neutral";
  return "muted";
}

export function VerificationBadge({ state }: { state: string }) {
  return <Badge tone={verificationTone(state)}>{VERIFICATION_STATE_LABEL[state] ?? state}</Badge>;
}

export function PocBadge({ status }: { status: string }) {
  const tone: Tone =
    status === "confirmed" ? "ok" : status === "failed" || status === "error" ? "critical" : status === "not-attempted" ? "muted" : "warn";
  return <Badge tone={tone}>{status === "not-attempted" ? "no PoC" : `PoC ${status}`}</Badge>;
}

/** Run or job status. "complete" means the report stage has an artifact and no job is attached; "paused" means the
 *  Claude usage limit stopped the audit and the server resumes it after the reset. */
export function StatusBadge({ status }: { status: string }) {
  const tone: Tone =
    status === "done" || status === "complete"
      ? "ok"
      : status === "failed" || status === "interrupted"
        ? "critical"
        : status === "running" || status === "queued" || status === "in_progress"
          ? "accent-soft"
          : status === "cancelled" || status === "paused"
            ? "warn"
            : "muted";
  const label = status === "in_progress" ? "in progress" : status;
  return (
    <Badge tone={tone}>
      {(status === "running" || status === "in_progress") && (
        <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-current" aria-hidden="true" />
      )}
      {label}
    </Badge>
  );
}

export const JobStatus = StatusBadge;

export function StageStatusBadge({ status }: { status: StageStatus }) {
  return <StatusBadge status={status} />;
}

export const RESULT_LABEL: Record<EvaluationResult, string> = {
  full: "All official issues reported",
  partial: "Some official issues reported",
  clean: "False-positive test (no official issues)",
  none: "No official issue reported",
};

export function ResultBadge({ result }: { result: EvaluationResult }) {
  const tone: Tone = result === "full" ? "ok" : result === "partial" ? "warn" : result === "clean" ? "muted" : "info";
  return <Badge tone={tone}>{RESULT_LABEL[result]}</Badge>;
}

export function HeldOutBadge() {
  return (
    <Badge tone="neutral" title="The knowledge bank excludes this contest">
      Held-out evaluation
    </Badge>
  );
}
