import type { ReactNode } from "react";
import type { EvaluationResult, Tier } from "@/lib/api";

export type Tone = "critical" | "high" | "medium" | "low" | "info" | "ok" | "accent" | "accent-soft" | "muted";

export function Badge({ children, tone = "info", className = "" }: { children: ReactNode; tone?: Tone; className?: string }) {
  return (
    <span
      className={`tone-${tone} inline-flex shrink-0 items-center rounded-md border px-1.5 py-0.5 text-xs font-medium leading-4 whitespace-nowrap ${className}`}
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

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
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
  confirmed: "accent",
  likely: "accent-soft",
  informational: "info",
  rejected: "muted",
};

export function TierBadge({ tier }: { tier: Tier }) {
  return <Badge tone={TIER_TONE[tier] ?? "info"}>{TIER_LABEL[tier] ?? tier}</Badge>;
}

export function JobStatus({ status }: { status: string }) {
  const tone: Tone = status === "done" ? "ok" : status === "failed" || status === "interrupted" ? "critical" : "medium";
  return <Badge tone={tone}>{status}</Badge>;
}

export const RESULT_LABEL: Record<EvaluationResult, string> = {
  full: "Full recall",
  partial: "Partial recall",
  none: "No match",
};

export function ResultBadge({ result }: { result: EvaluationResult }) {
  const tone: Tone = result === "full" ? "ok" : result === "partial" ? "medium" : "info";
  return <Badge tone={tone}>{RESULT_LABEL[result]}</Badge>;
}
