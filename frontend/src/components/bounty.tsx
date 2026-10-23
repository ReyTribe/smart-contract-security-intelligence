import { Badge, type Tone } from "@/components/badge";
import type { SubmissionStatus } from "@/lib/api";

export const PLATFORMS = ["immunefi", "cantina", "code4rena", "sherlock", "hackenproof", "hats", "private", "other"];

/** Mirrors bounty.TRANSITIONS on the server (which enforces it). */
export const NEXT_STATUS: Record<SubmissionStatus, SubmissionStatus[]> = {
  draft: ["submitted", "withdrawn"],
  submitted: ["acknowledged", "duplicate", "rejected", "accepted", "withdrawn"],
  acknowledged: ["accepted", "duplicate", "rejected"],
  accepted: ["paid"],
  duplicate: [],
  rejected: [],
  withdrawn: [],
  paid: [],
};

const STATUS_TONE: Record<SubmissionStatus, Tone> = {
  draft: "muted",
  submitted: "accent-soft",
  acknowledged: "neutral",
  duplicate: "warn",
  rejected: "critical",
  accepted: "ok",
  paid: "ok",
  withdrawn: "muted",
};

export function SubmissionStatusBadge({ status }: { status: SubmissionStatus }) {
  return <Badge tone={STATUS_TONE[status] ?? "muted"}>{status}</Badge>;
}

export function ProgramStatusBadge({ status }: { status: string }) {
  return <Badge tone={status === "active" ? "ok" : status === "paused" ? "warn" : "muted"}>{status}</Badge>;
}
