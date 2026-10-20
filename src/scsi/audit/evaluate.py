"""
Evaluate an audit against a held-out contest's published findings.

    groundtruth: the contest's valid findings from the knowledge bank, with
                 code permalinks turned into project-relative file:line spans
    candidates:  for each ground-truth finding, the closest hypotheses by
                 file/line overlap and wording, written for a judge
    score:       once judgments.json exists ({gt_id: hypothesis_id | null}),
                 recall by severity, precision of reported hypotheses, and
                 the list of unmatched hypotheses (false positive or unknown)

Matching is suggested automatically but decided by a judge (a person or a
skeptical agent): same root cause in the same place counts, a different
bug in the same function does not.
"""

import json
import re
import sqlite3
from pathlib import Path

from scsi.audit.hypotheses import SEVERITIES, Hypothesis, build_report
from scsi.knowledge.dedup import jaccard, normalize_title, trigrams, words


PERMALINK_RE = re.compile(r"github\.com/[^/]+/[^/]+/blob/[^/]+/([^#\s]+)(?:#L(\d+)(?:-L(\d+))?)?")


def groundtruth(conn: sqlite3.Connection, source: str, external_id: str, project_subdir: str = "") -> list[dict]:
    rows = conn.execute(
        """
        SELECT f.local_id, f.severity, f.title, f.description, f.code_refs, f.url
        FROM findings f JOIN reports r ON r.id = f.report_id JOIN documents d ON d.id = r.document_id
        WHERE d.source = ? AND d.external_id = ? AND f.severity IN ('critical', 'high', 'medium')
        ORDER BY f.id
        """,
        (source, external_id),
    ).fetchall()
    prefix = project_subdir.strip("/") + "/" if project_subdir else ""
    findings = []
    for row in rows:
        locations = []
        for ref in json.loads(row["code_refs"] or "[]"):
            match = PERMALINK_RE.search(ref)
            if not match:
                continue
            path, start, end = match.groups()
            path = path.removeprefix(prefix)
            locations.append(f"{path}:{start}-{end}" if end else f"{path}:{start}" if start else path)
        findings.append({
            "id": row["local_id"], "severity": row["severity"], "title": row["title"],
            "summary": (row["description"] or "")[:1500], "locations": list(dict.fromkeys(locations)),
            "url": row["url"],
        })
    return findings


def _spans(locations: list[str]) -> list[tuple[str, int, int]]:
    spans = []
    for location in locations:
        path, _, span = location.partition(":")
        if not span:
            spans.append((path, 0, 10**9))
            continue
        start, _, end = span.partition("-")
        spans.append((path, int(start), int(end or start)))
    return spans


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def similarity(gt: dict, h: Hypothesis) -> float:
    gt_spans, h_spans = _spans(gt["locations"]), _spans(h.locations)
    same_file = any(_basename(a[0]) == _basename(b[0]) for a in gt_spans for b in h_spans)
    near = any(_basename(a[0]) == _basename(b[0]) and a[1] - 15 <= b[2] and b[1] <= a[2] + 15
               for a in gt_spans for b in h_spans)
    title = jaccard(trigrams(normalize_title(gt["title"])), trigrams(normalize_title(h.title)))
    text = jaccard(words(gt["summary"], 200), words(f"{h.description} {h.impact}", 200))
    return round(0.25 * same_file + 0.25 * near + 0.3 * title + 0.2 * text * 2, 3)


def candidates(gt: list[dict], hypotheses: list[Hypothesis], top: int = 4) -> str:
    lines = ["# Matching candidates", "",
             "For each ground-truth finding decide which hypothesis (if any) reports the SAME root cause "
             "at the same place. Write judgments.json as {\"<gt id>\": \"<hypothesis id>\" or null}.", ""]
    for finding in gt:
        lines += [f"## {finding['id']} [{finding['severity']}] {finding['title']}",
                  f"locations: {', '.join(finding['locations']) or 'none'}", "", finding["summary"][:900], "",
                  "Candidates:"]
        ranked = sorted(hypotheses, key=lambda h: -similarity(finding, h))[:top]
        for h in ranked:
            lines.append(f"- `{h.id}` ({similarity(finding, h)}) [{h.final_severity}, {h.tier}] {h.title} "
                         f"@ {', '.join(h.locations)}")
        lines.append("")
    return "\n".join(lines)


def score(gt: list[dict], hypotheses: list[Hypothesis], judgments: dict[str, str | None]) -> dict:
    reported = [h for h in hypotheses if h.tier in {"confirmed", "likely"}]
    by_id = {h.id: h for h in hypotheses}
    matched_ids = {hid for hid in judgments.values() if hid}
    found = [g for g in gt if judgments.get(g["id"]) in by_id]
    found_reported = [g for g in found if by_id[judgments[g["id"]]].tier in {"confirmed", "likely"}]

    def recall(items, pool):
        return round(len(items) / len(pool), 3) if pool else None

    per_severity = {}
    for severity in SEVERITIES[:3]:
        pool = [g for g in gt if g["severity"] == severity]
        if pool:
            per_severity[severity] = {
                "total": len(pool),
                "found_any_tier": sum(g in found for g in pool),
                "found_reported": sum(g in found_reported for g in pool),
            }
    unmatched_reported = [h for h in reported if h.id not in matched_ids]
    # Findings the contest itself published as known before it started (e.g. an
    # automated pre-scan like V12) were out of scope for the auditor; report
    # recall on the eligible ones separately.
    eligible = [g for g in gt if not g.get("known_issue")]
    return {
        "ground_truth": len(gt),
        "hypotheses": len(hypotheses),
        "reported": len(reported),
        "recall_any_tier": recall(found, gt),
        "recall_reported": recall(found_reported, gt),
        "precision_reported": round((len(reported) - len(unmatched_reported)) / len(reported), 3) if reported else None,
        "eligible_ground_truth": len(eligible),
        "recall_any_tier_eligible": recall([g for g in found if g in eligible], eligible),
        "recall_reported_eligible": recall([g for g in found_reported if g in eligible], eligible),
        "per_severity": per_severity,
        "missed": [f"{g['id']} {g['title']}" for g in gt if g not in found],
        "unmatched_reported": [f"{h.id} [{h.final_severity}] {h.title}" for h in unmatched_reported],
        "note": "unmatched_reported mixes false positives with valid issues the contest did not list; "
                "review them before calling them false positives.",
    }


def load_for_scoring(audit_dir: Path) -> tuple[list[dict], list[Hypothesis]]:
    gt = json.loads((audit_dir / "ground-truth.json").read_text())
    _, _, hypotheses = build_report(audit_dir, audit_dir.parent.name)
    return gt, hypotheses
