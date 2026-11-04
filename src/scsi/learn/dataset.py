"""
One row per merged hypothesis of every finished audit we can find.

Sources:
  data/eval/<slug>/**/.scsi-audit        evaluation runs; labelled by judgments.json
                                         ({official id: hypothesis id | null}, see audit/evaluate.py)
  ~/.scsi/targets/<id>/**/.scsi-audit    web-app runs; labelled by triage.json
                                         (fixed/acknowledged = 1, false-positive = 0)

Label: 1 = the hypothesis matched an official Medium+ (or the user confirmed
it), 0 = it did not (or the user called it a false positive), None = unknown.
In a judged contest "did not match" mixes false positives with real issues
the contest did not list; that noise is part of the data.

The features use only what exists when the audit finishes (hunter copies,
skeptic verdicts, PoC and fuzz results, the report tier), so `score` can
compute them for a new audit.
"""

import json
import math
import re
from pathlib import Path

from scsi.audit.hypotheses import SEVERITIES, Hypothesis, apply_results, load_hypotheses, merge
from scsi.config import PROJECT_ROOT

SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
CONF = {"high": 2, "medium": 1, "low": 0}
REPORTED = {"confirmed", "likely"}
INV_RE = re.compile(r"\bINV-?\d+\b")
TRIAGE_LABEL = {"fixed": 1, "acknowledged": 1, "false-positive": 0}

# Numeric features, in model order. Keep in sync with `features()`.
FEATURES = [
    "n_hunters", "hunter_sev_max", "hunter_sev_min", "confidence", "final_sev", "sev_drop",
    "has_verdict", "n_reviews", "n_valid", "n_needs_poc", "n_invalid", "n_duplicate",
    "skeptic_sev_max", "skeptic_sev_min", "skeptic_split",
    "severity_disputed", "contested",
    "poc_confirmed", "poc_failed", "poc_error", "poc_safety_stopped", "poc_not_attempted",
    "fuzz_family", "fuzz_broken_link", "fuzz_holds_link",
    "found_by_gap", "found_by_family", "gap_only", "chain_family",
    "tier_confirmed", "tier_likely", "tier_informational",
    "log_text_len", "n_locations", "n_attack_steps", "n_preconditions", "n_related",
]


def eval_platforms() -> dict[str, str]:
    path = PROJECT_ROOT / "docs" / "evaluations" / "index.json"
    try:
        return {e["slug"]: e.get("platform", "") for e in json.loads(path.read_text())}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def find_audits(roots: list[Path] | None = None) -> list[tuple[str, Path]]:
    """(group id, audit dir) pairs. The group is the contest slug or the web-app target id."""
    if roots is None:
        roots = [PROJECT_ROOT / "data" / "eval", Path.home() / ".scsi" / "targets"]
    found = []
    for root in roots:
        if not root.is_dir():
            continue
        for group in sorted(p for p in root.iterdir() if p.is_dir()):
            for audit in sorted(group.rglob(".scsi-audit")):
                rel = audit.relative_to(group).parts
                if "workspace" in rel or "node_modules" in rel or not (audit / "hypotheses").is_dir():
                    continue
                if any((audit / "hypotheses").glob("*.json")):
                    found.append((group.name, audit))
    return found


def _read(path: Path, default):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return default


def _raw_verdicts(audit_dir: Path, merged: list[Hypothesis]) -> dict[str, list[dict]]:
    """Every skeptic review per merged hypothesis (apply_results keeps only the surviving one)."""
    owner = {h.id: h.id for h in merged}
    owner |= {other.split("/", 1)[1]: h.id for h in merged for other in h.also_found_by}
    reviews: dict[str, list[dict]] = {}
    for path in sorted((audit_dir / "verdicts").glob("*.json")):
        items = _read(path, [])
        for item in items if isinstance(items, list) else [items]:
            if isinstance(item, dict) and str(item.get("id")) in owner:
                reviews.setdefault(owner[str(item["id"])], []).append(item)
    return reviews


def _fuzz_status(audit_dir: Path) -> dict[str, str]:
    results = _read(audit_dir / "fuzz" / "results.json", [])
    return {str(r.get("invariant")): str(r.get("status")) for r in results if isinstance(r, dict)} \
        if isinstance(results, list) else {}


def load_audit(audit_dir: Path) -> tuple[list[Hypothesis], dict[str, Hypothesis], dict[str, list[dict]], dict]:
    raw, _ = load_hypotheses(audit_dir)
    copies = {h.id: Hypothesis(**{**h.__dict__, "also_found_by": [], "locations": list(h.locations)}) for h in raw}
    merged = merge(raw)
    apply_results(audit_dir, merged)
    return merged, copies, _raw_verdicts(audit_dir, merged), _fuzz_status(audit_dir)


def features(h: Hypothesis, copies: dict[str, Hypothesis], reviews: list[dict], fuzz: dict[str, str]) -> dict:
    group = [copies.get(h.id, h)] + [copies[o.split("/", 1)[1]] for o in h.also_found_by
                                      if o.split("/", 1)[1] in copies]
    families = [c.family for c in group]
    hunter_sevs = [SEV[c.severity] for c in group]
    verdicts = [str(r.get("verdict")) for r in reviews]
    skeptic_sevs = [SEV[r["severity"]] for r in reviews if r.get("severity") in SEV] or [SEV[h.final_severity]]
    poc = h.poc or {}
    status = poc.get("status")
    safety = status in {"not-attempted", "error"} and "safety" in str(poc.get("notes", "")).lower()
    text = " ".join([h.title, h.description, h.impact, " ".join(h.attack_path)])
    invs = set(INV_RE.findall(text))
    tier = h.tier
    gap = [f.startswith("gap-") for f in families]
    return {
        "n_hunters": len(group),
        "hunter_sev_max": max(hunter_sevs),
        "hunter_sev_min": min(hunter_sevs),
        "confidence": CONF.get(h.confidence, 1),
        "final_sev": SEV[h.final_severity],
        "sev_drop": max(hunter_sevs) - SEV[h.final_severity],
        "has_verdict": int(bool(reviews)),
        "n_reviews": len(reviews),
        "n_valid": verdicts.count("valid"),
        "n_needs_poc": verdicts.count("needs-poc"),
        "n_invalid": verdicts.count("invalid"),
        "n_duplicate": verdicts.count("duplicate"),
        "skeptic_sev_max": max(skeptic_sevs),
        "skeptic_sev_min": min(skeptic_sevs),
        "skeptic_split": int(len(set(verdicts)) > 1),
        "severity_disputed": int(h.severity_disputed),
        "contested": int(h.contested),
        "poc_confirmed": int(status == "confirmed"),
        "poc_failed": int(status == "failed"),
        "poc_error": int(status == "error" and not safety),
        "poc_safety_stopped": int(safety),
        "poc_not_attempted": int(status == "not-attempted" and not safety),
        "fuzz_family": int(any(f == "invariant-fuzz" for f in families)),
        "fuzz_broken_link": int(any(fuzz.get(i) == "broken" for i in invs)),
        "fuzz_holds_link": int(any(fuzz.get(i) in {"holds", "proved"} for i in invs)),
        "found_by_gap": int(any(gap)),
        "found_by_family": int(not all(gap)),
        "gap_only": int(all(gap)),
        "chain_family": int("chain" in families),
        "tier_confirmed": int(tier == "confirmed"),
        "tier_likely": int(tier == "likely"),
        "tier_informational": int(tier == "informational"),
        "log_text_len": round(math.log1p(len(text)), 3),
        "n_locations": len(h.locations),
        "n_attack_steps": len(h.attack_path),
        "n_preconditions": len(h.preconditions),
        "n_related": len(h.related_findings),
    }


def labels(audit_dir: Path, merged: list[Hypothesis],
           judgments: dict | None = None) -> tuple[dict[str, int], str | None, dict[str, list[str]]]:
    """Per hypothesis id: label, the label source, and the official ids it matched."""
    owner = {h.id: h.id for h in merged}
    owner |= {other.split("/", 1)[1]: h.id for h in merged for other in h.also_found_by}
    if judgments is None:
        judgments = _read(audit_dir / "judgments.json", None)
    if isinstance(judgments, dict):
        matched: dict[str, list[str]] = {}
        for gt_id, hid in judgments.items():
            if hid and str(hid) in owner:
                matched.setdefault(owner[str(hid)], []).append(gt_id)
        return {h.id: int(h.id in matched) for h in merged}, "official", matched
    triage = _read(audit_dir / "triage.json", {})
    out = {}
    for hid, entry in (triage.items() if isinstance(triage, dict) else []):
        status = entry.get("status") if isinstance(entry, dict) else None
        if status in TRIAGE_LABEL and hid in owner:
            out[owner[hid]] = TRIAGE_LABEL[status]
    return out, ("triage" if out else None), {}


def audit_rows(group: str, audit_dir: Path, platform: str = "", judgments: dict | None = None) -> list[dict]:
    merged, copies, reviews, fuzz = load_audit(audit_dir)
    label, source, matched = labels(audit_dir, merged, judgments)
    rows = []
    for h in merged:
        rows.append({
            "group": group, "platform": platform, "audit_dir": str(audit_dir), "id": h.id,
            "family": h.family, "title": h.title[:160], "tier": h.tier,
            "severity": h.severity, "final_severity": h.final_severity,
            "reported": h.tier in REPORTED and SEVERITIES.index(h.final_severity) <= SEVERITIES.index("medium")
            or (h.tier in REPORTED and h.severity_disputed),
            "label": label.get(h.id), "label_source": source if h.id in label else None,
            "matched": matched.get(h.id, []),
            "features": features(h, copies, reviews.get(h.id, []), fuzz),
        })
    return rows


EXTRA_JUDGMENTS = PROJECT_ROOT / "data" / "learn" / "judgments.json"


def build(roots: list[Path] | None = None, extra: Path | None = None) -> list[dict]:
    """
    `extra` ({target id: {contest, platform, judgments}}) labels web-app runs
    of contests graded by hand in docs/evaluations; their group becomes the
    contest slug so leave-one-contest-out keeps them together.
    """
    platforms = eval_platforms()
    overrides = _read(extra or EXTRA_JUDGMENTS, {})
    rows = []
    for group, audit_dir in find_audits(roots):
        known = overrides.get(group) if isinstance(overrides.get(group), dict) else None
        if known:
            group = known.get("contest", group)
        try:
            rows += audit_rows(group, audit_dir, (known or {}).get("platform") or platforms.get(group, ""),
                               (known or {}).get("judgments"))
        except (OSError, ValueError, KeyError) as exc:
            print(f"skipped {audit_dir}: {exc}")
    return rows


def write(rows: list[dict], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))


def read(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def summary(rows: list[dict]) -> str:
    groups: dict[str, list[dict]] = {}
    for r in rows:
        groups.setdefault(r["group"], []).append(r)
    lines = [f"{'group':52} {'rows':>4} {'lab':>4} {'pos':>4} {'rep':>4}  source"]
    for g, items in groups.items():
        lab = [r for r in items if r["label"] is not None]
        lines.append(f"{g[:52]:52} {len(items):>4} {len(lab):>4} {sum(r['label'] == 1 for r in lab):>4} "
                     f"{sum(r['reported'] for r in items):>4}  {items[0]['label_source'] or '-'}")
    lab = [r for r in rows if r["label"] is not None]
    lines.append(f"total: {len(rows)} rows, {len(lab)} labelled, {sum(r['label'] == 1 for r in lab)} positive, "
                 f"{len(groups)} audits")
    return "\n".join(lines)
