"""
Open leads: suspicions a hunter could not trace to a full attack path.

Hunters used to list leads only in their reply, where they died. On Mantra DEX
five real contest findings first appeared as leads (H-09 in one batch's reply
was filed as a hypothesis only by another batch's repeat; M-19, H-03, H-04 and
M-07 never left the replies). Now every hunter writes `open-leads/<key>.json`,
repeat briefs hand a hunter its own open leads first, and `collect` lists the
leads no hypothesis covers so a lead closer can promote or dismiss each one.

Dismissed ideas are logged too (`dismissed/<key>.json`). B612's harness
benchmark found 9 of 11 missed bugs had been seen by a hunter and argued away
on a wrong trust or design assumption. A hunter may log why it dropped an
idea, but trust and intended-design calls belong to the skeptics: a dismissal
whose reason class is `trust` or `by-design` comes back here as an open lead.
"""

import json
import re
from pathlib import Path

from scsi.audit.hypotheses import LOCATION_PREFIX_RE, load_hypotheses
from scsi.knowledge.dedup import jaccard, normalize_title, trigrams, words

FOLDER = "open-leads"
LEAD_FIELDS = {"id": str, "title": str, "locations": list, "next_check": str}
VERDICTS = {"promoted", "dismissed", "duplicate"}
DISMISSED_FOLDER = "dismissed"
DISMISS_FIELDS = {"id": str, "title": str, "locations": list, "reason_class": str, "reason": str}
DISMISS_REASONS = {"trust", "by-design", "guarded", "unreachable", "duplicate", "out-of-scope", "other"}
# Reasons only the judging stage may decide: these dismissals reopen as leads.
REOPEN_REASONS = {"trust", "by-design"}


def _spans(locations: list[str]) -> list[tuple[str, int, int]]:
    spans = []
    for location in locations:
        match = LOCATION_PREFIX_RE.match(str(location).strip())
        if not match:
            continue
        path, _, span = match.group(0).partition(":")
        start, _, end = span.partition("-")
        spans.append((path, int(start), int(end or start)))
    return spans


def load(audit_dir: Path, key: str | None = None) -> tuple[list[dict], list[str]]:
    """Leads from open-leads/*.json (or one hunter's files, every round), each tagged with its source."""
    leads, errors = [], []
    folder = audit_dir / FOLDER
    for path in sorted(folder.glob("*.json")) if folder.exists() else []:
        if key is not None and re.sub(r"-r\d+$", "", path.stem) != key:
            continue
        try:
            items = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{FOLDER}/{path.name}: invalid JSON: {exc}")
            continue
        for index, item in enumerate(items if isinstance(items, list) else []):
            where = f"{FOLDER}/{path.name}[{index}]"
            if not isinstance(item, dict):
                errors.append(f"{where}: must be an object")
                continue
            if isinstance(item.get("locations"), str):
                item["locations"] = [item["locations"]]
            missing = [n for n, kind in LEAD_FIELDS.items() if not isinstance(item.get(n), kind) or not item.get(n)]
            if missing:
                errors.append(f"{where}: missing {', '.join(missing)}")
                continue
            if not _spans(item["locations"]):
                errors.append(f"{where}: locations need path:line")
                continue
            leads.append({**item, "source": path.stem})
    return leads, errors


def load_dismissed(audit_dir: Path) -> tuple[list[dict], list[str]]:
    """Ideas hunters dropped (dismissed/*.json), each tagged with its source."""
    items_out, errors = [], []
    folder = audit_dir / DISMISSED_FOLDER
    for path in sorted(folder.glob("*.json")) if folder.exists() else []:
        try:
            items = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{DISMISSED_FOLDER}/{path.name}: invalid JSON: {exc}")
            continue
        for index, item in enumerate(items if isinstance(items, list) else []):
            where = f"{DISMISSED_FOLDER}/{path.name}[{index}]"
            if not isinstance(item, dict):
                errors.append(f"{where}: must be an object")
                continue
            if isinstance(item.get("locations"), str):
                item["locations"] = [item["locations"]]
            missing = [n for n, kind in DISMISS_FIELDS.items() if not isinstance(item.get(n), kind) or not item.get(n)]
            if missing:
                errors.append(f"{where}: missing {', '.join(missing)}")
                continue
            if item["reason_class"] not in DISMISS_REASONS:
                errors.append(f"{where}: reason_class must be one of {', '.join(sorted(DISMISS_REASONS))}")
                continue
            if not _spans(item["locations"]):
                errors.append(f"{where}: locations need path:line")
                continue
            items_out.append({**item, "source": f"{DISMISSED_FOLDER}/{path.stem}"})
    return items_out, errors


def covered_by(lead: dict, hypotheses) -> str | None:
    """The hypothesis id that already covers this lead (same lines and a similar title or text)."""
    lead_spans = _spans(lead["locations"])
    for h in hypotheses:
        near = any(fa == fb and sa <= eb + 3 and sb <= ea + 3
                   for fa, sa, ea in lead_spans for fb, sb, eb in _spans(h.locations))
        if not near:
            continue
        title = jaccard(trigrams(normalize_title(lead["title"])), trigrams(normalize_title(h.title)))
        text = jaccard(words(lead["title"] + " " + lead.get("next_check", ""), 300), words(h.description, 300))
        if title >= 0.35 or text >= 0.12:
            return h.id
    return None


def collect(audit_dir: Path) -> dict:
    """Write open-leads.md: every lead, whether a hypothesis covers it, and the closer's verdict if any."""
    leads, errors = load(audit_dir)
    dismissed, dismiss_errors = load_dismissed(audit_dir)
    errors += dismiss_errors
    for item in dismissed:
        if item["reason_class"] in REOPEN_REASONS:
            leads.append({**item, "next_check": f"dismissed on {item['reason_class']} grounds ({item['reason']}); "
                                                f"trace the attack path without that assumption and let the "
                                                f"skeptics judge it"})
    hypotheses, _ = load_hypotheses(audit_dir)
    verdicts = {}
    verdict_path = audit_dir / FOLDER / "verdicts" / "closer.json"
    if verdict_path.exists():
        for item in json.loads(verdict_path.read_text(encoding="utf-8")):
            if isinstance(item, dict) and item.get("verdict") in VERDICTS:
                verdicts[f"{item.get('source')}/{item.get('id')}"] = item
    rows, open_leads = [], []
    for lead in leads:
        ref = f"{lead['source']}/{lead['id']}"
        cover = covered_by(lead, hypotheses)
        verdict = verdicts.get(ref)
        status = (f"covered by {cover}" if cover else
                  f"{verdict['verdict']}: {verdict.get('reason', '')}" if verdict else "OPEN")
        if status == "OPEN":
            open_leads.append(lead)
        rows.append(f"| {ref} | {lead['title'].replace('|', '/')} | {', '.join(lead['locations'][:3])} | "
                    f"{lead['next_check'].replace('|', '/')} | {status} |")
    reasons: dict[str, int] = {}
    for item in dismissed:
        reasons[item["reason_class"]] = reasons.get(item["reason_class"], 0) + 1
    text = ["# Open leads", "",
            f"{len(leads)} leads; {len(open_leads)} open (no hypothesis covers them and no closer verdict).",
            f"Hunters dismissed {len(dismissed)} ideas ({', '.join(f'{k} {v}' for k, v in sorted(reasons.items())) or 'none'}); "
            f"those dismissed on trust or design grounds are listed as leads.", "",
            "| Lead | Title | Locations | Next check | Status |", "|---|---|---|---|---|", *rows]
    (audit_dir / "open-leads.md").write_text("\n".join(text) + "\n", encoding="utf-8")
    return {"errors": errors, "total": len(leads), "open": open_leads, "dismissed": len(dismissed)}
