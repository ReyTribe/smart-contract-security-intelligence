"""
Audit bookkeeping: hypotheses in, tiered report out.

Hunters write `hypotheses/<family>.json` (a list of hypotheses), skeptics
write `verdicts/*.json`, PoC runs write `pocs/*.json`. Everything here is
deterministic: validation, merging duplicates across specialists, applying
verdicts and PoC results, and assigning report tiers.

Tiers:
  confirmed   a PoC ran against unmodified code and demonstrated the impact
  likely      the skeptic could not refute it, but it is not proven
  informational   low severity, or the skeptic downgraded it
  rejected    refuted by the skeptic or by a protective revert (kept in an
              appendix so nothing silently disappears)
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from scsi.knowledge.dedup import jaccard, normalize_title, trigrams, words


SEVERITIES = ["critical", "high", "medium", "low", "info"]
# Independent hunters (the finder plus merged duplicates) whose agreement a
# single skeptic rejection cannot overrule without a failed PoC.
CONSENSUS_HUNTERS = 3
CONFIDENCE = {"high", "medium", "low"}
VERDICTS = {"valid", "invalid", "needs-poc", "duplicate"}
POC_STATUS = {"confirmed", "failed", "error", "not-attempted"}
LOCATION_RE = re.compile(r"^[^:\s]+\.(sol|vy|rs|move|cairo|go|ts|js):\d+(-\d+)?$")
LOCATION_PREFIX_RE = re.compile(r"^[^:\s]+\.(sol|vy|rs|move|cairo|go|ts|js):\d+(-\d+)?")

HYPOTHESIS_FIELDS = {
    "id": str, "family": str, "variant": str, "title": str, "severity": str, "confidence": str,
    "locations": list, "description": str, "attack_path": list, "preconditions": list,
    "impact": str, "poc_plan": str, "related_findings": list,
}


@dataclass
class Hypothesis:
    id: str
    family: str
    variant: str
    title: str
    severity: str
    confidence: str
    locations: list[str]
    description: str
    attack_path: list[str]
    preconditions: list[str]
    impact: str
    poc_plan: str
    related_findings: list[str]
    also_found_by: list[str] = field(default_factory=list)
    recommendation: str = ""  # optional: how to fix it
    verdict: dict | None = None
    poc: dict | None = None
    # Required when the target has program rules (scsi.audit.program_rules); "" otherwise.
    attacker_position: str = ""
    impact_class: str = ""
    entry_path: str = ""
    closest_known_issue: str = ""
    differs_because: str = ""
    gate: dict | None = None  # {"cap", "reason"}: the program's severity cap, applied after review

    @property
    def reviewed_severity(self) -> str:
        if self.verdict and self.verdict.get("severity") in SEVERITIES:
            return self.verdict["severity"]
        return self.severity

    @property
    def final_severity(self) -> str:
        if self.gate and SEVERITIES.index(self.gate["cap"]) > SEVERITIES.index(self.reviewed_severity):
            return self.gate["cap"]
        return self.reviewed_severity

    @property
    def contested(self) -> bool:
        """
        Several independent hunters raised it (medium+) but one skeptic
        rejected it as invalid. Opinion does not overrule consensus: it stays
        reportable until a PoC settles it either way.
        """
        return (
            bool(self.verdict)
            and self.verdict.get("verdict") == "invalid"
            and 1 + len(self.also_found_by) >= CONSENSUS_HUNTERS
            and SEVERITIES.index(self.severity) <= SEVERITIES.index("medium")
            and not (self.poc and self.poc.get("status") == "failed")
        )

    @property
    def tier(self) -> str:
        if self.contested:
            return "confirmed" if self.poc and self.poc.get("status") == "confirmed" else "likely"
        if self.verdict and self.verdict.get("verdict") in {"invalid", "duplicate"}:
            return "rejected"
        if self.poc and self.poc.get("status") == "confirmed":
            return "confirmed"
        if self.poc and self.poc.get("status") == "failed":
            return "rejected"  # execution beats opinion: the attack was run and did not work
        if self.final_severity in {"low", "info"}:
            # A hunter's medium+ that the skeptic accepts as real but grades
            # lower stays reportable: verifiers mostly lose real mediums by
            # under-grading them, not by finding them false.
            if self.severity_disputed:
                return "likely"
            return "informational"
        return "likely"

    @property
    def severity_disputed(self) -> bool:
        return (
            bool(self.verdict)
            and self.verdict.get("verdict") in {"valid", "needs-poc"}
            and SEVERITIES.index(self.severity) <= SEVERITIES.index("medium")
            and self.reviewed_severity in {"low", "info"}
            and not (self.gate and self.gate["cap"] in {"low", "info"})  # the program's own cap is not a dispute
        )


def _normalize(item: dict) -> dict:
    """
    Accept harmless variations agents produce ("Medium", "Informational",
    confidence 0.6) instead of discarding real findings over formatting.
    """
    item = dict(item)
    severity = str(item.get("severity", "")).strip().lower()
    item["severity"] = {"informational": "info", "crit": "critical"}.get(severity, severity)
    confidence = item.get("confidence")
    if isinstance(confidence, (int, float)) and not isinstance(confidence, bool):
        item["confidence"] = "high" if confidence >= 0.7 else "medium" if confidence >= 0.4 else "low"
    elif isinstance(confidence, str):
        item["confidence"] = confidence.strip().lower()
    for name in ("attack_path", "preconditions", "related_findings", "locations"):
        if isinstance(item.get(name), str):
            item[name] = [item[name]]
    if isinstance(item.get("locations"), list):
        # "src/A.sol:12 (in foo)" -> "src/A.sol:12"; drop entries with no line
        # number as long as at least one usable location remains.
        cleaned = [m.group(0) for loc in item["locations"] if isinstance(loc, str)
                   for m in [LOCATION_PREFIX_RE.match(loc.strip())] if m]
        if cleaned:
            item["locations"] = list(dict.fromkeys(cleaned))
    return item


def _validate(item: dict, where: str) -> list[str]:
    errors = []
    for name, kind in HYPOTHESIS_FIELDS.items():
        value = item.get(name)
        if value is None or (value == "" and name not in {"poc_plan"}):
            errors.append(f"{where}: missing {name}")
        elif not isinstance(value, kind):
            errors.append(f"{where}: {name} must be {kind.__name__}")
    if item.get("severity") not in SEVERITIES:
        errors.append(f"{where}: severity must be one of {SEVERITIES}")
    if item.get("confidence") not in CONFIDENCE:
        errors.append(f"{where}: confidence must be one of {sorted(CONFIDENCE)}")
    for location in item.get("locations") or []:
        if not isinstance(location, str) or not LOCATION_RE.match(location):
            errors.append(f"{where}: location must look like src/File.sol:123 or :120-140, got {location!r}")
    if isinstance(item.get("locations"), list) and not item["locations"]:
        errors.append(f"{where}: at least one location is required")
    return errors


def load_hypotheses(audit_dir: Path) -> tuple[list[Hypothesis], list[str]]:
    from scsi.audit import program_rules

    rules = program_rules.load(audit_dir)
    hypotheses, errors, ids = [], [], set()
    for path in sorted((audit_dir / "hypotheses").glob("*.json")):
        try:
            items = json.loads(path.read_text())
        except json.JSONDecodeError as exc:
            errors.append(f"{path.name}: invalid JSON: {exc}")
            continue
        if not isinstance(items, list):
            errors.append(f"{path.name}: must contain a JSON list")
            continue
        for index, item in enumerate(items):
            where = f"{path.name}[{index}]"
            if not isinstance(item, dict):
                errors.append(f"{where}: must be an object")
                continue
            item = _normalize(item)
            problems = _validate(item, where)
            if rules is not None:
                problems += program_rules.check_hypothesis(item, rules, where)
            if item.get("id") in ids:
                problems.append(f"{where}: duplicate id {item.get('id')}")
            errors.extend(problems)
            if not problems:
                ids.add(item["id"])
                hypotheses.append(Hypothesis(**{k: item[k] for k in HYPOTHESIS_FIELDS},
                                             recommendation=str(item.get("recommendation") or ""),
                                             **{k: str(item.get(k) or "").strip() for k in program_rules.HYPOTHESIS_RULE_FIELDS}))
    return hypotheses, errors


def _files(h: Hypothesis) -> set[str]:
    return {location.split(":")[0] for location in h.locations}


def _spans(h: Hypothesis) -> list[tuple[str, int, int]]:
    spans = []
    for location in h.locations:
        path, _, span = location.partition(":")
        start, _, end = span.partition("-")
        spans.append((path, int(start), int(end or start)))
    return spans


def same_issue(a: Hypothesis, b: Hypothesis) -> bool:
    """Same root cause in the same place, reported by two specialists."""
    if not _files(a) & _files(b):
        return False
    title = jaccard(trigrams(normalize_title(a.title)), trigrams(normalize_title(b.title)))
    # Two spans in the same file at most 3 lines apart.
    near = any(fa == fb and sa <= eb + 3 and sb <= ea + 3 for fa, sa, ea in _spans(a) for fb, sb, eb in _spans(b))
    # Specialists word the same bug very differently, so titles alone miss
    # it; at the same lines, overlapping explanations are the better signal.
    # (Measured: duplicates share >= 0.30 of description words, distinct bugs
    # at the same lines <= 0.12.)
    description = jaccard(words(a.description, 300), words(b.description, 300))
    return title >= 0.6 or (near and (title >= 0.35 or description >= 0.25))


def merge(hypotheses: list[Hypothesis]) -> list[Hypothesis]:
    """Keep the most severe, most confident copy; record who else found it."""
    rank = lambda h: (SEVERITIES.index(h.severity), ["high", "medium", "low"].index(h.confidence))  # noqa: E731
    merged: list[Hypothesis] = []
    for h in sorted(hypotheses, key=rank):
        for kept in merged:
            if same_issue(kept, h):
                kept.also_found_by.append(f"{h.family}/{h.id}")
                kept.locations = list(dict.fromkeys(kept.locations + h.locations))
                kept.related_findings = list(dict.fromkeys(kept.related_findings + h.related_findings))
                break
        else:
            merged.append(h)
    return merged


def apply_results(audit_dir: Path, hypotheses: list[Hypothesis]) -> list[str]:
    """
    Attach skeptic verdicts and PoC results. Results may name a merged-away
    id (reviewers saw an earlier merge); those count for the kept copy,
    but a result aimed directly at the kept id always wins, and an alias
    being called a "duplicate" never rejects its own primary.
    """
    direct = {h.id: h for h in hypotheses}
    alias = {other.split("/", 1)[1]: h for h in hypotheses for other in h.also_found_by}
    errors = []
    for kind, folder, allowed in (("verdict", "verdicts", VERDICTS), ("poc", "pocs", POC_STATUS)):
        key = "verdict" if kind == "verdict" else "status"
        pending_alias = []
        for path in sorted((audit_dir / folder).glob("*.json")):
            try:
                items = json.loads(path.read_text())
            except json.JSONDecodeError as exc:
                errors.append(f"{folder}/{path.name}: invalid JSON: {exc}")
                continue
            for item in items if isinstance(items, list) else [items]:
                if not isinstance(item, dict):
                    errors.append(f"{folder}/{path.name}: entries must be JSON objects")
                    continue
                hid = str(item.get("id"))
                if item.get(key) not in allowed:
                    errors.append(f"{folder}/{path.name}: {hid}: {key} must be one of {sorted(allowed)}")
                elif hid in direct:
                    setattr(direct[hid], kind, _combine(getattr(direct[hid], kind), item) if kind == "verdict" else item)
                elif hid in alias:
                    pending_alias.append((alias[hid], item))
                else:
                    errors.append(f"{folder}/{path.name}: unknown hypothesis id {hid}")
        for target, item in pending_alias:
            if getattr(target, kind) is None and item.get(key) != "duplicate":
                setattr(target, kind, item)
    return errors


def apply_program_rules(audit_dir: Path, hypotheses: list[Hypothesis]) -> list[str]:
    """Cap severities by the program's rules, and name hypotheses no skeptic reviewed (a hunter that
    finished after the merge, or a run stopped mid-review): they must be reviewed before the report."""
    from scsi.audit import program_rules

    notes = [f"{h.id}: {h.severity} with no skeptic verdict yet (not reviewed)" for h in hypotheses
             if h.verdict is None and h.severity in {"critical", "high", "medium"}]
    rules = program_rules.load(audit_dir)
    if rules is None:
        return notes
    for h in hypotheses:
        confirmed = bool(h.poc and h.poc.get("status") == "confirmed")
        found = program_rules.gate(h.reviewed_severity, h.attacker_position, h.impact_class, confirmed, rules)
        h.gate = {"cap": found.cap, "reason": found.reason} if found else None
    return notes


# High/critical hypotheses get two independent skeptics. The finding survives
# unless every reviewer refutes it: one unrefuted review keeps it alive.
SURVIVAL = {"valid": 3, "needs-poc": 2, "duplicate": 1, "invalid": 0}


def _combine(existing: dict | None, new: dict) -> dict:
    if existing is None:
        return new
    keep, other = sorted([existing, new], key=lambda v: SURVIVAL.get(v.get("verdict"), 0), reverse=True)
    reason = f"{keep.get('reason', '')} [second review: {other.get('verdict')}: {other.get('reason', '')}]"
    return {**keep, "reason": reason.strip()}


TIER_ORDER = ["confirmed", "likely", "informational", "rejected"]
TIER_TITLES = {
    "confirmed": "Confirmed (proof of concept passes)",
    "likely": "Likely (survived skeptic review, not yet proven)",
    "informational": "Informational / low",
    "rejected": "Appendix: rejected and duplicate hypotheses",
}


def ordered_findings(hypotheses: list[Hypothesis]) -> list[Hypothesis]:
    return sorted(hypotheses, key=lambda h: (TIER_ORDER.index(h.tier), SEVERITIES.index(h.final_severity)))


def finding_labels(hypotheses: list[Hypothesis]) -> dict[str, str]:
    """Report labels ("H-01", "M-02", ...) numbered per severity in report order."""
    number = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    labels = {}
    for h in ordered_findings(hypotheses):
        number[h.final_severity] += 1
        labels[h.id] = f"{h.final_severity[0].upper()}-{number[h.final_severity]:02d}"
    return labels


def render_report(project: str, hypotheses: list[Hypothesis], impact: dict | None = None,
                  summary: list[str] | None = None, lanes: dict[str, dict] | None = None) -> str:
    from scsi.audit.impact import section, usd

    ordered = ordered_findings(hypotheses)
    labels = finding_labels(hypotheses)
    counts = {tier: sum(h.tier == tier for h in hypotheses) for tier in TIER_ORDER}
    lines = [f"# Security review: {project}", "",
             "Generated by the Onchain Guard AI automated auditor. Findings are hypotheses until proven: only the "
             "Confirmed tier has an executable proof of concept.", ""]
    if summary:
        lines += summary + [""]
    lines += ["| Tier | Count |", "|---|---|"]
    lines += [f"| {TIER_TITLES[t]} | {counts[t]} |" for t in TIER_ORDER]
    if impact:
        lines += section(impact).rstrip("\n").split("\n")
    current = None
    for h in ordered:
        if h.tier != current:
            current = h.tier
            lines += ["", f"## {TIER_TITLES[current]}", ""]
        label = labels[h.id]
        lines += [f"### [{label}] {h.title}", "",
                  f"- **Severity:** {h.final_severity}" + (f" (hunter said {h.severity})" if h.final_severity != h.severity else "")
                  + (f" (capped by program rules: {h.gate['reason']})" if h.gate else "")
                  + (" (severity disputed: kept reportable)" if h.severity_disputed else "")
                  + (f" (contested: skeptic rejected, {1 + len(h.also_found_by)} hunters agree; needs PoC)"
                     if h.contested and not (h.poc and h.poc.get("status") == "confirmed") else ""),
                  f"- **Family / variant:** {h.family} / {h.variant}",
                  *([f"- **Lane:** {lanes[h.id]['lane']}" + (f" ({'; '.join(lanes[h.id]['reasons'])})"
                                                             if lanes[h.id]["reasons"] else "")]
                    if lanes and h.id in lanes else []),
                  f"- **Locations:** {', '.join(h.locations)}"]
        if h.attacker_position:
            lines += [f"- **Attacker position:** {h.attacker_position} ({h.impact_class}); entry: {h.entry_path}",
                      f"- **Closest known issue:** {h.closest_known_issue}"
                      + (f": {h.differs_because}" if h.differs_because else "")]
        if impact and h.final_severity in {"critical", "high", "medium"} and h.tier in {"confirmed", "likely"}:
            lines.append(f"- **Value held by the audited contracts:** {usd(impact['total_usd'])} "
                         f"(on-chain, {impact['at'][:10]}; upper bound, see Funds at risk)")
        if h.also_found_by:
            lines.append(f"- **Also raised by:** {', '.join(h.also_found_by)}")
        if h.poc:
            lines.append(f"- **PoC:** {h.poc.get('status')}" + (f" `{h.poc['test']}`" if h.poc.get("test") else "")
                         + (f": {h.poc['notes']}" if h.poc.get("notes") else ""))
        if h.verdict:
            lines.append(f"- **Skeptic:** {h.verdict.get('verdict')}: {h.verdict.get('reason', '')}")
        lines += ["", h.description, "", "**Attack path**", ""]
        lines += [f"{i}. {step}" for i, step in enumerate(h.attack_path, 1)]
        if h.preconditions:
            lines += ["", "**Preconditions:** " + "; ".join(h.preconditions)]
        lines += ["", f"**Impact:** {h.impact}"]
        if h.recommendation:
            lines += ["", f"**Recommendation:** {h.recommendation}"]
        if h.related_findings:
            lines += ["", "**Similar past findings:** " + ", ".join(f"`{uid}`" for uid in h.related_findings[:5])]
        lines.append("")
    return "\n".join(lines)


def build_report(audit_dir: Path, project: str) -> tuple[str, list[str], list[Hypothesis]]:
    hypotheses, errors = load_hypotheses(audit_dir)
    merged = merge(hypotheses)
    errors += apply_results(audit_dir, merged)
    errors += apply_program_rules(audit_dir, merged)
    from scsi.audit import recheck
    from scsi.audit.impact import load as load_impact

    rows = recheck.classify(audit_dir, merged)
    lanes = {row["id"]: row for row in rows}
    report = render_report(project, merged, load_impact(audit_dir), summary=recheck.render(rows).rstrip("\n").split("\n"),
                           lanes=lanes)
    return report + _invariant_section(audit_dir), errors, merged


def _invariant_section(audit_dir: Path) -> str:
    """Which protocol invariants were stated, and what fuzzing them showed."""
    from scsi.audit.system_map import load_fuzz, load_invariants

    invariants, _ = load_invariants(audit_dir)
    if not invariants:
        return ""
    from scsi.audit.verify import by_invariant

    fuzz, _ = load_fuzz(audit_dir)
    formal = by_invariant(audit_dir)
    lines = ["", "## Appendix: invariants", "",
             "Properties the protocol must keep, from the docs and the code. `holds` means a Foundry "
             "invariant campaign did not break it (evidence, not proof); `partial` means the campaign left out a "
             "case the property names."
             + (" `halmos proved` means a symbolic check held for all inputs within its bounds." if formal else ""),
             "", "| Id | Invariant | Fuzzing |" + (" Symbolic / Echidna |" if formal else ""),
             "|---|---|---|" + ("---|" if formal else "")]
    for item in invariants:
        result = fuzz.get(item.get("id"), {})
        status = result.get("status", "not run" if item.get("testable") else "manual review")
        if result.get("runs"):
            status += f" ({result['runs']} runs)"
        statement = str(item.get("statement", "")).replace("|", "\\|")
        extra = f" {', '.join(formal.get(item.get('id'), [])) or '-'} |" if formal else ""
        lines.append(f"| {item.get('id')} | {statement} | {status} |{extra}")
    return "\n".join(lines) + "\n"
