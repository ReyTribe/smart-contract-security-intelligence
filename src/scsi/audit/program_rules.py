"""
Program rules: what a target's own bug-bounty program or security policy says
counts, as machine-checkable data with a source for every rule.

An audit reads AUDIT/program-rules.json (copied from knowledge/programs/<name>.json
when the program is known, or written from the project's KNOWN_ISSUES.md,
SECURITY.md, README and bounty page). With it present:

- every hypothesis must declare its attacker position, impact class, the entry
  point that position reaches, the closest known issue and why it differs;
- severity caps apply in code: a hypothesis whose position is capped (e.g. a
  cluster member or relay) cannot be reported above the cap unless its impact
  class is one the cap exempts (key exposure, slashing);
- when the program requires a PoC, High/Critical without a confirmed PoC is
  reported at Medium, marked unproven.

Rules are never invented: validation rejects a rule whose source is not listed.
"""

import json
from dataclasses import dataclass
from pathlib import Path

from scsi.config import PROJECT_ROOT

PROGRAMS_DIR = PROJECT_ROOT / "knowledge" / "programs"
SEVERITIES = ["critical", "high", "medium", "low", "info"]
IMPACT_CLASSES = ("slashing", "key-exposure", "fund-loss", "fund-freeze", "liveness", "resource-exhaustion",
                  "access-control", "data-integrity", "other")
HYPOTHESIS_RULE_FIELDS = ("attacker_position", "impact_class", "entry_path", "closest_known_issue", "differs_because")


@dataclass
class Gate:
    cap: str
    reason: str


def load(audit_dir: Path) -> dict | None:
    try:
        rules = json.loads((audit_dir / "program-rules.json").read_text())
    except (OSError, json.JSONDecodeError):
        return None
    return rules if isinstance(rules, dict) else None


def validate(rules: dict) -> list[str]:
    errors = []
    sources = rules.get("sources") if isinstance(rules.get("sources"), dict) else {}
    if not sources:
        errors.append("sources: list every file or URL the rules come from")
    positions = rules.get("positions") or []
    if not positions or not all(isinstance(p, str) for p in positions):
        errors.append("positions: list the attacker positions hypotheses may declare")

    def cited(where: str, item: dict) -> None:
        if item.get("source") not in sources:
            errors.append(f"{where}: source {item.get('source')!r} is not one of {sorted(sources)}")

    for i, cap in enumerate(rules.get("caps") or []):
        where = f"caps[{i}]"
        cited(where, cap)
        if cap.get("max") not in SEVERITIES:
            errors.append(f"{where}: max must be one of {SEVERITIES}")
        for name in cap.get("positions") or []:
            if name not in positions:
                errors.append(f"{where}: unknown position {name!r}")
        for name in cap.get("unless") or []:
            if name not in IMPACT_CLASSES:
                errors.append(f"{where}: unless must name impact classes {IMPACT_CLASSES}")
    ids = set()
    for i, issue in enumerate(rules.get("known_issues") or []):
        cited(f"known_issues[{i}]", issue)
        if not issue.get("id") or not issue.get("class"):
            errors.append(f"known_issues[{i}]: needs id and class")
        ids.add(issue.get("id"))
    for i, rule in enumerate(rules.get("out_of_scope") or []):
        cited(f"out_of_scope[{i}]", rule)
    for i, item in enumerate(rules.get("priorities") or []):
        cited(f"priorities[{i}]", item)
    if rules.get("poc"):
        cited("poc", rules["poc"])
    return errors


def known_issue_ids(rules: dict) -> set[str]:
    return {issue["id"] for issue in rules.get("known_issues") or [] if issue.get("id")}


def check_hypothesis(item: dict, rules: dict, where: str) -> list[str]:
    """The fields a hypothesis must carry when the program has rules."""
    errors = [f"{where}: missing {name} (program rules are in force)" for name in HYPOTHESIS_RULE_FIELDS
              if not str(item.get(name) or "").strip()]
    if item.get("attacker_position") and item["attacker_position"] not in (rules.get("positions") or []):
        errors.append(f"{where}: attacker_position must be one of {rules.get('positions')}")
    if item.get("impact_class") and item["impact_class"] not in IMPACT_CLASSES:
        errors.append(f"{where}: impact_class must be one of {IMPACT_CLASSES}")
    closest = item.get("closest_known_issue")
    if closest and closest != "none" and closest not in known_issue_ids(rules):
        errors.append(f"{where}: closest_known_issue must be a known_issues id or \"none\"")
    return errors


def gate(severity: str, position: str, impact_class: str, poc_confirmed: bool, rules: dict) -> Gate | None:
    """The cap the program puts on this hypothesis, if any (the strictest that applies)."""
    caps = []
    for cap in rules.get("caps") or []:
        if position in (cap.get("positions") or []) and impact_class not in (cap.get("unless") or []):
            caps.append(Gate(cap["max"], f"{position} position is capped at {cap['max']} "
                                         f"({cap.get('quote') or 'program rule'}; {rules['sources'][cap['source']]})"))
    poc = rules.get("poc") or {}
    if poc.get("required_for") and not poc_confirmed and severity in poc["required_for"]:
        caps.append(Gate("medium", f"{severity} needs a passing PoC{' on a tagged release' if poc.get('tagged_release') else ''}"
                                   f" ({rules['sources'][poc['source']]}); unproven"))
    applicable = [g for g in caps if SEVERITIES.index(g.cap) > SEVERITIES.index(severity)]
    return max(applicable, key=lambda g: SEVERITIES.index(g.cap)) if applicable else None


def render(rules: dict) -> str:
    """program-rules.md: what hunters and skeptics read."""
    sources = rules.get("sources", {})
    lines = [f"# Program rules: {rules.get('program', 'this target')}", "",
             "These come from the program's own documents; they decide severity and eligibility, over generic "
             "contest norms. Every hypothesis must declare attacker_position, impact_class, entry_path, "
             "closest_known_issue (an id below or \"none\") and differs_because.", "",
             "## Sources", "", *[f"- {key}: {value}" for key, value in sources.items()], "",
             f"## Attacker positions\n\n{', '.join(rules.get('positions') or [])}", "", "## Severity caps", ""]
    for cap in rules.get("caps") or []:
        unless = f" unless the impact is {' or '.join(cap['unless'])}" if cap.get("unless") else ""
        lines.append(f"- {', '.join(cap.get('positions') or [])}: at most {cap['max']}{unless} [{cap['source']}]"
                     + (f": \"{cap['quote']}\"" if cap.get("quote") else ""))
    if rules.get("poc"):
        poc = rules["poc"]
        lines += ["", f"PoC rule [{poc['source']}]: {poc.get('text', '')}"]
    lines += ["", "## Known issues (do not report these or close variants)", ""]
    lines += [f"- {i['id']} [{i['source']}] {i['class']}: {i.get('summary', '')}" for i in rules.get("known_issues") or []]
    lines += ["", "## Out of scope", ""]
    lines += [f"- [{r['source']}] {r['rule']}" for r in rules.get("out_of_scope") or []]
    if rules.get("priorities"):
        lines += ["", "## Where this program pays", ""]
        lines += [f"- [{p['source']}] {p['text']}" for p in rules["priorities"]]
    return "\n".join(lines) + "\n"


def install(audit_dir: Path, program: str) -> Path:
    """Copy knowledge/programs/<program>.json into the audit, validated, and write program-rules.md."""
    rules = json.loads((PROGRAMS_DIR / f"{program}.json").read_text())
    errors = validate(rules)
    if errors:
        raise ValueError("; ".join(errors))
    (audit_dir / "program-rules.json").write_text(json.dumps(rules, indent=1) + "\n")
    (audit_dir / "program-rules.md").write_text(render(rules))
    return audit_dir / "program-rules.json"
