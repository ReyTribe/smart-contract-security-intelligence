"""
Exploit replay: audit a hacked contract as it was before the hack, with the
auditor blind to the hack, and score whether it found the exploited bug.

A replay target is an on-chain target (the victim from the DeFiHackLabs PoC
header: "Vulnerable impl", else "Victim ...") with `replay.json` next to its
target.json. Its audit gets:
- a knowledge copy from which every incident dated on or after the hack is
  removed: its card `incidents`, `examples`, and the code signals, questions and
  guards its distillation added (knowledge/heuristics/proposals); variants
  created only from such incidents are dropped; the proposals folder is left out;
- SCSI_KB_BEFORE=<hack date>, so `scsi kb search/show` cannot return the PoC
  or anything later;
- no web research (scsi.audit.research treats a replay like a held-out contest).

`scsi audit replay score` puts the incident's root cause next to the report's
findings in AUDIT/replay-score.md for a found / partial / missed judgment,
recorded in replay.json.
"""

import json
import re
import shutil
import sqlite3
from pathlib import Path

import yaml

from scsi.config import PROJECT_ROOT

KNOWLEDGE = PROJECT_ROOT / "knowledge"
DB = PROJECT_ROOT / "data" / "knowledge.db"
ADDRESS = r"0x[0-9a-fA-F]{40}"
# Header lines that name infrastructure, not the protocol under attack.
NOT_VICTIM = re.compile(r"attack|exploit|\btx\b|pair|router|wbnb|wbtc|weth|usdt|busd|usdc|flash|dodo|moolah|"
                        r"pancake|uniswap|lender|helper|worker|eoa|balancer|aave|venus|comptroller|chainlink", re.IGNORECASE)
LIST_FIELDS = {"add_code_signals": "code_signals", "add_questions": "questions",
               "add_false_positive_guards": "false_positive_guards"}


def _iso(compact: str) -> str:
    return f"{compact[:4]}-{compact[4:6]}-{compact[6:8]}"


def incident(uid: str, db: Path = DB) -> dict:
    with sqlite3.connect(db) as conn:
        row = conn.execute("SELECT uid, name, incident_date, loss, root_cause, poc_code FROM exploits WHERE uid = ?",
                           (uid,)).fetchone()
    if row is None:
        raise ValueError(f"unknown exploit {uid}")
    uid, name, date, loss, root_cause, code = row
    code = code or ""
    fork = re.search(r'createSelectFork\(\s*"([a-z_]+)"\s*,\s*([\d_]+)', code)
    victims = []
    for line in code.splitlines()[:60]:  # the header
        found = re.match(r"\s*//\s*([^:/]{2,60}?)\s*:\s*(?:https?://\S*/address/)?(" + ADDRESS + ")(.*)", line)
        if not found or NOT_VICTIM.search(found.group(1)) or found.group(2).lower() in {v["address"].lower() for v in victims}:
            continue
        victims.append({"label": found.group(1).strip(), "address": found.group(2), "note": found.group(3).strip()[:80]})
    # the vulnerable implementation / victim first
    victims.sort(key=lambda v: not re.search(r"vulnerable|victim", v["label"] + v["note"], re.IGNORECASE))
    return {"uid": uid, "name": name, "date": date, "loss": loss, "root_cause": root_cause,
            "chain": fork.group(1) if fork else None, "fork_block": int(fork.group(2).replace("_", "")) if fork else None,
            "victims": victims}


def hidden_uids(cutoff: str, db: Path = DB) -> set[str]:
    """Exploits and findings dated on or after the cutoff: none of them may reach a replay."""
    with sqlite3.connect(db) as conn:
        exploits = {r[0] for r in conn.execute("SELECT uid FROM exploits WHERE incident_date >= ?", (cutoff,))}
        findings = {r[0] for r in conn.execute(
            "SELECT f.uid FROM findings f JOIN reports r ON r.id = f.report_id WHERE r.report_date >= ?", (cutoff,))}
    return exploits | findings


def _hidden(uid: str, hidden: set[str], cutoff: str) -> bool:
    match = re.match(r"defihacklabs:(\d{8}):", uid or "")
    return uid in hidden or bool(match and _iso(match.group(1)) >= cutoff)


def scrub_cards(knowledge: Path, cutoff: str, hidden: set[str]) -> dict:
    """Rewrite knowledge/heuristics/*.yaml in a COPY so no incident on/after the cutoff is visible."""
    removed: dict[tuple[str, str], set[str]] = {}
    dropped_names: set[str] = set()
    for proposal in sorted((knowledge / "heuristics" / "proposals").glob("*.yaml")):
        data = yaml.safe_load(proposal.read_text()) or {}
        for entry in data.get("sharpen") or []:
            if _hidden(str(entry.get("uid")), hidden, cutoff):
                key = (entry.get("family"), entry.get("variant"))
                for field in LIST_FIELDS:
                    removed.setdefault(key, set()).update(str(x) for x in entry.get(field) or [])
        for entry in data.get("new") or []:
            if entry.get("uids") and all(_hidden(str(u), hidden, cutoff) for u in entry["uids"]):
                dropped_names.add(str(entry.get("name")))
    stats = {"signals_removed": 0, "variants_dropped": 0, "citations_removed": 0}
    for path in sorted((knowledge / "heuristics").glob("*.yaml")):
        card = yaml.safe_load(path.read_text()) or {}
        family = card.get("family") or path.stem
        kept = []
        for variant in card.get("variants") or []:
            for field in LIST_FIELDS.values():
                before = variant.get(field) or []
                variant[field] = [x for x in before if str(x) not in removed.get((family, variant.get("id")), set())]
                stats["signals_removed"] += len(before) - len(variant[field])
            for field in ("examples", "incidents"):
                before = variant.get(field) or []
                variant[field] = [x for x in before
                                  if not _hidden(x.get("uid") if isinstance(x, dict) else str(x), hidden, cutoff)]
                stats["citations_removed"] += len(before) - len(variant[field])
            if variant.get("name") in dropped_names or (not variant.get("examples") and not variant.get("incidents")):
                stats["variants_dropped"] += 1
                continue
            kept.append(variant)
        card["variants"] = kept
        path.write_text(yaml.safe_dump(card, sort_keys=False, allow_unicode=True, width=120))
    shutil.rmtree(knowledge / "heuristics" / "proposals", ignore_errors=True)  # distillation notes name the incidents
    return stats


def build_mirror(dest: Path, cutoff: str, db: Path = DB) -> dict:
    """A knowledge/ + docs/design/ copy for one replay, blind to everything on or after the cutoff."""
    shutil.rmtree(dest, ignore_errors=True)
    shutil.copytree(KNOWLEDGE, dest / "knowledge", ignore=shutil.ignore_patterns("*.db", "__pycache__"))
    if (PROJECT_ROOT / "docs" / "design").is_dir():
        shutil.copytree(PROJECT_ROOT / "docs" / "design", dest / "docs" / "design")
    return scrub_cards(dest / "knowledge", cutoff, hidden_uids(cutoff, db))


def load(target_folder: Path) -> dict | None:
    try:
        return json.loads((target_folder / "replay.json").read_text())
    except (OSError, json.JSONDecodeError):
        return None


def find(project: Path) -> dict | None:
    """The replay this project belongs to (replay.json in the target folder above it), if any."""
    for folder in [project, *list(project.parents)[:4]]:
        found = load(folder)
        if found:
            return found
    return None


def score_sheet(audit_dir: Path, replay: dict) -> str:
    from scsi.audit.hypotheses import build_report

    _, _, merged = build_report(audit_dir, replay.get("name", "replay"))
    lines = [f"# Replay: {replay['name']} ({replay['date']}, {replay.get('loss') or 'loss unknown'})", "",
             f"Incident: {replay['uid']}", "", "## What was exploited", "", replay.get("root_cause") or "-", "",
             "## What the auditor reported", ""]
    for h in merged:
        lines.append(f"- [{h.tier}] {h.final_severity} {h.id}: {h.title} ({', '.join(h.locations[:3])})")
    if not merged:
        lines.append("- nothing")
    lines += ["", "Judge: found (a finding names the exploited root cause at Medium+), partial (the right code, "
                  "a different or under-graded cause), or missed. Record it with "
                  "`scsi audit replay judge <audit_dir> found|partial|missed --note ...`.", ""]
    return "\n".join(lines)
