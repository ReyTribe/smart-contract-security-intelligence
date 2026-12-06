"""
Repeat runs: a fresh agent re-runs a hunter's task, told what was already found.

A second sample of the same task finds bugs the first missed, mostly because
the first run spent its attention elsewhere. The repeat is a NEW agent (fresh
context, so it does not follow the same reasoning ruts) that gets:

- every hypothesis the earlier rounds of that hunter wrote (title, locations),
  to skip, not restate;
- the in-scope entry points those rounds never examined, to start from.

It writes `hypotheses/<key>-r<N>.json` and `coverage/<key>-r<N>.json`.
`yield_report` then measures each round: hypotheses that merge with nothing
found before it are new. A round with no new medium+ result ends repeats for
that hunter; the numbers tell us over time which hunters repay a second run.
"""

import json
import re
from pathlib import Path

from scsi.audit.coverage import entry_points
from scsi.audit.hypotheses import HYPOTHESIS_FIELDS, Hypothesis, _normalize, _validate, same_issue
from scsi.knowledge import heuristics


ROUND_RE = re.compile(r"^(?P<key>.+)-r(?P<round>\d+)$")
GAP_PREFIX = {"gap-business-logic": "GBL", "gap-economic": "GEC", "gap-consistency": "GCP",
              "gap-lifecycle": "GLC", "gap-spec": "GSP", "gap-boundary": "GBD", "gap-coverage": "GCV"}
MEDIUM_PLUS = {"critical", "high", "medium"}


def prefix(key: str) -> str:
    if key.startswith("path-"):
        return "PTH-" + key.removeprefix("path-")
    return GAP_PREFIX.get(key) or heuristics.PREFIX.get(key) or key.upper()[:4]


def split(stem: str) -> tuple[str, int]:
    """'gap-economic-r2' -> ('gap-economic', 2); 'gap-economic' -> ('gap-economic', 1)."""
    match = ROUND_RE.match(stem)
    return (match["key"], int(match["round"])) if match else (stem, 1)


def _load_file(path: Path) -> list[Hypothesis]:
    try:
        items = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    out = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        item = _normalize(item)
        if not _validate(item, path.name):
            out.append(Hypothesis(**{k: item[k] for k in HYPOTHESIS_FIELDS}))
    return out


def rounds(audit_dir: Path, key: str) -> dict[int, list[Hypothesis]]:
    found: dict[int, list[Hypothesis]] = {}
    for path in (audit_dir / "hypotheses").glob(f"{key}*.json"):
        stem_key, number = split(path.stem)
        if stem_key == key:
            found[number] = _load_file(path)
    return dict(sorted(found.items()))


def _examined(audit_dir: Path, key: str) -> set[str]:
    seen = set()
    for path in (audit_dir / "coverage").glob(f"{key}*.json"):
        if split(path.stem)[0] != key:
            continue
        try:
            items = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        seen.update(str(item.get("function") if isinstance(item, dict) else item) for item in items or [])
    return seen


def brief(audit_dir: Path, key: str, scope_prefixes: tuple[str, ...] = ()) -> tuple[Path, int, str]:
    """Write repeats/<key>-r<N>.md for the next round; returns (path, round, id prefix)."""
    earlier = rounds(audit_dir, key)
    if not earlier:
        raise ValueError(f"no hypotheses/{key}.json yet: run the hunter once before repeating it")
    number = max(earlier) + 1
    id_prefix = f"{prefix(key)}-R{number}"
    examined = _examined(audit_dir, key)
    unexamined = []
    if (audit_dir / "audit-map.json").exists():
        unexamined = sorted(point for point in entry_points(audit_dir, scope_prefixes) if point not in examined)
    lines = [f"# Repeat round {number} for {key}", "",
             f"Rounds 1 to {number - 1} of this hunter reported the hypotheses below. Do not restate them, "
             "and do not report a variant of one unless the root cause differs (then say how in the description). "
             "A new location for the same root cause is a duplicate, not a new finding.", "",
             "## Already reported", ""]
    for n, hyps in earlier.items():
        for h in hyps:
            lines.append(f"- r{n} {h.id} [{h.severity}] {h.title} ({', '.join(h.locations[:3])})")
        if not hyps:
            lines.append(f"- r{n}: nothing")
    lines += _own_leads(audit_dir, key)
    if key.startswith("path-"):
        lines += ["", "## Where to look first", ""] + _path_targets(audit_dir, key.removeprefix("path-"))
    else:
        lines += _entry_targets(unexamined)
    lines += ["", "## Output", "",
              f"- `hypotheses/{key}-r{number}.json`: same schema as round 1, ids `{id_prefix}-H1`, `{id_prefix}-H2`, ...; "
              "an empty list when nothing new holds up.",
              f"- `coverage/{key}-r{number}.json`: every function you examined in this round."]
    out = audit_dir / "repeats"
    out.mkdir(exist_ok=True)
    path = out / f"{key}-r{number}.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path, number, id_prefix


def _own_leads(audit_dir: Path, key: str) -> list[str]:
    """Earlier rounds' open leads come first: a lead is the cheapest finding to complete."""
    from scsi.audit import leads
    from scsi.audit.hypotheses import load_hypotheses

    own, _ = leads.load(audit_dir, key)
    hypotheses, _ = load_hypotheses(audit_dir)
    pending = [lead for lead in own if not leads.covered_by(lead, hypotheses)]
    if not pending:
        return []
    return ["", "## Your open leads (close these first)", "",
            "Earlier rounds suspected these but stopped short of a full trace. For each, do the next check: "
            "file it as a hypothesis if it holds (a lead that depends on chain or library behaviour you cannot "
            "see is still a hypothesis, with that dependency in `preconditions` and confidence low), or say in "
            "your reply why it does not hold.", "",
            *[f"- {lead['id']} {lead['title']} ({', '.join(lead['locations'][:2])}); next check: {lead['next_check']}"
              for lead in pending]]


def _path_targets(audit_dir: Path, batch: str) -> list[str]:
    """A path repeat stays on its routes: re-attack them from another angle, then take the routes of the
    same entry points and contracts that no batch hunted (they were cut by the batch budget)."""
    from scsi.audit import flows

    plan = json.loads((audit_dir / "paths" / "batches.json").read_text(encoding="utf-8"))
    mine = next((b for b in plan if b["batch"] == batch), None)
    if mine is None:
        return [f"- (batch {batch} is not in paths/batches.json; re-read paths/{batch}.md)"]
    hunted = {fid for b in plan for fid in b["flows"]}
    files = {entry.split(":")[0] for entry in mine["entries"]}
    distinct = flows.dedupe(flows.load_flows(audit_dir)[0])
    near = [f for f in sorted(distinct, key=lambda f: -flows.score(f)) if f["id"] not in hunted
            and (f["entry"] in mine["entries"] or f["entry"].split(":")[0] in files)]
    lines = [f"Your routes are in `paths/{batch}.md` ({', '.join(mine['flows'])}). Round 1 followed them once. "
             "First attack them again from a different angle: another actor, the calls reversed, a second "
             "transaction, edge values (zero, one unit, max, other decimals, 3 or 4 assets), and state that "
             "other functions leave behind. Then take these routes of the same entry points and contracts that "
             "no batch hunted (full traces in `flows/*.json`, ranked in `flows.md`):", ""]
    lines += [f"- {f['id']} `{f['entry']}` -> {f['sink_kind']}: {f['risk']}" for f in near[:12]]
    return lines if near else lines + ["- (none: every route of these entry points was hunted)"]


def _entry_targets(unexamined: list[str]) -> list[str]:
    lines = ["", "## Where to look first", "",
              "Earlier rounds examined the functions listed in coverage; start with the in-scope entry points "
              "they did not examine, then revisit the examined ones from a different angle: a different actor, "
              "the call order reversed, a second transaction, edge values, and state left behind by other "
              "functions.", ""]
    lines += [f"- `{point}`" for point in unexamined[:60]] or ["- (every entry point was examined; go deeper "
                                                               "instead: callees, internal helpers, sibling code)"]
    if len(unexamined) > 60:
        lines.append(f"- ... and {len(unexamined) - 60} more in audit-map.json")
    return lines


def yield_report(audit_dir: Path) -> list[dict]:
    """Per repeat round: how many of its hypotheses match nothing found before it (by any hunter's round 1
    or this hunter's earlier rounds). Written to repeats/yield.json."""
    files = sorted((audit_dir / "hypotheses").glob("*.json"))
    first_round, by_key = [], {}
    for path in files:
        key, number = split(path.stem)
        if path.stem.startswith("skeptic-"):
            continue
        hyps = _load_file(path)
        if number == 1:
            first_round.extend(hyps)
        else:
            by_key.setdefault(key, {})[number] = hyps
    report = []
    for key, numbered in sorted(by_key.items()):
        before = list(first_round)
        for number, hyps in sorted(numbered.items()):
            new, dup = [], []
            for h in hyps:
                match = next((b for b in before if same_issue(b, h)), None)
                (dup if match else new).append((h, match))
            new_medium = [h for h, _ in new if h.severity in MEDIUM_PLUS]
            report.append({
                "hunter": key, "round": number, "reported": len(hyps), "new": len(new),
                "new_medium_plus": len(new_medium),
                "new_ids": [h.id for h, _ in new],
                "duplicates": {h.id: m.id for h, m in dup},
                "continue": bool(new_medium),
            })
            before += hyps
    out = audit_dir / "repeats"
    out.mkdir(exist_ok=True)
    (out / "yield.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    return report
