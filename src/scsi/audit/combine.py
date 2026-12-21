"""
Shared-state combiners: one agent per state variable that two or more hunters touched.

Hunters split work by family and by route, so a bug that needs two of their
observations together (one hunter sees a stale `totalMargin`, another sees a
withdrawal that skips socialisation) falls between them. B612's harness opens
a combiner unit whenever two hunters mention the same state variable. Here the
variables come from the mappers' `writes`, and the mentions from hypotheses,
open leads and dismissed ideas. `plan` writes one brief per variable
(`combine/C01.md`) for a combiner agent.
"""

import json
import re
from collections import defaultdict
from pathlib import Path

from scsi.audit import leads as leads_mod
from scsi.audit.hypotheses import load_hypotheses
from scsi.audit.system_map import load_notes

FOLDER = "combine"
# Names too generic to tie two observations together.
GENERIC = {"owner", "paused", "balance", "balances", "amount", "value", "data", "status", "state", "admin",
           "initialized", "_initialized", "nonce", "nonces", "name", "symbol", "decimals", "version"}


def _var_name(entry: str) -> str:
    """`Vault.totalAssets`, `totalAssets[user]`, `s.totalAssets (+=)` -> `totalAssets`."""
    head = re.split(r"[\s\[(]", str(entry).strip(), maxsplit=1)[0]
    return head.rsplit(".", 1)[-1].strip("`'\" ")


def declared_variables(audit_dir: Path) -> set[str]:
    """State variable names recon read from the compiled sources (audit-map.json), or an empty set."""
    path = audit_dir / "audit-map.json"
    if not path.exists():
        return set()
    try:
        contracts = json.loads(path.read_text()).get("contracts") or []
    except (OSError, ValueError):
        return set()
    names = set()
    for contract in contracts:
        for declaration in contract.get("state_variables") or []:
            # "mapping(address => uint256) balances", "uint256 public totalAssets" -> last word
            name = str(declaration).strip().rsplit(" ", 1)[-1].strip(";")
            # constants are never written at run time: they would only tie hunters together by keyword
            if re.fullmatch(r"[A-Za-z_]\w*", name) and not re.fullmatch(r"[A-Z0-9_]+", name):
                names.add(name)
    return names


def state_variables(notes: list[dict], declared: set[str] | None = None) -> dict[str, list[str]]:
    """Variable -> functions that write it, from the mappers' notes.

    Mappers often write prose ("all state touched by _effect", "everything X writes"). With `declared`
    (the contract's real state variables) every declared name in an entry counts and nothing else, so
    English words never become units; without it the first word of each entry is taken."""
    writers: dict[str, list[str]] = defaultdict(list)
    for note in notes:
        for entry in note.get("writes") or []:
            if declared:
                names = {token for token in re.findall(r"[A-Za-z_]\w*", str(entry)) if token in declared}
            else:
                names = {_var_name(entry)}
            for name in names:
                if len(name) >= 4 and name.lower() not in GENERIC and re.fullmatch(r"[A-Za-z_]\w*", name):
                    writers[name].append(note.get("function", ""))
    return writers


def _items(audit_dir: Path) -> list[dict]:
    """Every observation hunters left: hypotheses, open leads, dismissed ideas."""
    items = []
    hypotheses, _ = load_hypotheses(audit_dir)
    for h in hypotheses:
        items.append({"ref": h.id, "owner": h.family, "kind": "hypothesis", "title": h.title,
                      "locations": h.locations,
                      "text": " ".join([h.title, h.description, " ".join(h.attack_path), h.impact])})
    found_leads, _ = leads_mod.load(audit_dir)
    for lead in found_leads:
        items.append({"ref": f"{lead['source']}/{lead['id']}", "owner": re.sub(r"-r\d+$", "", lead["source"]),
                      "kind": "lead", "title": lead["title"], "locations": lead["locations"],
                      "text": f"{lead['title']} {lead['next_check']}"})
    dismissed, _ = leads_mod.load_dismissed(audit_dir)
    for item in dismissed:
        items.append({"ref": f"{item['source']}/{item['id']}",
                      "owner": re.sub(r"-r\d+$", "", item["source"].split("/", 1)[-1]),
                      "kind": f"dismissed ({item['reason_class']})", "title": item["title"],
                      "locations": item["locations"], "text": f"{item['title']} {item['reason']}"})
    return items


def plan(audit_dir: Path, max_units: int = 8, min_owners: int = 2) -> list[dict]:
    """Variables mentioned by at least `min_owners` different hunters -> combine/Cnn.md briefs."""
    notes, _ = load_notes(audit_dir)
    writers = state_variables(notes, declared_variables(audit_dir))
    items = _items(audit_dir)
    units = []
    for name, functions in writers.items():
        pattern = re.compile(rf"(?<![\w]){re.escape(name)}(?![\w])")
        hits = [item for item in items if pattern.search(item["text"])]
        owners = {item["owner"] for item in hits}
        if len(owners) >= min_owners:
            units.append({"variable": name, "writers": sorted(set(functions)), "owners": sorted(owners),
                          "items": hits})
    units.sort(key=lambda u: (-len(u["owners"]), -len(u["items"]), u["variable"]))
    units = units[:max_units]
    folder = audit_dir / FOLDER
    folder.mkdir(exist_ok=True)
    for old in folder.glob("C*.md"):
        old.unlink()
    for index, unit in enumerate(units, 1):
        unit["id"] = f"C{index:02d}"
        lines = [f"# Combiner {unit['id']}: `{unit['variable']}`", "",
                 f"Hunters that touched it: {', '.join(unit['owners'])}.", "",
                 "## Writers (from the system map)", "", *[f"- `{w}`" for w in unit["writers"]], "",
                 "## What each hunter said about it", ""]
        for item in unit["items"]:
            lines.append(f"- `{item['ref']}` [{item['kind']}, {item['owner']}] {item['title']} "
                         f"@ {', '.join(item['locations'][:3])}")
        lines += ["", "## Task", "",
                  "Read every writer and every reader of this variable. Combine the observations above: "
                  "can one actor use what one hunter saw to set up the state another hunter's path needs "
                  "(a stale or inflated value read by a later step, a write one branch skips, an order of "
                  "calls neither hunter tried)? A combination is a new hypothesis only with a value trace "
                  "through concrete lines; restating one hunter's finding is not."]
        (folder / f"{unit['id']}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (folder / "units.json").write_text(json.dumps(
        [{k: v for k, v in u.items() if k != "items"} | {"refs": [i["ref"] for i in u["items"]]} for u in units],
        indent=1), encoding="utf-8")
    return units
