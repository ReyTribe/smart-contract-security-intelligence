"""
Path hunting: one narrow agent per attacker path, next to the family hunters.

Family hunters each read the whole codebase through one lens (reentrancy,
oracle, slippage...). That is broad, but on a large codebase each one spends
its context on breadth and follows few paths to the end. Path hunting splits
the work the other way:

1. Flow mappers (one per map module) read the code from every externally
   reachable entry point and write `flows/<module>.json`: each materially
   different route an outside actor can drive, hop by hop, to where value or
   authority moves (the sink). They do not hunt.
2. `build` validates the flows, checks that every reachable state-changing
   entry point has at least one, ranks them, groups the top ones into batches
   and writes one brief per batch (`paths/P01.md`): the flows plus the full
   heuristic cards that match them, chosen by family and by word overlap with
   the trace.
3. One path hunter per batch follows its flows end to end with every lens at
   once and writes `hypotheses/path-P01.json` (family "path", prefix PTH).

Flows that do not make a batch are listed in flows.md as not hunted; nothing
is dropped silently.
"""

import json
import re
from collections import defaultdict
from pathlib import Path

from scsi.audit.hypotheses import LOCATION_PREFIX_RE
from scsi.audit.system_map import load_notes
from scsi.knowledge import heuristics


FLOW_FIELDS = {
    "entry": str, "actor": str, "attacker_controls": list, "trace": list, "sink": str,
    "sink_kind": str, "families": list, "invariants": list, "risk": str, "priority": int,
}
SINK_KINDS = {
    "value-out": 3, "authority-change": 3, "accounting-write": 2, "value-in": 2,
    "external-call": 2, "state-transition": 1, "other": 0,
}
GAP_FAMILIES = {"gap-business-logic", "gap-economic", "gap-consistency", "gap-lifecycle", "gap-spec",
                "gap-boundary"}
INTERNAL_ACCESS = ("internal", "private", "library", "host-internal", "test", "deployer", "constructor",
                   "owner", "onlyowner", "admin", "governance")  # trusted roles: context.md decides otherwise
CARDS_PER_BATCH = 6
STOPWORDS = set("""a an and are as at be by can for from has in into is it its no not of on or that the
this to was when where which while with without does do than then their them they""".split())


NOT_ROUTES = ("query", "get_", "instantiate", "migrate", "constructor", "initialize", "supports_interface")
DISPATCHERS = {"execute", "sudo", "receive", "fallback", "entry", "process_instruction"}


def _name(function: str) -> str:
    """'src/a.rs:execute[Swap] -> x' -> 'execute'."""
    return re.split(r"[\[\s(]", function.rsplit(":", 1)[-1].strip(), maxsplit=1)[0]


def reachable(note: dict) -> bool:
    """A function an outside actor can call that changes something (free-text access label).
    Queries, getters, setup (instantiate, migrate) and bare dispatchers are not routes of their own."""
    access = str(note.get("access", "")).strip().lower()
    if not access or access.startswith(INTERNAL_ACCESS) or "view" in access or "pure" in access:
        return False
    name = _name(str(note.get("function", ""))).lower()
    if name.startswith(NOT_ROUTES) or name in DISPATCHERS or "[" in str(note.get("function", "")):
        return False
    return bool(note.get("writes") or note.get("value_flow") or note.get("external_calls"))


def _normalize(flow: dict) -> dict:
    flow = dict(flow)
    for name, kind in FLOW_FIELDS.items():
        value = flow.get(name)
        if kind is list and isinstance(value, str):
            flow[name] = [value] if value.strip() else []
        elif kind is list and value is None:
            flow[name] = []
        elif kind is str and isinstance(value, list):
            flow[name] = "; ".join(str(v) for v in value)
    if isinstance(flow.get("priority"), str) and flow["priority"].strip().isdigit():
        flow["priority"] = int(flow["priority"])
    flow["sink_kind"] = str(flow.get("sink_kind", "")).strip().lower()
    return flow


def load_flows(audit_dir: Path) -> tuple[list[dict], list[str]]:
    """Validated flows with stable ids F001.. in file order."""
    known_families = set(heuristics.PREFIX) | GAP_FAMILIES
    flows, errors = [], []
    for path in sorted((audit_dir / "flows").glob("*.json")):
        try:
            items = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"flows/{path.name}: invalid JSON: {exc}")
            continue
        if not isinstance(items, list):
            errors.append(f"flows/{path.name}: must contain a JSON list")
            continue
        for index, item in enumerate(items):
            where = f"flows/{path.name}[{index}]"
            if not isinstance(item, dict):
                errors.append(f"{where}: must be an object")
                continue
            flow = _normalize(item)
            problems = []
            for name, kind in FLOW_FIELDS.items():
                if name not in flow or flow[name] in (None, ""):
                    problems.append(f"{where}: missing {name}")
                elif not isinstance(flow[name], kind) or isinstance(flow[name], bool):
                    problems.append(f"{where}: {name} must be {kind.__name__}")
            if ":" not in str(flow.get("entry", "")):
                problems.append(f"{where}: entry must look like src/Pool.sol:swap")
            if flow.get("sink_kind") not in SINK_KINDS:
                problems.append(f"{where}: sink_kind must be one of {sorted(SINK_KINDS)}")
            if isinstance(flow.get("priority"), int) and not 1 <= flow["priority"] <= 3:
                problems.append(f"{where}: priority must be 1, 2 or 3")
            hops = flow.get("trace") if isinstance(flow.get("trace"), list) else []
            if len(hops) < 2:
                problems.append(f"{where}: trace needs at least two hops (entry to sink)")
            unlocated = [hop for hop in hops if not LOCATION_PREFIX_RE.match(str(hop).strip())]
            if unlocated:
                problems.append(f"{where}: every trace hop must start with path:line, got {str(unlocated[0])[:60]!r}")
            unknown = [f for f in flow.get("families") or [] if f not in known_families]
            if unknown:
                problems.append(f"{where}: unknown families {unknown}")
            errors.extend(problems)
            if not problems:
                flow["source"] = path.stem
                flows.append(flow)
    for number, flow in enumerate(flows, 1):
        flow["id"] = f"F{number:03d}"
    return flows, errors


def score(flow: dict) -> float:
    actor = flow["actor"].lower()
    permissionless = any(word in actor for word in ("anyone", "any user", "attacker", "permissionless",
                                                     "any address", "any caller", "public"))
    return (2 * flow["priority"] + SINK_KINDS[flow["sink_kind"]] + (2 if permissionless else 0)
            + 0.5 * min(len(flow["invariants"]), 4) + 0.25 * min(len(flow["trace"]), 8))


def uncovered_entries(audit_dir: Path, flows: list[dict]) -> list[str]:
    """Reachable functions no route starts at or passes through (a trace hop in the same file that
    names it: create_farm is covered by a fill_farm route that calls it)."""
    notes, _ = load_notes(audit_dir)
    entries = {flow["entry"] for flow in flows}
    hops = [str(hop) for flow in flows for hop in flow["trace"]]
    missing = []
    for note in notes:
        function = note["function"]
        if not reachable(note) or function in entries:
            continue
        path, name = function.rsplit(":", 1)[0], _name(function)
        if not any(hop.startswith(path + ":") and re.search(rf"\b{re.escape(name)}\b", hop) for hop in hops):
            missing.append(function)
    return sorted(set(missing))


def _locations(flow: dict) -> set[str]:
    return {m.group(0) for hop in flow["trace"] for m in [LOCATION_PREFIX_RE.match(str(hop).strip())] if m}


def dedupe(flows: list[dict]) -> list[dict]:
    """Two mappers often draw the same route (the math and the flow module both reach swap). Same
    entry, same sink kind and mostly the same hops: keep the higher scoring copy, note the other."""
    kept: list[dict] = []
    for flow in sorted(flows, key=lambda f: -score(f)):
        here = _locations(flow)
        for other in kept:
            there = _locations(other)
            overlap = len(here & there) / (min(len(here), len(there)) or 1)
            sink = len(_words(flow["sink"]) & _words(other["sink"])) / (len(_words(flow["sink"]) | _words(other["sink"])) or 1)
            if other["entry"] == flow["entry"] and other["sink_kind"] == flow["sink_kind"] and overlap >= 0.6 and sink >= 0.3:
                other.setdefault("also", []).append(flow["id"])
                break
        else:
            kept.append(flow)
    return kept


def _words(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z][a-z0-9_]{2,}", text.lower()) if w not in STOPWORDS}


def match_cards(flows: list[dict], limit: int = CARDS_PER_BATCH) -> list[tuple[str, dict]]:
    """The heuristic variants that best fit these flows: their families first, ranked by overlap
    between the flows' words and the variant's name, root cause and code signals."""
    families = [f for f in dict.fromkeys(f for flow in flows for f in flow["families"]) if f in heuristics.PREFIX]
    if not families:
        return []
    text = _words(" ".join(" ".join([flow["sink"], flow["risk"], *map(str, flow["trace"]),
                                     *map(str, flow["attacker_controls"])]) for flow in flows))
    scored = []
    for family, variant in heuristics.iter_variants(families):
        card = _words(" ".join([variant.get("name", ""), variant.get("root_cause", ""),
                                *map(str, variant.get("code_signals") or [])]))
        overlap = len(text & card) / (len(card) ** 0.5 or 1)
        scored.append((overlap, family, variant))
    scored.sort(key=lambda item: -item[0])
    # At least one card per family the mapper named, then the best of the rest.
    chosen, seen = [], set()
    for family in families:
        best = next((item for item in scored if item[1] == family), None)
        if best:
            chosen.append(best)
            seen.add(best[2]["id"])
    for item in scored:
        if len(chosen) >= limit:
            break
        if item[2]["id"] not in seen:
            chosen.append(item)
            seen.add(item[2]["id"])
    return [(family, variant) for _, family, variant in chosen[:limit]]


def batches(flows: list[dict], per_batch: int = 3, max_batches: int = 12) -> list[list[dict]]:
    """Flows of one entry point stay together, but entry points take turns: every entry point's best
    group comes before any entry point's second group, so a function with many routes (swap) cannot
    take every batch while provide or withdraw get none."""
    by_entry: dict[str, list[dict]] = defaultdict(list)
    for flow in sorted(flows, key=lambda f: -score(f)):
        by_entry[flow["entry"]].append(flow)
    rounds: list[list[list[dict]]] = []
    for entry_flows in by_entry.values():
        for n, start in enumerate(range(0, len(entry_flows), per_batch)):
            if len(rounds) <= n:
                rounds.append([])
            rounds[n].append(entry_flows[start:start + per_batch])
    groups = [g for layer in rounds for g in sorted(layer, key=lambda g: -max(score(f) for f in g))]
    # Fill small groups with the next group of the same contract when it fits.
    merged: list[list[dict]] = []
    for group in groups:
        contract = group[0]["entry"].split(":")[0]
        target = next((m for m in merged if m[0]["entry"].split(":")[0] == contract
                       and len(m) + len(group) <= per_batch), None)
        if target is not None:
            target.extend(group)
        else:
            merged.append(list(group))
    return merged[:max_batches]


def _card_text(family: str, variant: dict) -> list[str]:
    lines = [f"### {variant['id']} ({family}): {variant.get('name', '')}", "",
             f"Root cause: {variant.get('root_cause', '')}", ""]
    for title, key in (("Questions", "questions"), ("False-positive guards", "false_positive_guards")):
        lines.append(f"{title}:")
        lines += [f"- {item}" for item in variant.get(key) or []]
        lines.append("")
    return lines


def _flow_text(flow: dict) -> list[str]:
    return [f"### {flow['id']}: `{flow['entry']}` -> {flow['sink_kind']}", "",
            f"- Actor: {flow['actor']}",
            f"- Attacker controls: {', '.join(map(str, flow['attacker_controls'])) or '-'}",
            f"- Sink: {flow['sink']}",
            f"- Invariants: {', '.join(map(str, flow['invariants'])) or '-'}",
            f"- Why it matters: {flow['risk']}",
            *([f"- Same route drawn by another mapper: {', '.join(flow['also'])}"] if flow.get("also") else []),
            "- Trace:", *[f"  {n}. {hop}" for n, hop in enumerate(flow["trace"], 1)], ""]


def _cell(value) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def build(audit_dir: Path, per_batch: int = 3, max_batches: int = 12) -> dict:
    """Validate flows, write flows.md, paths/P*.md briefs and paths/batches.json."""
    flows, errors = load_flows(audit_dir)
    missing = uncovered_entries(audit_dir, flows) if (audit_dir / "map").exists() else []
    distinct = dedupe(flows)
    groups = batches(distinct, per_batch, max_batches)
    out = audit_dir / "paths"
    out.mkdir(exist_ok=True)
    for stale in out.glob("P*.md"):
        stale.unlink()
    plan, hunted = [], set()
    for number, group in enumerate(groups, 1):
        batch_id = f"P{number:02d}"
        cards = match_cards(group)
        lines = [f"# Path batch {batch_id}", "",
                 "Follow each flow below end to end in the code. The trace is the mapper's reading: "
                 "re-read every hop yourself before relying on it.", "", "## Flows", ""]
        for flow in group:
            lines += _flow_text(flow)
            hunted.add(flow["id"])
        lines += ["## Matching heuristic cards", "",
                  "Chosen by family and by word overlap with these flows. Leads, not a checklist: "
                  "the bug may be in none of them.", ""]
        for family, variant in cards:
            lines += _card_text(family, variant)
        (out / f"{batch_id}.md").write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
        plan.append({"batch": batch_id, "flows": [f["id"] for f in group],
                     "entries": sorted({f["entry"] for f in group}), "cards": [v["id"] for _, v in cards]})
    (out / "batches.json").write_text(json.dumps(plan, indent=1), encoding="utf-8")

    lines = ["# Attacker flows", "",
             f"{len(flows)} flows ({len(distinct)} after merging copies) from "
             f"{len({f['entry'] for f in flows})} entry points; "
             f"{len(hunted)} in {len(plan)} path batches.", "",
             "| Flow | Score | Entry | Actor | Sink | Batch |", "|---|---|---|---|---|---|"]
    batch_of = {fid: b["batch"] for b in plan for fid in b["flows"]}
    for flow in sorted(flows, key=lambda f: -score(f)):
        lines.append(f"| {flow['id']} | {score(flow):.1f} | `{flow['entry']}` | {_cell(flow['actor'])} | "
                     f"{flow['sink_kind']}: {_cell(flow['sink'])} | "
                     f"{batch_of.get(flow['id'], 'not hunted') if flow in distinct else 'copy'} |")
    if missing:
        lines += ["", "## Reachable entry points with no flow", ""] + [f"- `{m}`" for m in missing]
    (audit_dir / "flows.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"errors": errors, "flows": len(flows), "distinct": len(distinct), "batches": plan, "missing": missing,
            "not_hunted": [f["id"] for f in distinct if f["id"] not in hunted]}
