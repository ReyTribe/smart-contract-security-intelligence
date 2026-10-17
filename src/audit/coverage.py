"""
Coverage ledger: which in-scope entry points did hunters actually examine?

Hunters write `coverage/<family>.json`: a list of "path:function" strings
for every function they read and reasoned about (not just mentioned).
The ledger compares that with recon's entry points, so every scoped
function gets explicit coverage and gaps get a dedicated agent.
"""

import json
from collections import defaultdict
from pathlib import Path


def entry_points(audit_dir: Path, scope_prefixes: tuple[str, ...] = ()) -> list[str]:
    data = json.loads((audit_dir / "audit-map.json").read_text())
    points = []
    for contract in data["contracts"]:
        if contract["kind"] == "interface" or contract["abstract"]:
            continue
        if scope_prefixes and not contract["path"].startswith(scope_prefixes):
            continue
        for name in contract.get("entry_points", []):
            function = name.split(" (from ")[0]
            points.append(f"{contract['path']}:{function}")
    return sorted(set(points))


def ledger(audit_dir: Path, scope_prefixes: tuple[str, ...] = ()) -> dict[str, list[str]]:
    examined: dict[str, list[str]] = defaultdict(list)
    for path in sorted((audit_dir / "coverage").glob("*.json")):
        for item in json.loads(path.read_text()):
            file, _, function = str(item).rpartition(":")
            examined[f"{file}:{function.split('(')[0].strip()}"].append(path.stem)
    return {point: examined.get(point, []) for point in entry_points(audit_dir, scope_prefixes)}


def render(table: dict[str, list[str]], minimum: int) -> str:
    lines = [f"{'hunters':>7}  entry point"]
    for point, hunters in sorted(table.items(), key=lambda item: (len(item[1]), item[0])):
        flag = "  <- UNDER-COVERED" if len(hunters) < minimum else ""
        lines.append(f"{len(hunters):>7}  {point}{flag}")
    gaps = sum(len(h) < minimum for h in table.values())
    lines.append(f"\n{len(table)} entry points, {gaps} examined by fewer than {minimum} hunters")
    return "\n".join(lines)
