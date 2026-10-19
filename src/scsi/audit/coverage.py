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


def _stem(path: str) -> str:
    return path.rsplit("/", 1)[-1].removesuffix(".sol")


# Folders whose contracts are test scaffolding, never audit scope.
NON_SCOPE_DIRS = {"mocks", "mock", "test", "tests"}


def entry_points(audit_dir: Path, scope_prefixes: tuple[str, ...] = ()) -> dict[str, set[str]]:
    """
    Entry point -> names of the contracts whose code can implement it.
    Functions inherited unchanged from a dependency (OpenZeppelin, solady:
    "transferOwnership (from Ownable)" where Ownable is not a project
    contract) are not project code and are left out.
    """
    data = json.loads((audit_dir / "audit-map.json").read_text())
    project = {contract["name"] for contract in data["contracts"]}
    points: dict[str, set[str]] = {}
    for contract in data["contracts"]:
        if contract["kind"] == "interface" or contract["abstract"]:
            continue
        if scope_prefixes and not contract["path"].startswith(scope_prefixes):
            continue
        if NON_SCOPE_DIRS & set(contract["path"].split("/")[:-1]):
            continue
        implementers = {contract["name"], _stem(contract["path"]), *contract.get("bases", [])}
        for name in contract.get("entry_points", []):
            function, _, base = name.partition(" (from ")
            if base and base.rstrip(")") not in project:
                continue
            points[f"{contract['path']}:{function}"] = implementers
    return points


def ledger(audit_dir: Path, scope_prefixes: tuple[str, ...] = (), folder: str = "coverage") -> dict[str, list[str]]:
    """
    A hunter covers an entry point if it examined that function in the
    contract or in any contract/library it inherits or delegates to by name
    (CapToken.mint is implemented in Vault/MinterLogic). `folder` holds one
    JSON list per agent: "path:function" strings (hunter coverage) or objects
    with a "function" field (system-map notes).
    """
    examined: dict[tuple[str, str], set[str]] = defaultdict(set)
    for path in sorted((audit_dir / folder).glob("*.json")):
        for item in json.loads(path.read_text()):
            if isinstance(item, dict):
                item = item.get("function", "")
            file, _, function = str(item).rpartition(":")
            name = function.split("(")[0].strip()
            examined[(_stem(file), name)].add(path.stem)
            # Libraries named <Contract>Logic implement the contract's functions.
            examined[(_stem(file).removesuffix("Logic"), name)].add(path.stem)
    table = {}
    for point, implementers in entry_points(audit_dir, scope_prefixes).items():
        function = point.rsplit(":", 1)[1]
        hunters: set[str] = set()
        for contract in implementers:
            hunters |= examined.get((contract, function), set())
        table[point] = sorted(hunters)
    return table


def render(table: dict[str, list[str]], minimum: int) -> str:
    lines = [f"{'hunters':>7}  entry point"]
    for point, hunters in sorted(table.items(), key=lambda item: (len(item[1]), item[0])):
        flag = "  <- UNDER-COVERED" if len(hunters) < minimum else ""
        lines.append(f"{len(hunters):>7}  {point}{flag}")
    gaps = sum(len(h) < minimum for h in table.values())
    lines.append(f"\n{len(table)} entry points, {gaps} examined by fewer than {minimum} hunters")
    return "\n".join(lines)
