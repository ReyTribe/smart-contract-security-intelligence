"""
Re-audit mode: which functions changed between two commits.

A re-audit reuses the previous run's system map, invariants and verdicts and
sends hunters only at what changed. `git diff -U0 BASE HEAD` gives the changed
line ranges in the new version; recon's audit-map gives each function's line
span (older maps without end lines fall back to "until the next function").
The result, `diff.json` and `diff.md`, lists changed and new functions, the
entry points of every contract that changed, and removed files, so the
orchestrator can scope mappers, hunters and the coverage ledger to them.
"""

import json
import re
import subprocess
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path


HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


@dataclass
class DiffScope:
    base: str
    head: str
    changed_files: list[str] = field(default_factory=list)
    removed_files: list[str] = field(default_factory=list)
    changed_functions: list[str] = field(default_factory=list)  # path:function
    affected_entry_points: list[str] = field(default_factory=list)
    unmapped_changes: list[str] = field(default_factory=list)  # path:line ranges outside any function


def _git(project: Path, *args: str) -> str:
    out = subprocess.run(["git", "-C", str(project), *args], capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {out.stderr.strip()}")
    return out.stdout


def changed_lines(diff_text: str) -> tuple[dict[str, list[tuple[int, int]]], list[str]]:
    """{path: [(first, last) line ranges in the new version]}, removed files. A pure
    deletion is recorded as the line it happened next to."""
    ranges: dict[str, list[tuple[int, int]]] = defaultdict(list)
    removed, path = [], None
    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            path = None if line[4:] == "/dev/null" else line[4:].removeprefix("b/")
        elif line.startswith("--- ") and line[4:] != "/dev/null":
            old_path = line[4:].removeprefix("a/")
        elif line.startswith("deleted file"):
            path = None
        elif (match := HUNK_RE.match(line)) and path:
            start, count = int(match.group(1)), int(match.group(2) or 1)
            ranges[path].append((max(start, 1), max(start, 1) + max(count, 1) - 1))
        if line.startswith("+++ /dev/null"):
            removed.append(old_path)
    return dict(ranges), removed


def _spans(audit_map: dict) -> dict[str, list[tuple[int, int, str, str, bool]]]:
    """{path: [(first, last, contract, function, is_entry_point)]} for functions defined in that file."""
    by_file: dict[str, list[list]] = defaultdict(list)
    for contract in audit_map.get("contracts", []):
        entry = set(contract.get("entry_points", []))
        for fn in contract.get("functions", []):
            location = fn.get("location") or ""
            if ":" not in location or "(from " in fn.get("name", ""):
                continue
            path, line = location.rsplit(":", 1)
            by_file[path].append([int(line), fn.get("end_line"), contract.get("name"), fn["name"],
                                  fn["name"] in entry])
    spans = {}
    for path, items in by_file.items():
        items.sort()
        for index, item in enumerate(items):
            if not item[1]:
                item[1] = items[index + 1][0] - 1 if index + 1 < len(items) else 10**9
        spans[path] = [tuple(item) for item in items]
    return spans


def compute(project: Path, audit_dir: Path, base: str, head: str = "HEAD",
            scope: tuple[str, ...] = ()) -> DiffScope:
    audit_map = json.loads((audit_dir / "audit-map.json").read_text())
    diff_text = _git(project, "diff", "-U0", "--no-color", "--no-renames", base, head, "--", "*.sol", "*.vy")
    ranges, removed = changed_lines(diff_text)
    in_scope = lambda path: not scope or path.startswith(scope)
    result = DiffScope(base=_git(project, "rev-parse", base).strip(), head=_git(project, "rev-parse", head).strip())
    result.changed_files = sorted(p for p in ranges if in_scope(p))
    result.removed_files = sorted(p for p in removed if in_scope(p))
    spans = _spans(audit_map)
    changed, touched_contracts = set(), set()
    for path in result.changed_files:
        for first, last in ranges[path]:
            hits = [s for s in spans.get(path, []) if s[0] <= last and first <= s[1]]
            if not hits:
                result.unmapped_changes.append(f"{path}:{first}-{last}")
            for _, _, contract, function, _ in hits:
                changed.add(f"{path}:{function}")
                touched_contracts.add(contract)
    result.changed_functions = sorted(changed)
    result.affected_entry_points = sorted(
        f"{c['path']}:{name}" for c in audit_map.get("contracts", []) if c.get("name") in touched_contracts
        for name in c.get("entry_points", []))
    return result


def render(scope: DiffScope) -> str:
    lines = [f"# Re-audit scope: {scope.base[:10]}..{scope.head[:10]}", "",
             "Only these changed. Reuse the previous system map, invariants and verdicts for everything "
             "else; re-map and re-hunt the functions below, and check every previous finding whose "
             "locations they touch.", ""]
    sections = [("Changed or new functions", scope.changed_functions),
                ("Entry points of contracts that changed (callers to re-check)", scope.affected_entry_points),
                ("Changes outside any function (state variables, modifiers, constants)", scope.unmapped_changes),
                ("Changed files", scope.changed_files), ("Removed files", scope.removed_files)]
    for title, items in sections:
        lines += [f"## {title}", ""] + ([f"- `{item}`" for item in items] or ["- none"]) + [""]
    return "\n".join(lines)


def write(audit_dir: Path, scope: DiffScope) -> None:
    (audit_dir / "diff.json").write_text(json.dumps(asdict(scope), indent=1))
    (audit_dir / "diff.md").write_text(render(scope), encoding="utf-8")
