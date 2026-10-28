"""
System map and invariant ledger: the shared understanding every agent reads.

Before anyone hunts, mapper agents read every in-scope function and write
`map/<module>.json`: one note per function (what it does, who can call it,
which state it reads and writes, external calls, how value moves, what it
assumes, which invariants it can affect). The context agent turns the notes
and the docs into `invariants.json`: protocol properties that must always
hold, each tied to the functions that can break it. An invariant-fuzzing
agent then tries to break them with Foundry and records `fuzz/results.json`.

This module validates those files, reports entry points no mapper explained,
and renders `system-map.md` for the hunters.
"""

import json
import re
from collections import defaultdict
from pathlib import Path

from scsi.audit.coverage import ledger


NOTE_FIELDS = {
    "function": str, "contract": str, "access": str, "purpose": str, "reads": list, "writes": list,
    "external_calls": list, "value_flow": str, "assumptions": list, "invariants": list,
}
INVARIANT_FIELDS = {"id": str, "statement": str, "kind": str, "functions": list, "testable": bool}
INVARIANT_KINDS = {"accounting", "solvency", "access", "liveness", "pricing", "state-machine", "other"}
FUZZ_STATUS = {"holds", "partial", "broken", "error", "skipped"}
INVARIANT_ID_RE = re.compile(r"^INV-\d{2,3}$")


def _load_list(path: Path, errors: list[str]) -> list:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"{path.name}: invalid JSON: {exc}")
        return []
    if not isinstance(data, list):
        errors.append(f"{path.name}: must contain a JSON list")
        return []
    return data


def _check(obj: dict, fields: dict, where: str, errors: list[str]) -> None:
    for name, kind in fields.items():
        if name not in obj:
            errors.append(f"{where}: missing {name}")
        elif not isinstance(obj[name], kind):
            errors.append(f"{where}: {name} must be {kind.__name__}")


def _normalize_note(note: dict) -> dict:
    """Accept the shape slips mappers make: a single string for a list field,
    a list for a text field, null for an empty one."""
    note = dict(note)
    for name, kind in NOTE_FIELDS.items():
        value = note.get(name)
        if kind is list and isinstance(value, str):
            note[name] = [value] if value.strip() else []
        elif kind is list and value is None and name in note:
            note[name] = []
        elif kind is str and isinstance(value, list):
            note[name] = "; ".join(str(v) for v in value)
        elif kind is str and value is None and name in note:
            note[name] = ""
    return note


def load_notes(audit_dir: Path) -> tuple[list[dict], list[str]]:
    notes, errors = [], []
    for path in sorted((audit_dir / "map").glob("*.json")):
        for index, note in enumerate(_load_list(path, errors)):
            where = f"map/{path.name}[{index}]"
            if not isinstance(note, dict):
                errors.append(f"{where}: must be an object")
                continue
            note = _normalize_note(note)
            _check(note, NOTE_FIELDS, where, errors)
            if ":" not in str(note.get("function", "")):
                errors.append(f"{where}: function must look like src/Vault.sol:deposit")
            notes.append(note)
    return notes, errors


def load_invariants(audit_dir: Path) -> tuple[list[dict], list[str]]:
    path = audit_dir / "invariants.json"
    if not path.exists():
        return [], []
    errors: list[str] = []
    invariants, ids = [], set()
    for index, item in enumerate(_load_list(path, errors)):
        where = f"invariants.json[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{where}: must be an object")
            continue
        _check(item, INVARIANT_FIELDS, where, errors)
        if not INVARIANT_ID_RE.match(str(item.get("id", ""))):
            errors.append(f"{where}: id must look like INV-01")
        if item.get("id") in ids:
            errors.append(f"{where}: duplicate id {item.get('id')}")
        ids.add(item.get("id"))
        if item.get("kind") not in INVARIANT_KINDS:
            errors.append(f"{where}: kind must be one of {sorted(INVARIANT_KINDS)}")
        invariants.append(item)
    return invariants, errors


def load_fuzz(audit_dir: Path) -> tuple[dict[str, dict], list[str]]:
    path = audit_dir / "fuzz" / "results.json"
    if not path.exists():
        return {}, []
    errors: list[str] = []
    results = {}
    for index, item in enumerate(_load_list(path, errors)):
        if not isinstance(item, dict) or item.get("status") not in FUZZ_STATUS:
            errors.append(f"fuzz/results.json[{index}]: needs invariant and status in {sorted(FUZZ_STATUS)}")
            continue
        results[str(item.get("invariant"))] = item
    return results, errors


def check(audit_dir: Path, scope_prefixes: tuple[str, ...] = ()) -> tuple[list[str], list[str], list[str]]:
    """(errors, warnings, entry points no mapper explained)."""
    notes, errors = load_notes(audit_dir)
    invariants, invariant_errors = load_invariants(audit_dir)
    fuzz, fuzz_errors = load_fuzz(audit_dir)
    errors += invariant_errors + fuzz_errors
    warnings = []
    known = {item.get("id") for item in invariants}
    for note in notes:
        for ref in note.get("invariants") or []:
            if invariants and ref not in known:
                warnings.append(f"{note.get('function')}: unknown invariant {ref}")
    for invariant_id in fuzz:
        if invariant_id not in known:
            warnings.append(f"fuzz/results.json: unknown invariant {invariant_id}")
    unexplained = []
    if (audit_dir / "audit-map.json").exists() and (audit_dir / "map").exists():
        unexplained = [point for point, mappers in ledger(audit_dir, scope_prefixes, folder="map").items()
                       if not mappers]
    return errors, warnings, sorted(unexplained)


def _cell(values) -> str:
    text = ", ".join(str(v) for v in values) if isinstance(values, list) else str(values or "")
    return text.replace("|", "\\|").replace("\n", " ") or "-"


def render(audit_dir: Path) -> str:
    notes, _ = load_notes(audit_dir)
    invariants, _ = load_invariants(audit_dir)
    fuzz, _ = load_fuzz(audit_dir)
    by_contract: dict[str, list[dict]] = defaultdict(list)
    for note in notes:
        by_contract[note.get("contract") or note.get("function", "").split(":")[0]].append(note)

    lines = ["# System map", "",
             "One note per function, written by mapper agents that read the code. Hunters: use this to "
             "orient, then read the code itself before claiming anything.", ""]
    if invariants:
        lines += ["## Invariants", "", "| Id | Kind | Invariant | Functions | Fuzz |", "|---|---|---|---|---|"]
        for item in invariants:
            status = fuzz.get(item.get("id"), {}).get("status", "not run" if item.get("testable") else "manual")
            lines.append(f"| {item.get('id')} | {item.get('kind')} | {_cell(item.get('statement'))} | "
                         f"{_cell(item.get('functions'))} | {status} |")
        lines.append("")
    for contract in sorted(by_contract):
        lines += [f"## {contract}", "", "| Function | Access | Purpose | Writes | External calls | Value flow |",
                  "|---|---|---|---|---|---|"]
        details = []
        for note in sorted(by_contract[contract], key=lambda n: n.get("function", "")):
            name = note.get("function", "").rsplit(":", 1)[-1]
            lines.append(f"| `{name}` | {_cell(note.get('access'))} | {_cell(note.get('purpose'))} | "
                         f"{_cell(note.get('writes'))} | {_cell(note.get('external_calls'))} | "
                         f"{_cell(note.get('value_flow'))} |")
            if note.get("assumptions") or note.get("invariants"):
                details.append(f"- `{name}`: assumes {_cell(note.get('assumptions'))}"
                               + (f"; affects {_cell(note.get('invariants'))}" if note.get("invariants") else ""))
            if note.get("spec"):  # optional: what an interface, the README or a standard promises
                details.append(f"- `{name}`: promised {_cell(note.get('spec'))}")
        lines += [""] + details + ([""] if details else [])
    return "\n".join(lines).rstrip() + "\n"
