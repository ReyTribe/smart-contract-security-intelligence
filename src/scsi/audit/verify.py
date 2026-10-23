"""
Verification depth next to the Foundry fuzzer: Halmos and Echidna.

The invariant agent writes, in the audit workspace,
- `test/scsi/symbolic/*.t.sol`: Halmos `check_*` functions, symbolic proofs of
  arithmetic and invariant properties over all inputs (bounded loops), and
- `test/scsi/echidna/*.sol`: Echidna property contracts (`echidna_*` functions
  or assertions), a second, coverage-guided fuzzer with a different engine.

This module runs whichever tool is installed, normalises each property's
outcome and writes `formal/results.json`. A function name that contains an
invariant id (`check_INV_05_...`, `echidna_inv05_...`) is linked to that
invariant, so the report's invariant appendix shows proof and fuzzing side by
side. A counterexample is a lead for a PoC, not a finding by itself.
"""

import json
import os
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

from scsi import sandbox

from scsi.config import PROJECT_ROOT


SYMBOLIC_DIR = "test/scsi/symbolic"
ECHIDNA_DIR = "test/scsi/echidna"
# Halmos exit codes per test (halmos.exitcode.Exitcode).
HALMOS_STATUS = {0: "proved", 1: "counterexample", 2: "timeout", 3: "error", 4: "error", 5: "error"}
ECHIDNA_LINE_RE = re.compile(r"^(?P<name>[^:\n]+?):\s*(?P<state>passing|failed|fuzzing|max value|error)", re.I)
INVARIANT_RE = re.compile(r"inv[_-]?(\d{2,3})", re.I)
CONTRACT_RE = re.compile(r"^\s*contract\s+(\w+)", re.M)


@dataclass
class Result:
    tool: str  # halmos | echidna
    file: str
    contract: str
    property: str
    status: str  # proved | counterexample | timeout | holds | broken | error
    invariant: str | None = None
    detail: str = ""


def _tool(name: str) -> str | None:
    venv = PROJECT_ROOT / ".venv" / "bin" / name
    return str(venv) if venv.exists() else shutil.which(name)


def _env() -> dict:
    """Echidna shells out to crytic-compile, which lives in the project venv next to Slither."""
    env = dict(os.environ)
    env["PATH"] = f"{PROJECT_ROOT / '.venv' / 'bin'}{os.pathsep}{env.get('PATH', '')}"
    return env


def _invariant(name: str) -> str | None:
    match = INVARIANT_RE.search(name)
    return f"INV-{int(match.group(1)):02d}" if match else None


def run_halmos(workspace: Path, out_dir: Path, timeout: int, solver_timeout_ms: int = 60000) -> tuple[list[Result], str]:
    binary = _tool("halmos")
    if binary is None:
        return [], "halmos not installed: skipped"
    files = sorted((workspace / SYMBOLIC_DIR).glob("*.sol"))
    if not files:
        return [], f"halmos: no tests in {SYMBOLIC_DIR}"
    contracts = [name for path in files for name in CONTRACT_RE.findall(path.read_text())]
    report = out_dir / "halmos.json"
    command = [binary, "--root", str(workspace), "--function", "check",
               "--match-contract", f"^({'|'.join(contracts)})$", "--json-output", str(report),
               # z3's default 1 s budget times out on almost any multiplication; a timeout
               # is reported as inconclusive, never as a pass.
               "--solver-timeout-assertion", str(solver_timeout_ms)]
    try:
        sandbox.run(command, cwd=workspace, writable=[out_dir], capture_output=True, text=True, timeout=timeout,
                    env={"PATH": _env()["PATH"]})
    except subprocess.TimeoutExpired:
        return [], f"halmos: timed out after {timeout}s"
    try:
        data = json.loads(report.read_text())
    except (OSError, json.JSONDecodeError):
        return [], "halmos: no JSON output (build or setup error; run it by hand to see why)"
    results = []
    for key, tests in (data.get("test_results") or {}).items():
        file, _, contract = key.rpartition(":")
        for test in tests:
            name = test.get("name", "?")
            status = HALMOS_STATUS.get(test.get("exitcode"), "error")
            detail = json.dumps(test.get("models"))[:500] if status == "counterexample" else ""
            results.append(Result("halmos", file or key, contract, name, status, _invariant(name), detail))
    return results, f"halmos: {len(results)} properties"


def _property_contracts(text: str) -> list[str]:
    """Contracts in a file that define echidna_ properties or assertions; helper contracts
    (actors, mocks) in the same file are skipped instead of reported as empty runs."""
    matches = list(CONTRACT_RE.finditer(text))
    found = []
    for index, match in enumerate(matches):
        body = text[match.end():matches[index + 1].start() if index + 1 < len(matches) else len(text)]
        if "echidna_" in body or "assert(" in body:
            found.append(match.group(1))
    return found


def run_echidna(workspace: Path, timeout: int, test_limit: int) -> tuple[list[Result], str]:
    binary = _tool("echidna")
    if binary is None:
        return [], "echidna not installed: skipped"
    files = sorted((workspace / ECHIDNA_DIR).glob("*.sol"))
    if not files:
        return [], f"echidna: no property contracts in {ECHIDNA_DIR}"
    config = workspace / ECHIDNA_DIR / "echidna.yaml"
    results, notes = [], []
    for path in files:
        for contract in _property_contracts(path.read_text()):
            command = [binary, ".", "--contract", contract, "--format", "text", "--test-limit", str(test_limit),
                       "--test-mode", "property" if "echidna_" in path.read_text() else "assertion",
                       "--crytic-args", "--foundry-compile-all"]  # crytic-compile skips test/ otherwise
            if config.exists():
                command += ["--config", str(config)]
            try:
                out = sandbox.run(command, cwd=workspace, capture_output=True, text=True, timeout=timeout,
                                  env={"PATH": _env()["PATH"]})
            except subprocess.TimeoutExpired:
                notes.append(f"{contract}: timed out")
                continue
            found = 0
            for line in (out.stdout + "\n" + out.stderr).splitlines():
                match = ECHIDNA_LINE_RE.match(line.strip())
                if not match:
                    continue
                state = match.group("state").lower()
                status = {"passing": "holds", "failed": "broken", "max value": "holds"}.get(state, "error")
                name = match.group("name").strip()
                results.append(Result("echidna", str(path.relative_to(workspace)), contract, name, status,
                                      _invariant(name), line.strip()[:300] if status == "broken" else ""))
                found += 1
            if not found:
                notes.append(f"{contract}: no results (exit {out.returncode}): {out.stderr.strip()[-200:]}")
    return results, "echidna: " + (f"{len(results)} properties" + (f"; {'; '.join(notes)}" if notes else ""))


def analyze(audit_dir: Path, tools: tuple[str, ...] = ("halmos", "echidna"), timeout: int = 1800,
            test_limit: int = 50000) -> tuple[list[Result], list[str]]:
    audit_dir = audit_dir.resolve()  # the tools run with the workspace as cwd: relative paths would break
    workspace = audit_dir / "workspace"
    out_dir = audit_dir / "formal"
    out_dir.mkdir(exist_ok=True)
    results, notes = [], []
    if "halmos" in tools:
        found, note = run_halmos(workspace, out_dir, timeout)
        results += found
        notes.append(note)
    if "echidna" in tools:
        found, note = run_echidna(workspace, timeout, test_limit)
        results += found
        notes.append(note)
    # Running one tool keeps the other tool's earlier results.
    kept = [item for item in load(audit_dir) if item.get("tool") not in tools]
    (out_dir / "results.json").write_text(json.dumps(kept + [asdict(r) for r in results], indent=1))
    return results, notes


def load(audit_dir: Path) -> list[dict]:
    try:
        data = json.loads((audit_dir / "formal" / "results.json").read_text())
    except (OSError, json.JSONDecodeError):
        return []
    return data if isinstance(data, list) else []


def by_invariant(audit_dir: Path) -> dict[str, list[str]]:
    """{INV-05: ["halmos proved", "echidna holds"]} for the report appendix."""
    summary: dict[str, list[str]] = {}
    for item in load(audit_dir):
        if item.get("invariant"):
            summary.setdefault(item["invariant"], []).append(f"{item.get('tool')} {item.get('status')}")
    return summary
