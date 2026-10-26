"""
Deterministic static analysis as evidence for the hunters.

Aderyn and Slither (whichever are installed) run on the audit workspace copy,
never on the target itself (Slither runs `forge clean`). Non-EVM code gets the
native equivalents: `cargo clippy` with security-relevant lints for Rust
(Solana, CosmWasm, Move-adjacent tooling) and `go vet` / `gosec` for Go (Cosmos
SDK chains). Their detector hits
are normalised into signals, filtered to in-scope source, mapped to the
vulnerability family whose hunter should look at them, and rendered into
`static-signals.md`. Signals are leads, not findings: most detector hits are
noise or intended behaviour, and nothing is reported without an attack path.
"""

import json
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

from scsi import sandbox

from scsi.config import PROJECT_ROOT


@dataclass
class Signal:
    tool: str
    detector: str
    title: str
    severity: str  # the tool's own rating: high | medium | low
    location: str  # path:line relative to the project root
    family: str  # family whose hunter should check it ("" = unmapped)
    detail: str = ""


# Detector -> family. Unlisted detectors go to the "general" bucket.
FAMILY_OF_DETECTOR = {
    # Slither
    "reentrancy-eth": "reentrancy", "reentrancy-no-eth": "reentrancy", "reentrancy-benign": "reentrancy",
    "reentrancy-events": "reentrancy", "reentrancy-unlimited-gas": "reentrancy",
    "arbitrary-send-eth": "native-eth", "arbitrary-send-erc20": "external-calls",
    "arbitrary-send-erc20-permit": "signatures-and-proofs", "controlled-delegatecall": "external-calls",
    "delegatecall-loop": "native-eth", "msg-value-loop": "native-eth", "suicidal": "access-control",
    "unprotected-upgrade": "initialization-upgradeability", "uninitialized-state": "state-logic",
    "uninitialized-storage": "state-logic", "uninitialized-local": "state-logic",
    "divide-before-multiply": "arithmetic-precision", "incorrect-exp": "arithmetic-precision",
    "tautology": "state-logic", "unused-return": "token-integration", "unchecked-transfer": "token-integration",
    "unchecked-lowlevel": "external-calls", "unchecked-send": "native-eth", "calls-loop": "dos-griefing",
    "costly-loop": "dos-griefing", "weak-prng": "gaming-randomness", "timestamp": "gaming-randomness",
    "encode-packed-collision": "signatures-and-proofs", "events-maths": "hygiene", "missing-zero-check": "hygiene",
    "incorrect-equality": "state-logic", "locked-ether": "native-eth", "shadowing-state": "state-logic",
    "erc20-interface": "token-implementation", "erc721-interface": "nft", "tx-origin": "access-control",
    "domain-separator-collision": "signatures-and-proofs", "write-after-write": "state-logic",
    # Aderyn
    "arbitrary-transfer-from": "external-calls", "contract-locks-ether": "native-eth",
    "eth-send-unchecked-address": "native-eth", "centralization-risk": "centralization-admin",
    "unprotected-initializer": "initialization-upgradeability", "weak-randomness": "gaming-randomness",
    "delegate-call-in-loop": "native-eth", "unchecked-send": "native-eth", "unchecked-return": "token-integration",
    "unsafe-erc20-functions": "token-integration", "unsafe-casting": "arithmetic-precision",
    "signature-malleability": "signatures-and-proofs", "abi-encode-packed-hash-collision": "signatures-and-proofs",
    "send-ether-no-checks": "native-eth", "dangerous-unary-operator": "state-logic",
    "tx-origin-used-for-auth": "access-control", "reentrancy-state-change": "reentrancy",
    "costly-loop": "dos-griefing", "block-timestamp-deadline": "slippage-swaps",
    "divide-before-multiply": "arithmetic-precision", "incorrect-shift": "arithmetic-precision",
}
NON_SCOPE_PARTS = {"lib", "node_modules", "test", "tests", "mocks", "mock", "script", ".scsi-audit"}


def _in_scope(path: str, scope: tuple[str, ...]) -> bool:
    parts = set(Path(path).parts[:-1])
    return not (parts & NON_SCOPE_PARTS) and (not scope or path.startswith(scope))


def _tool(name: str) -> str | None:
    venv = PROJECT_ROOT / ".venv" / "bin" / name
    return str(venv) if venv.exists() else shutil.which(name)


class AnalyzerFailed(RuntimeError):
    """The tool ran but produced no report (compile error, crash, timeout): not the same as 0 signals."""


def _no_report(name: str, result) -> AnalyzerFailed:
    tail = " ".join(((result.stderr or "") + (result.stdout or "")).strip().splitlines()[-3:])[-300:]
    return AnalyzerFailed(f"{name} produced no report (exit {result.returncode}): {tail or 'no output'}")


def run_aderyn(workspace: Path, scope: tuple[str, ...], src: str | None, out_dir: Path) -> list[Signal]:
    binary = _tool("aderyn")
    if binary is None:
        return []
    report = out_dir / "aderyn.json"
    command = [binary, ".", "-o", str(report)] + (["--src", src] if src else [])
    result = sandbox.run(command, cwd=workspace, writable=[out_dir], capture_output=True, text=True, timeout=1800)
    if not report.exists():
        raise _no_report("aderyn", result)
    data = json.loads(report.read_text())
    signals = []
    for bucket, severity in (("high_issues", "high"), ("low_issues", "low")):
        for issue in data.get(bucket, {}).get("issues", []):
            detector = issue.get("detector_name", "")
            for instance in issue.get("instances", []):
                path = instance.get("contract_path", "")
                if _in_scope(path, scope):
                    signals.append(Signal("aderyn", detector, issue.get("title", ""), severity,
                                          f"{path}:{instance.get('line_no')}", FAMILY_OF_DETECTOR.get(detector, "")))
    return signals


def run_slither(workspace: Path, scope: tuple[str, ...], out_dir: Path) -> list[Signal]:
    binary = _tool("slither")
    if binary is None:
        return []
    report = out_dir / "slither.json"
    report.unlink(missing_ok=True)
    command = [binary, ".", "--json", str(report), "--exclude-informational", "--exclude-optimization",
               "--filter-paths", "lib/|node_modules/|test/|mocks/|script/"]
    result = sandbox.run(command, cwd=workspace, writable=[out_dir], capture_output=True, text=True, timeout=3600)
    if not report.exists():
        raise _no_report("slither", result)
    data = json.loads(report.read_text())
    signals = []
    for result in (data.get("results") or {}).get("detectors", []):
        detector = result.get("check", "")
        elements = [e for e in result.get("elements", []) if e.get("source_mapping", {}).get("lines")]
        if not elements:
            continue
        mapping = elements[0]["source_mapping"]
        path = mapping.get("filename_relative", "")
        if _in_scope(path, scope):
            first_line = result.get("description", "").strip().splitlines()[0][:240]
            signals.append(Signal("slither", detector, first_line, result.get("impact", "").lower(),
                                  f"{path}:{mapping['lines'][0]}", FAMILY_OF_DETECTOR.get(detector, ""),
                                  result.get("description", "").strip()[:600]))
    return signals


# Rust lints worth a hunter's look in on-chain code, and the family that checks them.
CLIPPY_LINTS = {
    "arithmetic_side_effects": "arithmetic-precision", "integer_division": "arithmetic-precision",
    "cast_possible_truncation": "arithmetic-precision", "cast_possible_wrap": "arithmetic-precision",
    "cast_sign_loss": "arithmetic-precision", "float_arithmetic": "arithmetic-precision",
    "unwrap_used": "dos-griefing", "expect_used": "dos-griefing", "panic": "dos-griefing",
    "indexing_slicing": "dos-griefing", "unreachable": "dos-griefing",
}
GOSEC_FAMILY = {"G115": "arithmetic-precision", "G109": "arithmetic-precision", "G104": "external-calls",
                "G404": "gaming-randomness", "G401": "signatures-and-proofs", "G501": "signatures-and-proofs",
                "G601": "state-logic", "G602": "dos-griefing"}
GO_VET_RE = re.compile(r"^(?:\./)?(?P<path>[^:\s]+\.go):(?P<line>\d+):\d+: (?P<message>.+)$")


def _relative(path: str, workspace: Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(workspace.resolve()))
    except ValueError:
        return path


def run_clippy(workspace: Path, scope: tuple[str, ...], out_dir: Path) -> list[Signal]:
    command = ["cargo", "clippy", "--message-format=json", "--quiet", "--", "-A", "clippy::all"]
    for lint in CLIPPY_LINTS:
        command += ["-W", f"clippy::{lint}"]
    out = sandbox.run(command, cwd=workspace, writable=[out_dir], capture_output=True, text=True, timeout=3600)
    (out_dir / "clippy.jsonl").write_text(out.stdout)
    signals = []
    for line in out.stdout.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        message = event.get("message") or {}
        code = ((message.get("code") or {}).get("code") or "").removeprefix("clippy::")
        span = next((s for s in message.get("spans", []) if s.get("is_primary")), None)
        if event.get("reason") != "compiler-message" or code not in CLIPPY_LINTS or not span:
            continue
        path = _relative(span.get("file_name", ""), workspace)
        if _in_scope(path, scope):
            signals.append(Signal("clippy", code, message.get("message", "")[:240], "low",
                                  f"{path}:{span.get('line_start')}", CLIPPY_LINTS[code]))
    return signals


def run_go(workspace: Path, scope: tuple[str, ...], out_dir: Path) -> list[Signal]:
    signals = []
    vet = sandbox.run(["go", "vet", "./..."], cwd=workspace, writable=[out_dir], capture_output=True, text=True,
                      timeout=3600)
    for line in vet.stderr.splitlines():
        match = GO_VET_RE.match(line.strip())
        if match and _in_scope(match.group("path"), scope):
            signals.append(Signal("go-vet", "vet", match.group("message")[:240], "low",
                                  f"{match.group('path')}:{match.group('line')}", ""))
    gosec = _tool("gosec")
    if gosec:
        report = out_dir / "gosec.json"
        sandbox.run([gosec, "-fmt=json", f"-out={report}", "-quiet", "./..."], cwd=workspace, writable=[out_dir],
                    capture_output=True, text=True, timeout=3600)
        data = json.loads(report.read_text()) if report.exists() else {}
        for issue in data.get("Issues") or []:
            path = _relative(issue.get("file", ""), workspace)
            if _in_scope(path, scope):
                rule = issue.get("rule_id", "")
                signals.append(Signal("gosec", rule, issue.get("details", "")[:240], issue.get("severity", "").lower(),
                                      f"{path}:{issue.get('line')}", GOSEC_FAMILY.get(rule, "")))
    return signals


def default_tools(workspace: Path) -> tuple[str, ...]:
    """Analyzers that fit the workspace: Solidity tools, clippy for Rust, go tools for Go."""
    if (workspace / "Cargo.toml").exists() and not any(workspace.rglob("*.sol")):
        return ("clippy",)
    if (workspace / "go.mod").exists() and not any(workspace.rglob("*.sol")):
        return ("go",)
    return ("aderyn", "slither")


def analyze(audit_dir: Path, scope: tuple[str, ...] = (), src: str | None = None,
            tools: tuple[str, ...] | None = None) -> tuple[list[Signal], list[str]]:
    """Run the available analyzers on AUDIT/workspace; returns (signals, notes)."""
    audit_dir = audit_dir.resolve()  # the tools run with the workspace as cwd
    workspace = audit_dir / "workspace"
    if not workspace.exists():
        raise FileNotFoundError(f"{workspace} missing: create the workspace copy first (skill Phase 1)")
    out_dir = audit_dir / "static"
    out_dir.mkdir(exist_ok=True)
    signals, notes = [], []
    runners = {"aderyn": lambda: run_aderyn(workspace, scope, src, out_dir),
               "slither": lambda: run_slither(workspace, scope, out_dir),
               "clippy": lambda: run_clippy(workspace, scope, out_dir),
               "go": lambda: run_go(workspace, scope, out_dir)}
    binaries = {"clippy": "cargo", "go": "go"}
    for name in tools or default_tools(workspace):
        if name not in runners:
            notes.append(f"{name}: unknown analyzer, skipped")
            continue
        if _tool(binaries.get(name, name)) is None:
            notes.append(f"{name} not installed: skipped")
            continue
        try:
            found = runners[name]()
        except AnalyzerFailed as exc:
            notes.append(f"{name} FAILED, no signals from it: {exc}")
            continue
        except subprocess.TimeoutExpired:
            notes.append(f"{name} FAILED: timed out")
            continue
        notes.append(f"{name}: {len(found)} in-scope signals")
        signals += found
    (out_dir / "signals.json").write_text(json.dumps([asdict(s) for s in signals], indent=1))
    return signals, notes


def load(audit_dir: Path) -> list[Signal]:
    path = audit_dir / "static" / "signals.json"
    return [Signal(**item) for item in json.loads(path.read_text())] if path.exists() else []


def render(signals: list[Signal], notes: list[str]) -> str:
    lines = ["# Static analysis signals", "",
             "Detector hits from deterministic analyzers, grouped by the family whose hunter should check them. "
             "These are LEADS, not findings: most are noise or intended behaviour. Confirm in the code and build "
             "an attack path before reporting anything; never report a detector hit as such.", ""]
    lines += [f"- {note}" for note in notes] + [""]
    by_family: dict[str, dict[tuple[str, str], list[Signal]]] = {}
    for signal in signals:
        by_family.setdefault(signal.family or "general", {}).setdefault((signal.tool, signal.detector), []).append(signal)
    for family in sorted(by_family, key=lambda f: (f == "general", f)):
        lines += [f"## {family}", ""]
        for (tool, detector), hits in sorted(by_family[family].items()):
            severity = hits[0].severity
            locations = ", ".join(sorted({h.location for h in hits})[:12])
            more = f" (+{len(hits) - 12} more)" if len(hits) > 12 else ""
            lines.append(f"- **{detector}** ({tool}, {severity}, {len(hits)}x): {hits[0].title} - {locations}{more}")
        lines.append("")
    return "\n".join(lines)
