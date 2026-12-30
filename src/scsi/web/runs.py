"""
Audit runs as the web app sees them, derived only from real state.

A run is a codebase with a `.scsi-audit` folder: either a target fetched
through the app (`data/targets/<id>`) or a held-out evaluation clone
(`data/eval/<contest>/...`). Pipeline progress is read from the artifacts each
stage writes, never estimated: a stage is "done" when its output exists,
"in_progress" when the run's audit job is running and it is the first
unfinished stage, "failed" when the job failed there, otherwise "pending".
"""

import json
import os
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from scsi.audit.hypotheses import Hypothesis, build_report
from scsi.config import PROJECT_ROOT
from scsi.targets import ingest
from scsi.fileio import write_json


EVAL_ROOT = PROJECT_ROOT / "data" / "eval"
STAGES = [
    ("ingest", "Ingest"), ("recon", "Recon & system map"), ("context", "Context & invariant ledger"),
    ("investigate", "Investigate"), ("fuzz", "Fuzz invariants"), ("converge", "Converge"),
    ("falsify", "Falsify"), ("prove", "Prove"), ("report", "Report"),
]
# Hypothesis families written by stages other than the hunters.
STAGE_OF_FAMILY = {"invariant-fuzz": "fuzz", "chain": "converge", "skeptic-split": "falsify"}
ECOSYSTEM_SUFFIXES = [(".sol", "EVM / Solidity"), (".vy", "EVM / Vyper"), (".move", "Move"),
                      (".cairo", "Cairo / Starknet"), (".rs", "Rust"), (".go", "Go")]


@dataclass
class Run:
    id: str
    kind: str  # target | evaluation
    label: str
    origin: str
    root: str
    created_at: str
    ecosystem: str
    build_ok: bool | None
    verification: list[str]
    commit: str | None = None
    chain: str | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def audit_dir(self) -> Path:
        return Path(self.root) / ".scsi-audit"


SKIP_DIRS = {"node_modules", "lib", "test", "tests", "mocks", ".git", "out", "cache", "target"}


def _walk(root: Path, skip: set[str]):
    """Files under root, pruning skipped and dot directories (dependency trees are large)."""
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".")]
        for name in files:
            yield Path(folder) / name


def _ecosystem(root: Path) -> str:
    names = [path.name for path in _walk(root, SKIP_DIRS)]
    for suffix, name in ECOSYSTEM_SUFFIXES:
        if any(n.endswith(suffix) for n in names):
            return name
    return "unknown"


def _verification(ecosystem: str, build_ok: bool | None) -> list[str]:
    """Verification methods that can actually run for this target."""
    if ecosystem.startswith("EVM") and build_ok:
        return ["foundry-poc", "invariant-fuzz"]
    if ecosystem in {"Rust", "Go", "Move", "Cairo / Starknet"}:
        return ["native-test-poc"]
    return []


def _compiled(audit_dir: Path) -> bool | None:
    path = audit_dir / "audit-map.json"
    return bool(json.loads(path.read_text()).get("compiled")) if path.exists() else None


def _from_target(target: ingest.Target) -> Run:
    root = Path(target.root)
    ecosystem = _ecosystem(root) if root.exists() else "unknown"
    return Run(id=target.id, kind="target", label=target.origin, origin=target.origin, root=target.root,
               created_at=target.created_at, ecosystem=ecosystem, build_ok=target.build_ok,
               verification=_verification(ecosystem, target.build_ok), commit=target.commit,
               chain=target.chain, notes=target.notes)


def _evaluation_runs() -> list[Run]:
    runs = []
    if not EVAL_ROOT.exists():
        return runs
    for audit_dir in sorted(EVAL_ROOT.glob("*/*/.scsi-audit")):
        root = audit_dir.parent
        contest = root.parent.name
        build_ok = _compiled(audit_dir)
        ecosystem = _ecosystem(root)
        # Earliest artifact, not the folder's ctime (which moves when files are added).
        artifacts = [p.stat().st_mtime for p in _walk(audit_dir, {"workspace"}) if p.suffix == ".json"]
        created = datetime.fromtimestamp(min(artifacts) if artifacts else audit_dir.stat().st_mtime,
                                         timezone.utc).isoformat()
        runs.append(Run(id=f"eval-{contest}", kind="evaluation", label=contest, origin=contest, root=str(root),
                        created_at=created, ecosystem=ecosystem, build_ok=build_ok,
                        verification=_verification(ecosystem, build_ok),
                        notes=["Held-out evaluation: the knowledge bank excludes this contest."]))
    return runs


def list_runs() -> list[Run]:
    return [_from_target(t) for t in ingest.list_targets()] + _evaluation_runs()


def get_run(run_id: str) -> Run | None:
    if run_id.startswith("eval-"):
        return next((r for r in _evaluation_runs() if r.id == run_id), None)
    try:
        return _from_target(ingest.load(run_id))
    except FileNotFoundError:
        return None


def _mtime(paths: list[Path]) -> str | None:
    times = [p.stat().st_mtime for p in paths if p.exists()]
    return datetime.fromtimestamp(max(times), timezone.utc).isoformat() if times else None


def _json_list(path: Path) -> list:
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return []
    return data if isinstance(data, list) else []


def pipeline(run: Run, job_status: str | None = None) -> list[dict]:
    """Stage-by-stage state from the artifacts on disk (and the audit job's status)."""
    audit = run.audit_dir
    hypothesis_files = sorted((audit / "hypotheses").glob("*.json"))
    hunter_files = [p for p in hypothesis_files if p.stem not in {"invariant-fuzz", "chain"}
                    and not p.stem.startswith("skeptic-")]
    map_files = sorted((audit / "map").glob("*.json"))
    verdict_files = sorted((audit / "verdicts").glob("*.json"))
    poc_files = sorted((audit / "pocs").glob("*.json"))
    fuzz = _json_list(audit / "fuzz" / "results.json")
    merged = _json_list(audit / "merged.json")

    def count(files: list[Path]) -> int:
        return sum(len(_json_list(p)) for p in files)

    poc_status: dict[str, int] = {}
    for path in poc_files:
        try:
            status = json.loads(path.read_text()).get("status", "?")
        except (OSError, json.JSONDecodeError, AttributeError):
            status = "?"
        poc_status[status] = poc_status.get(status, 0) + 1
    fuzz_status: dict[str, int] = {}
    for item in fuzz:
        if isinstance(item, dict):
            fuzz_status[item.get("status", "?")] = fuzz_status.get(item.get("status", "?"), 0) + 1

    formal_status: dict[str, int] = {}
    for item in _json_list(audit / "formal" / "results.json"):
        if isinstance(item, dict):
            key = f"{item.get('tool', '?')} {item.get('status', '?')}"
            formal_status[key] = formal_status.get(key, 0) + 1
    stages = {
        "ingest": (run.build_ok is not None or (audit / "audit-map.json").exists(),
                   [audit / "audit-map.json"],
                   {"build": "ok" if run.build_ok else ("failed" if run.build_ok is False else "unknown")}),
        "recon": ((audit / "audit-map.json").exists(), [audit / "audit-map.json", *map_files],
                  {"recon": (audit / "audit-map.json").exists(), "system_map": bool(map_files),
                   "functions_mapped": count(map_files),
                   "static_signals": len(_json_list(audit / "static" / "signals.json"))}),
        "context": ((audit / "context.md").exists(), [audit / "context.md", audit / "invariants.json"],
                    {"invariants": len(_json_list(audit / "invariants.json"))}),
        "investigate": (bool(hunter_files), hunter_files,
                        {"agents": len(hunter_files), "hypotheses": count(hunter_files),
                         "coverage_files": len(list((audit / "coverage").glob("*.json")))}),
        "fuzz": (bool(fuzz), [audit / "fuzz" / "results.json", audit / "formal" / "results.json"],
                 {"invariants": fuzz_status, "symbolic_and_echidna": formal_status}),
        "converge": ((audit / "merged.json").exists(), [audit / "merged.json", audit / "hypotheses" / "chain.json"],
                     {"merged": len(merged), "chains": len(_json_list(audit / "hypotheses" / "chain.json"))}),
        "falsify": (bool(verdict_files), verdict_files, {"verdicts": count(verdict_files)}),
        "prove": (bool(poc_files), poc_files, {"pocs": poc_status}),
        "report": ((audit / "report.md").exists(), [audit / "report.md"], {}),
    }
    # The fetch-time build can fail (an unsupported package manager, a missing library) and the audit still
    # build its workspace: PoC or fuzz results prove it compiled, so Ingest is not left red.
    rebuilt = bool(poc_files) or (audit / "fuzz" / "results.json").exists()
    if run.build_ok is False and not rebuilt:
        stages["ingest"] = (False, [], {"build": "failed"})
    elif run.build_ok is False:
        stages["ingest"] = (True, [audit / "workspace"], {"build": "rebuilt in the audit workspace"})
    keys = [key for key, _ in STAGES]
    result, running_marked = [], False
    for key, title in STAGES:
        done, paths, detail = stages[key]
        later_done = any(stages[k][0] for k in keys[keys.index(key) + 1:])
        # A stage with no output while later stages have output was not run in
        # this audit (older pipeline, or skipped), which is not "pending".
        status = "done" if done else ("skipped" if later_done else "pending")
        if run.build_ok is False and key == "ingest" and not rebuilt:
            status = "failed"
        elif not done and key in PARALLEL_STAGES and job_status in {"running", "queued"}:
            status = "in_progress"  # the fuzzer runs beside the hunters and often finishes after the PoCs
        elif status == "pending" and not running_marked and job_status in {"running", "queued", "failed", "cancelled",
                                                                 "interrupted"}:
            status = {"running": "in_progress", "queued": "in_progress"}.get(job_status, job_status)
            running_marked = True
        result.append({"key": key, "title": title, "status": status, "updated_at": _mtime(paths),
                       "detail": detail})
    return result


# Stages that run alongside the others, so missing output while later stages are done is not "skipped".
PARALLEL_STAGES = {"fuzz"}

ARTIFACTS = ["audit-map.json", "context.md", "invariants.json", "merged.json", "report.md", "triage.json",
             "usage.json", "diff.json", "impact.json", "map", "hypotheses", "coverage", "fuzz", "formal", "verdicts", "pocs",
             "static"]


def fingerprint(run: Run) -> str:
    """Cheap change token for live updates: names, sizes and mtimes of the stage artifacts."""
    parts = []
    for name in ARTIFACTS:
        path = run.audit_dir / name
        for item in ([path] if path.is_file() else sorted(path.glob("*")) if path.is_dir() else []):
            try:
                stat = item.stat()
            except OSError:
                continue
            parts.append(f"{item.name}:{stat.st_size}:{stat.st_mtime_ns}")
    return str(hash("|".join(parts)))


def _verification_state(h: Hypothesis) -> str:
    if h.poc and h.poc.get("status") == "confirmed":
        return "poc-confirmed"
    if h.poc and h.poc.get("status") in {"failed", "error"}:
        return f"poc-{h.poc['status']}"
    if h.verdict:
        return f"skeptic-{h.verdict.get('verdict')}"
    return "unreviewed"


_TRIAGE_LOCK = threading.Lock()
TRIAGE_STATUSES = ("open", "submitted", "not-submitting", "acknowledged", "fixed", "accepted-risk", "false-positive")


def load_triage(run: Run) -> dict[str, dict]:
    """Human triage decisions per finding id (triage.json next to the audit artifacts)."""
    path = run.audit_dir / "triage.json"
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        return {}
    except (OSError, json.JSONDecodeError) as exc:
        # Never treat a damaged file as empty: the next save would erase every earlier decision.
        raise ValueError(f"triage.json is unreadable ({exc}); fix or remove it before triaging") from exc
    return data if isinstance(data, dict) else {}


def set_triage(run: Run, finding_id: str, status: str, note: str = "") -> dict:
    if status not in TRIAGE_STATUSES:
        raise ValueError(f"status must be one of {TRIAGE_STATUSES}")
    with _TRIAGE_LOCK:  # read-modify-write: two quick saves must not lose one
        triage = load_triage(run)
        now = datetime.now(timezone.utc).isoformat()
        entry = triage.get(finding_id, {"history": []})
        entry["history"] = entry.get("history", []) + [{"status": status, "note": note, "at": now}]
        entry.update({"status": status, "note": note, "updated_at": now})
        triage[finding_id] = entry
        write_json(run.audit_dir / "triage.json", triage)
    return entry


def findings(run: Run) -> list[dict]:
    if not (run.audit_dir / "hypotheses").exists():
        return []
    from scsi.audit import recheck

    _, _, hypotheses = build_report(run.audit_dir, run.label)
    triage = load_triage(run)
    lanes = {row["id"]: row for row in recheck.classify(run.audit_dir, hypotheses)}
    rows = []
    for h in hypotheses:
        lane = lanes.get(h.id, {})
        rows.append(asdict(h) | {
            "tier": h.tier, "final_severity": h.final_severity, "severity_disputed": h.severity_disputed,
            "contested": h.contested, "verification": _verification_state(h),
            "discovery_stage": STAGE_OF_FAMILY.get(h.family, "investigate"),
            "poc_status": (h.poc or {}).get("status", "not-attempted"),
            "run_id": run.id, "run_label": run.label, "run_kind": run.kind,
            "triage": triage.get(h.id, {"status": "open", "note": "", "updated_at": None, "history": []}),
            "lane": lane.get("lane", "lead"), "recheck_reasons": lane.get("reasons", []),
            "rechecked": lane.get("rechecked", False), "validity": lane.get("validity"),
        })
    return rows


def as_dict(run: Run) -> dict:
    return asdict(run) | {"audit_dir": str(run.audit_dir)}
