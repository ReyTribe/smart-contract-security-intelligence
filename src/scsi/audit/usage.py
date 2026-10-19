"""
Cost accounting for an audit run: one record per agent (stage, tokens, wall time).

The orchestrator appends a record whenever an agent finishes (the Agent tool
reports its token count and duration). Benchmarks then compare runs on cost as
well as recall and precision.
"""

import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path


STAGES = ("map", "context", "investigate", "fuzz", "falsify", "converge", "prove", "judge", "other")


def path(audit_dir: Path) -> Path:
    return audit_dir / "usage.json"


def load(audit_dir: Path) -> list[dict]:
    try:
        data = json.loads(path(audit_dir).read_text())
    except (OSError, json.JSONDecodeError):
        return []
    return data if isinstance(data, list) else []


def add(audit_dir: Path, stage: str, agent: str, tokens: int, duration_ms: int, status: str = "completed") -> dict:
    if stage not in STAGES:
        raise ValueError(f"stage must be one of {STAGES}")
    record = {"stage": stage, "agent": agent, "tokens": int(tokens), "duration_ms": int(duration_ms),
              "status": status, "at": datetime.now(timezone.utc).isoformat()}
    records = load(audit_dir) + [record]
    path(audit_dir).write_text(json.dumps(records, indent=1))
    return record


def summary(records: list[dict]) -> dict:
    by_stage: dict[str, dict] = defaultdict(lambda: {"agents": 0, "tokens": 0, "duration_ms": 0})
    for record in records:
        stage = by_stage[record.get("stage", "other")]
        stage["agents"] += 1
        stage["tokens"] += int(record.get("tokens", 0))
        stage["duration_ms"] += int(record.get("duration_ms", 0))
    return {
        "agents": len(records),
        "tokens": sum(int(r.get("tokens", 0)) for r in records),
        "agent_hours": round(sum(int(r.get("duration_ms", 0)) for r in records) / 3_600_000, 2),
        "failed_or_stopped": sum(r.get("status") != "completed" for r in records),
        "by_stage": dict(by_stage),
    }
