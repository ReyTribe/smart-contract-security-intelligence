"""Helpers shared by several API route modules: job responses, lookups that 404, target locks, caching."""

import json
from pathlib import Path

from fastapi import HTTPException
from fastapi.responses import JSONResponse

from scsi.config import kb_path
from scsi.targets import ingest
from scsi.web import jobs, runs, settings


def accepted(job: jobs.Job, **extra) -> JSONResponse:
    """202 Accepted for an endpoint that started a background job; Location is where to poll it."""
    return JSONResponse({"job_id": job.id, **extra}, status_code=202, headers={"Location": f"/api/jobs/{job.id}"})


_CACHE: dict[str, tuple[tuple, object]] = {}


def _cached(key: str, sources: list[Path], compute):
    """Memoize a slow read until any of its source files changes (mtime and size)."""
    stamp = []
    for path in sources:
        try:
            info = path.stat()  # one stat: SQLite deletes the -wal file when its last connection closes
        except FileNotFoundError:
            continue
        stamp.append((str(path), info.st_mtime_ns, info.st_size))
    stamp = tuple(stamp)
    hit = _CACHE.get(key)
    if hit and hit[0] == stamp:
        return hit[1]
    value = compute()
    _CACHE[key] = (stamp, value)
    return value


def _kb_files() -> list[Path]:
    db = kb_path()
    return [db, db.with_name(db.name + "-wal")]


def _target_or_404(target_id: str) -> ingest.Target:
    try:
        return ingest.load(target_id)
    except FileNotFoundError:
        raise HTTPException(404, "target not found") from None


def _audit_dir(target: ingest.Target) -> Path:
    return Path(target.root) / ".scsi-audit"


# Jobs that write into a target's folder; two of them at once corrupt each other's artifacts.
TARGET_WRITERS = {"audit", "recon", "verify", "impact"}


def _target_busy(target_id: str, audit: bool = False):
    """A `jobs.start(conflict=...)` check: refuse while another writer runs on this target and,
    for audits, when the configured number of audits is already running."""
    limit = settings.load()["max_concurrent_audits"] if audit else None

    def conflict(active: list[jobs.Job]) -> str | None:
        same = [j for j in active if j.target_id == target_id and j.kind in TARGET_WRITERS]
        if same:
            return f"a {same[0].kind} job ({same[0].id}) is still running on this target; wait or cancel it"
        if limit is not None:
            running = sum(j.kind == "audit" for j in active)
            if running >= limit:
                return f"{running} audit(s) already running; the limit is {limit} (Settings)"
        return None

    return conflict


def _run_or_404(run_id: str) -> runs.Run:
    run = runs.get_run(run_id)
    if run is None:
        raise HTTPException(404, "run not found")
    return run


def _json_or(path: Path, default):
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return default
