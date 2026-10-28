"""
Background jobs for the web API: fetching targets, recon, audits.

Each job runs in a thread, writes its status to data/jobs/<id>.json and its
output to data/jobs/<id>.log, so the UI can poll and a restart does not
lose history (jobs that were running when the server stopped are marked
interrupted on load).
"""

import json
import os
import signal
import subprocess
import threading
import traceback
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from scsi.config import PROJECT_ROOT


JOBS_ROOT = PROJECT_ROOT / "data" / "jobs"


@dataclass
class Job:
    id: str
    kind: str
    status: str  # queued | running | done | failed | cancelled | interrupted
    created_at: str
    params: dict
    target_id: str | None = None
    finished_at: str | None = None
    error: str | None = None
    result: dict = field(default_factory=dict)

    @property
    def log_path(self) -> Path:
        return JOBS_ROOT / f"{self.id}.log"

    def save(self) -> None:
        # Write then rename, so a reader polling the job never sees a half-written file.
        JOBS_ROOT.mkdir(parents=True, exist_ok=True)
        temporary = JOBS_ROOT / f".{self.id}.{threading.get_ident()}.tmp"
        temporary.write_text(json.dumps(asdict(self), indent=1))
        temporary.replace(JOBS_ROOT / f"{self.id}.json")

    def log(self, line: str) -> None:
        with self.log_path.open("a") as handle:
            handle.write(line.rstrip("\n") + "\n")

    def tail(self, lines: int = 200) -> str:
        if not self.log_path.exists():
            return ""
        return "\n".join(self.log_path.read_text(errors="replace").splitlines()[-lines:])


_lock = threading.Lock()
# Subprocesses of running jobs (audits), so they can be cancelled.
_processes: dict[str, subprocess.Popen] = {}
_cancelled: set[str] = set()


class JobConflict(Exception):
    """A job cannot start now (capacity reached, or the target is busy); the message says why."""


def register_process(job_id: str, process: subprocess.Popen) -> None:
    """Start the process with start_new_session=True so stop_process reaches its whole tree."""
    with _lock:
        _processes[job_id] = process


def stop_process(process: subprocess.Popen, grace: float = 10) -> None:
    """SIGTERM the process group (subagents, sandboxed forge/echidna), then SIGKILL what is left."""
    if process.poll() is not None:
        return
    try:
        group = os.getpgid(process.pid)
    except ProcessLookupError:
        return
    own_group = group == os.getpgid(0)  # never signal the server's own group

    def send(sig: int) -> None:
        try:
            if own_group:
                process.send_signal(sig)
            else:
                os.killpg(group, sig)
        except ProcessLookupError:
            pass

    send(signal.SIGTERM)
    try:
        process.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        send(signal.SIGKILL)
        process.wait()


def cancel(job_id: str) -> bool:
    """Stop a running job's subprocess tree. False if there is nothing to cancel."""
    with _lock:
        process = _processes.get(job_id)
        if process is None or process.poll() is not None:
            return False
        _cancelled.add(job_id)
    threading.Thread(target=stop_process, args=(process,), daemon=True).start()
    return True


def stop_all() -> None:
    """Server shutdown: no audit may keep writing after its job is marked interrupted."""
    with _lock:
        running = list(_processes.values())
    for process in running:
        stop_process(process, grace=5)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


BUSY = {"queued", "running"}


def start(kind: str, params: dict, work: Callable[[Job], dict], target_id: str | None = None,
          conflict: Callable[[list[Job]], str | None] | None = None) -> Job:
    """Run `work` in a thread. `conflict` sees the queued/running jobs and returns a reason to refuse;
    the check and the new job's first save happen under one lock, so two quick clicks cannot both pass."""
    job = Job(id=f"{kind}-{uuid.uuid4().hex[:10]}", kind=kind, status="queued", created_at=_now(),
              params=params, target_id=target_id)
    with _lock:
        if conflict is not None:
            reason = conflict([j for j in list_jobs() if j.status in BUSY])
            if reason:
                raise JobConflict(reason)
        job.save()

    def run() -> None:
        job.status = "running"
        job.save()
        try:
            job.result = work(job) or {}
            job.status = "done"
        except Exception as exc:  # the job records it; the server keeps running
            if job.id in _cancelled:
                job.status = "cancelled"
                job.log("cancelled by user")
            else:
                job.status = "failed"
                job.error = str(exc)
                job.log(traceback.format_exc())
        finally:
            with _lock:
                process = _processes.pop(job.id, None)
                _cancelled.discard(job.id)
            if process is not None:
                stop_process(process, grace=5)  # work() failed while its process was still alive
        job.finished_at = _now()
        with _lock:
            job.save()

    threading.Thread(target=run, daemon=True, name=job.id).start()
    return job


def load(job_id: str) -> Job | None:
    path = JOBS_ROOT / f"{job_id}.json"
    if not path.exists():
        return None
    return _read(path)


def _read(path: Path) -> Job | None:
    """None for a file that is unreadable or from an older schema, so one bad file cannot break every list."""
    try:
        return Job(**json.loads(path.read_text()))
    except (OSError, ValueError, TypeError):
        return None


def list_jobs(target_id: str | None = None) -> list[Job]:
    if not JOBS_ROOT.exists():
        return []
    jobs = [job for job in map(_read, JOBS_ROOT.glob("*.json")) if job is not None]
    if target_id:
        jobs = [job for job in jobs if job.target_id == target_id]
    return sorted(jobs, key=lambda job: job.created_at, reverse=True)


def mark_interrupted() -> None:
    """Called at startup: threads from a previous process are gone."""
    for job in list_jobs():
        if job.status in {"queued", "running"}:
            job.status = "interrupted"
            job.finished_at = _now()
            job.save()
