"""Knowledge bank (read-only) and its refresh queue."""

from dataclasses import asdict

import yaml
from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from scsi.config import PROJECT_ROOT
from scsi.knowledge import heuristics, query
from scsi.knowledge.store import connect
from scsi.web import jobs
from scsi.web.routes.common import accepted, _cached, _kb_files, _json_or

router = APIRouter()


FAMILIES_FILE = PROJECT_ROOT / "knowledge" / "families" / "families.yaml"


@router.get("/api/kb/stats")
def kb_stats() -> dict:
    def compute() -> dict:
        conn = connect()
        try:
            return query.stats(conn)
        finally:
            conn.close()
    return _cached("kb-stats", _kb_files(), compute)


@router.get("/api/kb/search")
def kb_search(q: str, kind: list[str] = Query(default=["finding", "exploit", "checklist"]),
              severity: list[str] | None = Query(default=None), category: str | None = None,
              limit: int = Query(default=20, le=100), sort: str = Query(default="relevance",
                                                                       pattern="^(relevance|payout)$"),
              min_payout: float | None = None) -> list[dict]:
    conn = connect()
    try:
        hits = query.search(conn, q, kinds=tuple(kind), severities=tuple(severity) if severity else None,
                            category=category, limit=limit, sort=sort, min_payout=min_payout)
        return [asdict(hit) for hit in hits]
    finally:
        conn.close()


class ContestResultsRequest(BaseModel):
    text: str = Field(min_length=1, max_length=2_000_000)
    contest: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{1,120}$")
    platform: str = Field(default="sherlock", pattern="^(sherlock|code4rena|cantina)$")


def _contest_results(request: ContestResultsRequest, dry_run: bool) -> dict:
    """Contest results copied from a platform's web app: parse, match to the bank, and (unless dry_run) store."""
    from scsi.knowledge import results

    parsed = results.parse(request.text, request.platform)
    if not parsed.results:
        raise HTTPException(422, "no results recognised in the pasted text")
    conn = connect()
    try:
        return results.import_results(conn, parsed, request.contest, request.text, dry_run=dry_run)
    finally:
        conn.close()


@router.post("/api/kb/results/parse")
def kb_results_parse(request: ContestResultsRequest) -> dict:
    return _contest_results(request, dry_run=True)


@router.post("/api/kb/results/import")
def kb_results_import(request: ContestResultsRequest) -> dict:
    return _contest_results(request, dry_run=False)


@router.get("/api/kb/findings/{uid:path}")
def kb_finding(uid: str) -> dict:
    conn = connect()
    try:
        finding = query.show(conn, uid)
    finally:
        conn.close()
    if finding is None:
        raise HTTPException(404, "finding not found")
    return finding


@router.get("/api/kb/exploits/{uid:path}")
def kb_exploit(uid: str) -> dict:
    conn = connect()
    try:
        exploit = query.show_exploit(conn, uid)
    finally:
        conn.close()
    if exploit is None:
        raise HTTPException(404, "exploit not found")
    return exploit


@router.get("/api/kb/families")
def kb_families() -> list[dict]:
    sources = [FAMILIES_FILE, *sorted(heuristics.HEURISTICS_DIR.glob("*.yaml"))]
    return _cached("kb-families", sources, _families)


def _families() -> list[dict]:
    families = yaml.safe_load(FAMILIES_FILE.read_text())["families"]
    available = set(heuristics.available())
    result = []
    for family_id, meta in families.items():
        variants = len(heuristics.load(family_id).get("variants") or []) if family_id in available else 0
        result.append({"id": family_id, "name": meta["name"], "scope": meta["scope"],
                       "variants": variants, "has_cards": family_id in available})
    return result


@router.get("/api/kb/heuristics/{family}")
def kb_heuristics(family: str) -> dict:
    if family not in heuristics.available():
        raise HTTPException(404, "no heuristic cards for this family")
    return heuristics.load(family)


@router.post("/api/kb/refresh")
def kb_refresh(offline: bool = False) -> JSONResponse:
    """Sync the knowledge-bank sources, fetch new exploit code and rebuild the distillation queue."""
    if any(job.kind == "kb-refresh" and job.status in {"queued", "running"} for job in jobs.list_jobs()):
        raise HTTPException(409, "a knowledge-bank refresh is already running")
    from scsi.knowledge.refresh import refresh

    def work(job: jobs.Job) -> dict:
        conn = connect()
        try:
            lines = refresh(conn, offline=offline)
        finally:
            conn.close()
        for line in lines:
            job.log(line)
        return {"steps": len(lines)}

    return accepted(jobs.start("kb-refresh", {"offline": offline}, work))


@router.get("/api/kb/refresh")
def kb_refresh_status() -> dict:
    from scsi.knowledge.refresh import QUEUE_PATH

    refreshes = [job for job in jobs.list_jobs() if job.kind == "kb-refresh"]
    queue = _json_or(QUEUE_PATH, {})
    return {"last_job": asdict(refreshes[0]) | {"log": refreshes[0].tail()} if refreshes else None,
            "queue": len(queue.get("exploits", [])), "queue_updated_at": queue.get("updated_at")}
