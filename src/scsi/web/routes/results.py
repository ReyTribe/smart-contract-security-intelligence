"""Runs (targets + held-out evaluation runs): progress, findings, triage, verification, impact, source and reports."""

import asyncio
import json
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import JSONResponse, PlainTextResponse, Response, StreamingResponse
from pydantic import BaseModel

from scsi.audit import usage
from scsi.targets import ingest
from scsi.web import jobs, runs
from scsi.web.routes.common import accepted, _target_busy, _run_or_404, _json_or

router = APIRouter()


# Runs: targets + held-out evaluation runs, with artifact-derived progress -----

def _latest_audit_job(run: runs.Run) -> jobs.Job | None:
    audit_jobs = [job for job in jobs.list_jobs(run.id) if job.kind == "audit"] if run.kind == "target" else []
    return audit_jobs[0] if audit_jobs else None


def _run_summary(run: runs.Run) -> dict:
    job = _latest_audit_job(run)
    stages = runs.pipeline(run, job.status if job else None)
    current = next((stage for stage in stages if stage["status"] not in {"done", "skipped"}), None)
    report_stage = stages[-1]
    tiers: dict[str, int] = {}
    for row in runs.findings(run):
        tiers[row["tier"]] = tiers.get(row["tier"], 0) + 1
    updated = max((stage["updated_at"] for stage in stages if stage["updated_at"]), default=None)
    return runs.as_dict(run) | {
        "status": job.status if job else ("complete" if stages[-1]["status"] == "done" else "idle"),
        "job_id": job.id if job else None,
        "current_stage": current["key"] if current else None,
        "stages_done": sum(stage["status"] == "done" for stage in stages),
        "stage_count": len(stages),
        "tiers": tiers,
        "updated_at": updated,
        "usage": usage.summary(usage.load(run.audit_dir)) if usage.path(run.audit_dir).exists() else None,
        "report_ready": report_stage["status"] == "done",
        "report_updated_at": report_stage["updated_at"],
    }


@router.get("/api/runs")
def list_runs() -> list[dict]:
    return [_run_summary(run) for run in runs.list_runs()]


@router.get("/api/runs/{run_id}")
def get_run(run_id: str) -> dict:
    run = _run_or_404(run_id)
    job = _latest_audit_job(run)
    data = _run_summary(run) | {"pipeline": runs.pipeline(run, job.status if job else None)}
    data["unexplained_entry_points"] = None  # unknown until a system map exists
    if (run.audit_dir / "audit-map.json").exists():
        data["audit_map"] = json.loads((run.audit_dir / "audit-map.json").read_text())
        if (run.audit_dir / "map").exists():
            from scsi.audit import system_map
            _, _, unexplained = system_map.check(run.audit_dir)
            # Scope = files the mappers were given; entry points of other files (faucets, mocks) are out of scope.
            mapped = {str(note.get("function", "")).rpartition(":")[0] for path in (run.audit_dir / "map").glob("*.json")
                      for note in _json_or(path, []) if isinstance(note, dict)}
            data["unexplained_entry_points"] = [e for e in unexplained if not mapped or e.rpartition(":")[0] in mapped]
    return data


EVENT_POLL_SECONDS = 1.5
EVENT_HEARTBEAT_SECONDS = 15


def _run_state(run: runs.Run) -> dict:
    job = _latest_audit_job(run)
    log_size = job.log_path.stat().st_size if job and job.log_path.exists() else 0
    return {"fingerprint": runs.fingerprint(run), "job_id": job.id if job else None,
            "job_status": job.status if job else None, "log_size": log_size,
            "stages": [{"key": s["key"], "status": s["status"]}
                       for s in runs.pipeline(run, job.status if job else None)]}


@router.get("/api/runs/{run_id}/events")
async def run_events(run_id: str) -> StreamingResponse:
    """Server-sent events: one `state` event now and one whenever the run's artifacts,
    stage statuses or audit job change. Clients refetch run data on each event."""
    run = _run_or_404(run_id)

    async def stream():
        last, idle = None, 0.0
        while True:
            state = await asyncio.to_thread(_run_state, run)
            if state != last:
                last, idle = state, 0.0
                yield f"event: state\ndata: {json.dumps(state)}\n\n"
            elif idle >= EVENT_HEARTBEAT_SECONDS:
                idle = 0.0
                yield ": keep-alive\n\n"
            await asyncio.sleep(EVENT_POLL_SECONDS)
            idle += EVENT_POLL_SECONDS

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.get("/api/runs/{run_id}/findings")
def run_findings(run_id: str) -> list[dict]:
    return runs.findings(_run_or_404(run_id))


class TriageRequest(BaseModel):
    status: str
    note: str = ""


@router.post("/api/runs/{run_id}/findings/{finding_id}/triage")
def triage_finding(run_id: str, finding_id: str, request: TriageRequest) -> dict:
    run = _run_or_404(run_id)
    if finding_id not in {row["id"] for row in runs.findings(run)}:
        raise HTTPException(404, "finding not found")
    try:
        return runs.set_triage(run, finding_id, request.status, request.note.strip()[:2000])
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None


class RecheckRequest(BaseModel):
    note: str = ""


@router.post("/api/runs/{run_id}/findings/{finding_id}/recheck")
def request_recheck(run_id: str, finding_id: str, request: RecheckRequest) -> dict:
    """Queue one finding for a recheck round (a fresh skeptic and a PoC attempt). Nothing is dropped or regraded."""
    from scsi.audit import recheck

    run = _run_or_404(run_id)
    if finding_id not in {row["id"] for row in runs.findings(run)}:
        raise HTTPException(404, "finding not found")
    return recheck.request(run.audit_dir, finding_id, request.note.strip()[:2000])


@router.get("/api/runs/{run_id}/assurance")
def run_assurance(run_id: str) -> dict:
    """What backs the findings: the invariant ledger with fuzzing and symbolic/property
    results, the hunters' coverage of entry points, funds at risk, the re-audit diff and
    the run's agent cost."""
    from scsi.audit import coverage, impact, verify

    run = _run_or_404(run_id)
    audit = run.audit_dir
    fuzz = {item.get("invariant"): item for item in _json_or(audit / "fuzz" / "results.json", [])
            if isinstance(item, dict)}
    formal = verify.load(audit)
    invariants = [inv | {"fuzz": fuzz.get(inv.get("id")),
                         "formal": [item for item in formal if item.get("invariant") == inv.get("id")]}
                  for inv in _json_or(audit / "invariants.json", []) if isinstance(inv, dict)]
    known = {inv.get("id") for inv in invariants}
    table: dict[str, list[str]] = {}
    if (audit / "audit-map.json").exists() and (audit / "coverage").exists():
        try:
            table = coverage.ledger(audit)
        except (OSError, ValueError, KeyError):
            table = {}
    records = usage.load(audit)
    return {
        "invariants": invariants,
        "unlinked_results": [item for item in formal if item.get("invariant") not in known],
        "coverage": {"entry_points": len(table), "covered": sum(bool(h) for h in table.values()),
                     "rows": [{"entry_point": point, "hunters": hunters} for point, hunters in sorted(table.items())]},
        "impact": impact.load(audit),
        "diff": _json_or(audit / "diff.json", None),
        "usage": {"summary": usage.summary(records), "records": records} if records else None,
        "workspace": (audit / "workspace").is_dir(),
    }


class VerifyRequest(BaseModel):
    tools: list[str] = ["halmos", "echidna"]
    timeout: int = 1800


@router.post("/api/runs/{run_id}/verify")
def run_verify(run_id: str, request: VerifyRequest) -> JSONResponse:
    """Run Halmos and/or Echidna on the run's workspace (the PoC/fuzz copy of the project)."""
    from scsi.audit import verify

    run = _run_or_404(run_id)
    tools = tuple(t for t in request.tools if t in {"halmos", "echidna"})
    if not tools:
        raise HTTPException(400, "choose halmos and/or echidna")
    if not (run.audit_dir / "workspace").is_dir():
        raise HTTPException(400, "this run has no workspace yet (the audit creates it after recon)")

    def work(job: jobs.Job) -> dict:
        results, notes = verify.analyze(run.audit_dir, tools, timeout=max(60, min(request.timeout, 7200)))
        for note in notes:
            job.log(note)
        counts: dict[str, int] = {}
        for result in results:
            counts[result.status] = counts.get(result.status, 0) + 1
        return {"results": len(results), "by_status": counts}

    return accepted(jobs.start("verify", {"tools": list(tools)}, work, target_id=run.id,
                               conflict=_target_busy(run.id), cancellable=True))


class ImpactRequest(BaseModel):
    chain: str = "mainnet"
    addresses: list[str]


@router.post("/api/runs/{run_id}/impact")
def run_impact(run_id: str, request: ImpactRequest) -> JSONResponse:
    """Price what the given deployed contracts hold (funds at risk) into the run's report."""
    from scsi.audit import impact

    run = _run_or_404(run_id)
    addresses = [a.strip() for a in request.addresses if a.strip()]
    if not addresses or not all(ingest.ADDRESS_RE.match(a) for a in addresses):
        raise HTTPException(400, "give one or more 0x addresses")
    if request.chain not in impact.ASSETS:
        raise HTTPException(400, f"funds at risk is priced on {', '.join(sorted(impact.ASSETS))}")

    def work(job: jobs.Job) -> dict:
        run.audit_dir.mkdir(parents=True, exist_ok=True)
        measured = impact.measure(request.chain, addresses)
        impact.write(run.audit_dir, measured)
        job.log(f"funds at risk: {impact.usd(measured.total_usd)} across {len(addresses)} contract(s)")
        return {"total_usd": measured.total_usd}

    return accepted(jobs.start("impact", request.model_dump(), work, target_id=run.id,
                               conflict=_target_busy(run.id)))


@router.get("/api/estimate")
def estimate() -> dict:
    """What past full audits on this machine cost (recorded agent usage). Cost follows the number of
    agents (specialists, skeptics, PoCs) far more than code size, so this is a range, not a formula."""
    totals, hours, sizes = [], [], []
    for run in runs.list_runs():
        records = usage.load(run.audit_dir)
        if not records:
            continue
        summary = usage.summary(records)
        totals.append(summary["tokens"])
        hours.append(summary["agent_hours"])
        audit_map = _json_or(run.audit_dir / "audit-map.json", {})
        if isinstance(audit_map, dict) and audit_map.get("lines_of_code"):
            sizes.append(audit_map["lines_of_code"])
    if not totals:
        return {"runs": 0}

    def median(values: list[float]) -> float:
        ordered = sorted(values)
        mid = len(ordered) // 2
        return ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2

    return {"runs": len(totals), "tokens": round(median(totals)), "tokens_range": [min(totals), max(totals)],
            "agent_hours": round(median(hours), 1), "lines_of_code_range": [min(sizes), max(sizes)] if sizes else None}


SOURCE_SUFFIXES = {".sol", ".vy", ".rs", ".go", ".move", ".cairo", ".ts", ".js", ".py", ".toml", ".json", ".md", ".txt", ".yaml", ".yml"}
SOURCE_MAX_BYTES = 2_000_000


@router.get("/api/runs/{run_id}/source")
def run_source(run_id: str, path: str = Query(min_length=1, max_length=500)) -> dict:
    """One source file of the run's project, read-only, for showing cited code next to a finding.
    Confined to the project root; only source-like extensions; dotfiles and secrets are never served."""
    run = _run_or_404(run_id)
    root = Path(run.root).resolve()
    candidate = (root / path).resolve()
    if (not candidate.is_relative_to(root) or not candidate.is_file()
            or candidate.suffix.lower() not in SOURCE_SUFFIXES
            or any(part.startswith(".") and part != ".scsi-audit" for part in candidate.relative_to(root).parts)
            or candidate.stat().st_size > SOURCE_MAX_BYTES):
        raise HTTPException(404, "source file not found")
    text = candidate.read_text(encoding="utf-8", errors="replace")
    return {"path": candidate.relative_to(root).as_posix(), "text": text, "lines": text.count("\n") + 1}


@router.get("/api/findings")
def all_findings() -> list[dict]:
    return [row for run in runs.list_runs() for row in runs.findings(run)]


@router.get("/api/runs/{run_id}/report.md", response_class=PlainTextResponse)
def run_report_markdown(run_id: str) -> str:
    run = _run_or_404(run_id)
    if not (run.audit_dir / "hypotheses").exists():
        raise HTTPException(404, "no findings yet")
    from scsi.audit.report import full_report

    return full_report(run.audit_dir, run.label)[0]


@router.get("/api/runs/{run_id}/report.pdf")
def run_report_pdf(run_id: str) -> Response:
    from scsi.audit import pdf

    run = _run_or_404(run_id)
    if not (run.audit_dir / "hypotheses").exists():
        raise HTTPException(404, "no findings yet")
    from scsi.audit.report import full_report

    report = full_report(run.audit_dir, run.label)[0]
    html = pdf.to_html(report, run.label, f"Onchain Guard AI security review, run {run.id}")
    try:
        data = pdf.to_pdf(html)
    except pdf.PdfUnavailable as exc:
        raise HTTPException(501, f"PDF export unavailable: {exc}") from None
    return Response(data, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{run.id}-report.pdf"'})


@router.get("/api/runs/{run_id}/report.json")
def run_report_json(run_id: str) -> dict:
    run = _run_or_404(run_id)
    from scsi.audit.report import provenance

    return {"run": runs.as_dict(run), "pipeline": runs.pipeline(run), "findings": runs.findings(run),
            "provenance": provenance(run.audit_dir)}
