"""
HTTP API for the frontend.

    uvicorn scsi.web.api:app --reload --port 8000

Knowledge bank (read-only), targets (fetch from GitHub / chain / zip),
recon, and audit runs. Audits are executed by headless Claude Code
(`claude -p "/scsi-audit <path>"`) with a restricted tool allow-list;
everything else is local Python.
"""

import json
from contextlib import asynccontextmanager
import shutil
import subprocess
import tempfile
from dataclasses import asdict
from pathlib import Path

import yaml
from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from scsi.audit.hypotheses import build_report
from scsi.audit.recon import recon, to_json, to_markdown
from scsi.config import PROJECT_ROOT
from scsi.knowledge import heuristics, query
from scsi.knowledge.store import connect
from scsi.targets import ingest
from scsi.web import jobs


@asynccontextmanager
async def _lifespan(_: FastAPI):
    jobs.mark_interrupted()  # threads from a previous server process are gone
    yield


app = FastAPI(title="SCSI", version="0.2.0", lifespan=_lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:3000"], allow_methods=["*"],
                   allow_headers=["*"])

FAMILIES_FILE = PROJECT_ROOT / "knowledge" / "families" / "families.yaml"
# Tools the headless auditor may use. No arbitrary shell: only the build,
# the SCSI CLI, JSON checks and copying the workspace.
AUDIT_TOOLS = ["Read", "Write", "Edit", "Glob", "Grep", "Agent", "Bash(forge:*)",
               "Bash(.venv/bin/scsi:*)", "Bash(python3 -m json.tool:*)", "Bash(rsync:*)", "Bash(ls:*)",
               "Bash(mkdir:*)", "Bash(cp:*)"]


# Knowledge bank -----------------------------------------------------------

@app.get("/api/health")
def health() -> dict:
    return {"ok": True, "forge": bool(shutil.which("forge")), "claude": bool(shutil.which("claude"))}


@app.get("/api/kb/stats")
def kb_stats() -> dict:
    conn = connect()
    try:
        return query.stats(conn)
    finally:
        conn.close()


@app.get("/api/kb/search")
def kb_search(q: str, kind: list[str] = Query(default=["finding", "exploit", "checklist"]),
              severity: list[str] | None = Query(default=None), category: str | None = None,
              limit: int = Query(default=20, le=100)) -> list[dict]:
    conn = connect()
    try:
        hits = query.search(conn, q, kinds=tuple(kind), severities=tuple(severity) if severity else None,
                            category=category, limit=limit)
        return [asdict(hit) for hit in hits]
    finally:
        conn.close()


@app.get("/api/kb/findings/{uid:path}")
def kb_finding(uid: str) -> dict:
    conn = connect()
    try:
        finding = query.show(conn, uid)
    finally:
        conn.close()
    if finding is None:
        raise HTTPException(404, "finding not found")
    return finding


@app.get("/api/kb/families")
def kb_families() -> list[dict]:
    families = yaml.safe_load(FAMILIES_FILE.read_text())["families"]
    available = set(heuristics.available())
    result = []
    for family_id, meta in families.items():
        variants = len(heuristics.load(family_id).get("variants") or []) if family_id in available else 0
        result.append({"id": family_id, "name": meta["name"], "scope": meta["scope"],
                       "variants": variants, "has_cards": family_id in available})
    return result


@app.get("/api/kb/heuristics/{family}")
def kb_heuristics(family: str) -> dict:
    if family not in heuristics.available():
        raise HTTPException(404, "no heuristic cards for this family")
    return heuristics.load(family)


# Evaluations (held-out contests, docs/evaluations) -------------------------

EVALUATIONS_DIR = PROJECT_ROOT / "docs" / "evaluations"


def _evaluations() -> list[dict]:
    index = EVALUATIONS_DIR / "index.json"
    return json.loads(index.read_text(encoding="utf-8")) if index.exists() else []


def _section(markdown: str, heading: str) -> str:
    """The README section that starts with `heading`, up to the next `## `."""
    start = markdown.find(heading)
    if start < 0:
        return ""
    end = markdown.find("\n## ", start + len(heading))
    return markdown[start:end if end >= 0 else None].strip()


@app.get("/api/evaluations")
def list_evaluations() -> list[dict]:
    return [{k: v for k, v in item.items() if k not in {"section", "report"}} for item in _evaluations()]


@app.get("/api/evaluations/{slug}")
def get_evaluation(slug: str) -> dict:
    item = next((e for e in _evaluations() if e["slug"] == slug), None)
    if item is None:
        raise HTTPException(404, "evaluation not found")
    readme = (EVALUATIONS_DIR / "README.md").read_text(encoding="utf-8")
    report = EVALUATIONS_DIR / item["report"]
    return {k: v for k, v in item.items() if k not in {"section", "report"}} | {
        "notes_markdown": _section(readme, item["section"]),
        "report_markdown": report.read_text(encoding="utf-8") if report.exists() else "",
    }


# Targets ------------------------------------------------------------------

class TargetRequest(BaseModel):
    source: str
    ref: str | None = None
    chain: str = "mainnet"
    follow_proxy: bool = True


def _fetch_job(request: TargetRequest):
    def work(job: jobs.Job) -> dict:
        job.log(f"fetching {request.source}")
        if request.source.startswith("0x"):
            target = ingest.from_chain(request.source, request.chain, follow_proxy=request.follow_proxy)
        else:
            target = ingest.from_github(request.source, request.ref)
        job.target_id = target.id
        for note in target.notes:
            job.log(note)
        job.log(f"build {'ok' if target.build_ok else 'FAILED'}")
        return {"target_id": target.id, "build_ok": target.build_ok}
    return work


@app.post("/api/targets")
def create_target(request: TargetRequest) -> dict:
    job = jobs.start("fetch", request.model_dump(), _fetch_job(request))
    return {"job_id": job.id}


@app.post("/api/targets/upload")
async def upload_target(file: UploadFile = File(...)) -> dict:
    if not (file.filename or "").endswith(".zip"):
        raise HTTPException(400, "upload a .zip of the project")
    staging = Path(tempfile.mkdtemp(prefix="scsi-upload-"))
    path = staging / "project.zip"
    path.write_bytes(await file.read())
    name = Path(file.filename).stem

    def work(job: jobs.Job) -> dict:
        try:
            target = ingest.from_upload(path, name)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        job.target_id = target.id
        return {"target_id": target.id, "build_ok": target.build_ok}

    job = jobs.start("upload", {"filename": file.filename}, work)
    return {"job_id": job.id}


@app.get("/api/targets")
def list_targets() -> list[dict]:
    return [asdict(target) | {"audit": _audit_summary(target)} for target in ingest.list_targets()]


def _target_or_404(target_id: str) -> ingest.Target:
    try:
        return ingest.load(target_id)
    except FileNotFoundError:
        raise HTTPException(404, "target not found") from None


def _audit_dir(target: ingest.Target) -> Path:
    return Path(target.root) / ".scsi-audit"


def _audit_summary(target: ingest.Target) -> dict:
    audit = _audit_dir(target)
    summary = {"recon": (audit / "audit-map.json").exists(), "report": (audit / "report.md").exists()}
    if (audit / "hypotheses").exists():
        _, _, hypotheses = build_report(audit, target.id)
        tiers: dict[str, int] = {}
        for h in hypotheses:
            tiers[h.tier] = tiers.get(h.tier, 0) + 1
        summary["tiers"] = tiers
    return summary


@app.get("/api/targets/{target_id}")
def get_target(target_id: str) -> dict:
    target = _target_or_404(target_id)
    audit = _audit_dir(target)
    data = asdict(target) | {"audit": _audit_summary(target), "jobs": [asdict(j) for j in jobs.list_jobs(target_id)]}
    if (audit / "audit-map.json").exists():
        data["audit_map"] = json.loads((audit / "audit-map.json").read_text())
    return data


@app.post("/api/targets/{target_id}/recon")
def run_recon(target_id: str) -> dict:
    target = _target_or_404(target_id)

    def work(job: jobs.Job) -> dict:
        audit_map = recon(target.root)
        audit = _audit_dir(target)
        audit.mkdir(parents=True, exist_ok=True)
        (audit / "audit-map.md").write_text(to_markdown(audit_map))
        (audit / "audit-map.json").write_text(to_json(audit_map))
        job.log(f"{len(audit_map.sources)} files, {audit_map.lines_of_code} LOC, compiled={audit_map.compiled}")
        return {"specialists": [plan.family for plan in audit_map.plan]}

    job = jobs.start("recon", {}, work, target_id=target_id)
    return {"job_id": job.id}


@app.post("/api/targets/{target_id}/audit")
def run_audit(target_id: str) -> dict:
    target = _target_or_404(target_id)
    if not shutil.which("claude"):
        raise HTTPException(400, "Claude Code CLI not found; install it and log in to run audits")

    def work(job: jobs.Job) -> dict:
        command = ["claude", "-p", f"/scsi-audit {target.root}", "--permission-mode", "acceptEdits",
                   "--allowedTools", *AUDIT_TOOLS, "--output-format", "stream-json", "--verbose"]
        job.log("$ " + " ".join(command[:3]))
        process = subprocess.Popen(command, cwd=PROJECT_ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True)
        assert process.stdout is not None
        for line in process.stdout:
            job.log(_summarize_stream_line(line))
        if process.wait() != 0:
            raise RuntimeError(f"claude exited with {process.returncode}")
        return _audit_summary(target)

    job = jobs.start("audit", {}, work, target_id=target_id)
    return {"job_id": job.id}


def _summarize_stream_line(line: str) -> str:
    """Keep the job log readable: one short line per stream-json event."""
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        return line.rstrip()[:500]
    kind = event.get("type", "?")
    if kind == "assistant":
        parts = event.get("message", {}).get("content", [])
        texts = [p.get("text", "") for p in parts if p.get("type") == "text"]
        tools = [p.get("name", "") for p in parts if p.get("type") == "tool_use"]
        return f"[assistant] {' '.join(texts)[:300]}" + (f" (tools: {', '.join(tools)})" if tools else "")
    if kind == "result":
        return f"[result] {str(event.get('result', ''))[:500]}"
    return f"[{kind}]"


@app.get("/api/targets/{target_id}/results")
def results(target_id: str) -> dict:
    target = _target_or_404(target_id)
    audit = _audit_dir(target)
    if not (audit / "hypotheses").exists():
        return {"hypotheses": [], "report": None, "errors": []}
    report, errors, hypotheses = build_report(audit, target.id)
    return {
        "hypotheses": [asdict(h) | {"tier": h.tier, "final_severity": h.final_severity,
                                    "severity_disputed": h.severity_disputed} for h in hypotheses],
        "report": report,
        "errors": errors,
    }


@app.get("/api/jobs/{job_id}")
def get_job(job_id: str) -> dict:
    job = jobs.load(job_id)
    if job is None:
        raise HTTPException(404, "job not found")
    return asdict(job) | {"log": job.tail()}
