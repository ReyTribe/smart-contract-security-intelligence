"""
HTTP API for the frontend.

    uvicorn scsi.web.api:app --reload --port 8000

Knowledge bank (read-only), targets (fetch from GitHub / chain / zip),
recon, and audit runs. Audits are executed by headless Claude Code
(`claude -p "/scsi-audit <path>"`) with a restricted tool allow-list;
everything else is local Python.
"""

import asyncio
import json
import os
import re
from contextlib import asynccontextmanager
import shutil
import subprocess
import tempfile
import time
from dataclasses import asdict
from pathlib import Path

import yaml
from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel

from scsi import bounty, monitor
from scsi.audit import usage
from scsi.audit.hypotheses import build_report
from scsi.audit.recon import recon, to_json, to_markdown
from scsi.config import PROJECT_ROOT, kb_path
from scsi.knowledge import heuristics, query
from scsi.knowledge.store import connect
from scsi.targets import ingest
from scsi import platforms
from scsi.web import jobs, runs, settings


@asynccontextmanager
async def _lifespan(_: FastAPI):
    jobs.mark_interrupted()  # threads from a previous server process are gone
    yield
    jobs.stop_all()  # an audit must not keep writing after the server that owns its job is gone


app = FastAPI(title="SCSI", version="0.2.0", lifespan=_lifespan)


@app.exception_handler(jobs.JobConflict)
def _job_conflict(_: Request, exc: jobs.JobConflict) -> JSONResponse:
    return JSONResponse({"detail": str(exc)}, status_code=409)
# Browser origins allowed to call the API: any local origin (localhost, 127.0.0.1,
# any port) plus the comma-separated SCSI_CORS_ORIGINS for a deployed frontend.
CORS_ORIGINS = [o.strip() for o in os.environ.get("SCSI_CORS_ORIGINS", "").split(",") if o.strip()]
LOCAL_ORIGIN_RE = r"^https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$"
app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS, allow_origin_regex=LOCAL_ORIGIN_RE,
                   allow_methods=["*"], allow_headers=["*"])
# CORS only hides responses; it does not stop a page on another site from POSTing a form here (CSRF),
# and a rebound DNS name would talk to us as if it were same-origin. So: answer only to local Host
# names, and refuse state-changing requests whose Origin is not a local (or configured) UI.
ALLOWED_HOSTS = ["localhost", "127.0.0.1", "::1",
                 *[h.strip() for h in os.environ.get("SCSI_ALLOWED_HOSTS", "").split(",") if h.strip()]]
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _trusted_origin(origin: str) -> bool:
    return origin in CORS_ORIGINS or re.match(LOCAL_ORIGIN_RE, origin) is not None


@app.middleware("http")
async def _refuse_cross_site_writes(request: Request, call_next):
    if request.method not in SAFE_METHODS:
        origin = request.headers.get("origin")
        cross_site = request.headers.get("sec-fetch-site") == "cross-site"
        if (origin is not None and not _trusted_origin(origin)) or (origin is None and cross_site):
            return JSONResponse({"detail": "cross-site request refused"}, status_code=403)
    return await call_next(request)

FAMILIES_FILE = PROJECT_ROOT / "knowledge" / "families" / "families.yaml"
# Tools the headless auditor may use. No arbitrary shell: only the build, the SCSI CLI, JSON checks,
# copying the workspace and read-only inspection. Claude Code confines file tools and these commands'
# path arguments to its working folders: the repo (cwd, read-only, see AUDIT_DENY) and the one target
# folder added per job (audit_permissions), so an injected instruction cannot reach ~/.ssh or other targets.
AUDIT_TOOLS = ["Glob", "Grep", "Agent", "Bash(forge:*)",
               "Bash(scsi:*)", "Bash(.venv/bin/scsi:*)", "Bash(python3 -m json.tool:*)", "Bash(rsync -a:*)", "Bash(ls:*)",
               "Bash(mkdir:*)", "Bash(cp:*)",
               # read-only inspection, so agents (skeptics especially) are not left without a shell
               "Bash(cat:*)", "Bash(head:*)", "Bash(tail:*)", "Bash(wc:*)", "Bash(grep:*)", "Bash(diff:*)",
               # non-EVM toolchains: on the agents' PATH these names are the sandboxed wrappers (scsi.sandbox)
               "Bash(go:*)", "Bash(cargo:*)", "Bash(anchor:*)", "Bash(scarb:*)", "Bash(snforge:*)", "Bash(sui:*)",
               "Bash(aptos:*)"]
# The repo is the working directory (the skill and the knowledge bank live there) but never writable,
# and sealed evaluation answers are never readable.
AUDIT_DENY = ["Edit(./**)", "Read(./data/eval/*/grading/**)", "Read(~/.ssh/**)", "Read(~/.aws/**)",
              "Read(~/.config/**)", "Read(~/.claude/**)", "Read(~/.scsi/settings.json)", "Read(~/.scsi/programs/**)"]


def dependency_sources() -> list[Path]:
    """Toolchain and dependency sources hunters must read to follow a call out of the project (the Go
    standard library, the Go module cache, Rust crates). Read-only, and none of them holds secrets."""
    found = []
    go = shutil.which("go") or next((g for g in ("/opt/homebrew/bin/go", "/usr/local/go/bin/go") if Path(g).exists()), None)
    if go:
        for key in ("GOROOT", "GOMODCACHE"):
            out = subprocess.run([go, "env", key], capture_output=True, text=True, timeout=30).stdout.strip()
            if out and Path(out).is_dir():
                found.append(Path(out))
    crates = Path.home() / ".cargo" / "registry" / "src"
    if crates.is_dir():
        found.append(crates)
    return found


def audit_permissions(target_folder: Path, knowledge: Path | None = None, extra_read: list[Path] | None = None) -> list[str]:
    """Per-job CLI flags: the target folder is the only place agents may write; `knowledge` (the mirror)
    and `extra_read` (dependency sources) are readable but not writable."""
    folder = str(target_folder.resolve())
    read_only = ([] if knowledge is None else [str(knowledge.resolve())]) + [str(p.resolve()) for p in extra_read or []]
    return ["--add-dir", folder, *[x for path in read_only for x in ("--add-dir", path)],
            "--allowedTools", *AUDIT_TOOLS, f"Read(/{folder}/**)", f"Edit(/{folder}/**)",
            *[f"Read(/{path}/**)" for path in read_only],
            "--disallowedTools", *AUDIT_DENY, *[f"Edit(/{path}/**)" for path in read_only]]


def knowledge_mirror() -> Path:
    """A copy of knowledge/ and docs/design/ at a path without spaces. Claude Code refuses file reads
    under any path with a space before a "/" ("suspicious Windows path pattern"), which this repo's
    folder ("engineering excel /") has, and no allow rule overrides that in a headless run, so without
    the copy hunters could not read their heuristic cards. Refreshed before every audit."""
    mirror = ingest.SCSI_HOME / "kb-mirror"
    for name in ("knowledge", "docs/design"):
        source, dest = PROJECT_ROOT / name, mirror / name
        if source.is_dir():
            shutil.rmtree(dest, ignore_errors=True)
            shutil.copytree(source, dest, ignore=shutil.ignore_patterns("*.db", "__pycache__"))
    return mirror


# Knowledge bank -----------------------------------------------------------

def accepted(job: jobs.Job, **extra) -> JSONResponse:
    """202 Accepted for an endpoint that started a background job; Location is where to poll it."""
    return JSONResponse({"job_id": job.id, **extra}, status_code=202, headers={"Location": f"/api/jobs/{job.id}"})


@app.get("/api/health")
def health() -> dict:
    from scsi.targets import onchain

    # heimdall is optional: without it, bytecode-only contracts get selectors and disassembly but no decompilation.
    return {"ok": True, "forge": bool(shutil.which("forge")), "claude": bool(shutil.which("claude")),
            "heimdall": bool(onchain.heimdall_binary())}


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


@app.get("/api/kb/stats")
def kb_stats() -> dict:
    def compute() -> dict:
        conn = connect()
        try:
            return query.stats(conn)
        finally:
            conn.close()
    return _cached("kb-stats", _kb_files(), compute)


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


@app.get("/api/kb/exploits/{uid:path}")
def kb_exploit(uid: str) -> dict:
    conn = connect()
    try:
        exploit = query.show_exploit(conn, uid)
    finally:
        conn.close()
    if exploit is None:
        raise HTTPException(404, "exploit not found")
    return exploit


@app.get("/api/kb/families")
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


@app.post("/api/kb/refresh")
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


@app.get("/api/kb/refresh")
def kb_refresh_status() -> dict:
    from scsi.knowledge.refresh import QUEUE_PATH

    refreshes = [job for job in jobs.list_jobs() if job.kind == "kb-refresh"]
    queue = _json_or(QUEUE_PATH, {})
    return {"last_job": asdict(refreshes[0]) | {"log": refreshes[0].tail()} if refreshes else None,
            "queue": len(queue.get("exploits", [])), "queue_updated_at": queue.get("updated_at")}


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
def create_target(request: TargetRequest) -> JSONResponse:
    job = jobs.start("fetch", request.model_dump(), _fetch_job(request))
    return accepted(job)


MAX_ZIP_BYTES = 2 * 1024**3  # the archive itself; extraction has its own source-size limit (ingest)


@app.post("/api/targets/upload")
def upload_target(file: UploadFile = File(...)) -> JSONResponse:
    if not (file.filename or "").endswith(".zip"):
        raise HTTPException(400, "upload a .zip of the project")
    staging = Path(tempfile.mkdtemp(prefix="scsi-upload-"))
    path = staging / "project.zip"
    written = 0
    with path.open("wb") as out:  # stream to disk instead of holding the whole archive in memory
        while chunk := file.file.read(1 << 20):
            written += len(chunk)
            if written > MAX_ZIP_BYTES:
                out.close()
                shutil.rmtree(staging, ignore_errors=True)
                raise HTTPException(413, f"archive larger than {MAX_ZIP_BYTES // 2**30} GB")
            out.write(chunk)
    name = Path(file.filename).stem

    def work(job: jobs.Job) -> dict:
        try:
            target = ingest.from_upload(path, name)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        job.target_id = target.id
        return {"target_id": target.id, "build_ok": target.build_ok}

    job = jobs.start("upload", {"filename": file.filename}, work)
    return accepted(job)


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
def run_recon(target_id: str) -> JSONResponse:
    target = _target_or_404(target_id)

    def work(job: jobs.Job) -> dict:
        audit_map = recon(target.root)
        audit = _audit_dir(target)
        audit.mkdir(parents=True, exist_ok=True)
        (audit / "audit-map.md").write_text(to_markdown(audit_map))
        (audit / "audit-map.json").write_text(to_json(audit_map))
        job.log(f"{len(audit_map.sources)} files, {audit_map.lines_of_code} LOC, compiled={audit_map.compiled}")
        return {"specialists": [plan.family for plan in audit_map.plan]}

    job = jobs.start("recon", {}, work, target_id=target_id, conflict=_target_busy(target_id))
    return accepted(job)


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


class AuditRequest(BaseModel):
    scope: list[str] = []   # path prefixes for this run (a large codebase is audited in parts)
    focus: str = ""         # one sentence for the orchestrator, e.g. "KVM host hooks and gas metering"


SCOPE_RE = re.compile(r"^\w[\w./-]{0,199}$")  # relative: no leading "/", "-" or "."


def _scope_note(request: AuditRequest | None) -> str:
    if request is None or not (request.scope or request.focus.strip()):
        return ""
    if not all(SCOPE_RE.match(p) and ".." not in p for p in request.scope) or len(request.focus) > 300:
        raise HTTPException(400, "scope entries are relative path prefixes; focus is one short sentence")
    note = "\n\nScope for this run (a part of a larger codebase): "
    note += (", ".join(request.scope) + ". Map, hunt and fuzz only there; read other code only to follow calls."
             if request.scope else "the whole project.")
    return note + (f" Focus: {request.focus.strip()}" if request.focus.strip() else "")


def _previous_scope(target_id: str) -> AuditRequest | None:
    """The scope of this target's last scoped audit: re-running from the UI (no body) continues that part
    of a large codebase instead of widening to the whole project."""
    for job in jobs.list_jobs(target_id):  # newest first
        if job.kind == "audit" and (job.params.get("scope") or job.params.get("focus")):
            return AuditRequest(scope=job.params.get("scope") or [], focus=job.params.get("focus") or "")
    return None


@app.post("/api/targets/{target_id}/audit")
def run_audit(target_id: str, request: AuditRequest | None = None) -> JSONResponse:
    target = _target_or_404(target_id)
    reused = request is None and _previous_scope(target_id) is not None
    request = request if request is not None else _previous_scope(target_id)
    scope_note = _scope_note(request)
    if not shutil.which("claude"):
        raise HTTPException(503, "Claude Code CLI not found; install it and log in to run audits")
    price_funds = settings.load()["auto_price_funds"]

    def work(job: jobs.Job) -> dict:
        started = time.time()
        if reused and request is not None:
            job.log(f"re-run keeps the previous scope: {', '.join(request.scope) or 'whole project'}")
        if price_funds and target.kind == "chain" and target.chain:  # funds at risk, from the contract's holdings
            from scsi.audit import impact
            audit_dir = Path(target.root) / ".scsi-audit"
            audit_dir.mkdir(exist_ok=True)
            held_by = target.origin.split(",")  # a scope target lists every in-scope address
            measured = impact.measure(target.chain, held_by)
            impact.write(audit_dir, measured)
            job.log(f"funds at risk: {impact.usd(measured.total_usd)} held by {', '.join(held_by)}")
        _headless_audit(job, f"/scsi-audit {target.root}{scope_note}", target)
        _require_report(target, started)
        _warn_if_unverified(job, target, started)
        return _audit_summary(target)

    params = request.model_dump() if request is not None else {}
    job = jobs.start("audit", params, work, target_id=target_id, conflict=_target_busy(target_id, audit=True))
    return accepted(job)


def _newer(folder: Path, since: float) -> bool:
    return folder.is_dir() and any(path.stat().st_mtime >= since for path in folder.iterdir())


def _warn_if_unverified(job: jobs.Job, target: ingest.Target, since: float) -> None:
    """A run on a project that builds should have fuzzed and tried PoCs; say so loudly when it did neither.
    Only files written by this run count: an earlier run's PoCs must not hide a text-only re-run."""
    audit_dir = _audit_dir(target)
    tried = any(_newer(audit_dir / name, since) for name in ("pocs", "fuzz"))
    # A resumed run whose hunting finished in an earlier session only rewrites the report: its PoCs are older.
    resumed = (audit_dir / "merged.json").exists() and (audit_dir / "merged.json").stat().st_mtime < since
    tried = tried or (resumed and any((audit_dir / name).is_dir() and any((audit_dir / name).iterdir())
                                      for name in ("pocs", "fuzz")))
    if target.build_ok and not tried:
        job.log("WARNING: the report is TEXT-ONLY: the project builds, but this run produced no fuzz results and no "
                "PoC attempts, so nothing could be Confirmed. Check context.md for the reason, fix it and re-run.")


def _require_report(target: ingest.Target, since: float) -> None:
    """A headless run can exit cleanly without finishing; only a report written by THIS run counts as done
    (a re-run that stops early would otherwise show the previous run's report as its result)."""
    report = _audit_dir(target) / "report.md"
    if not report.exists() or report.stat().st_mtime < since:
        raise RuntimeError("The auditor stopped before writing the report. Artifacts written so far stay in the audit "
                           "folder; run the audit again to continue.")


def _headless_audit(job: jobs.Job, prompt: str, target: ingest.Target) -> None:
    """Run the /scsi-audit skill in headless Claude Code, streaming a summary into the job log.
    The agents' forge, cast, anvil, echidna, halmos, slither, cargo, go, ... resolve to sandboxed
    wrappers (scsi.sandbox) that may only write inside the target's folder."""
    from scsi import sandbox

    target_folder = Path(target.root).resolve()
    while target_folder.parent != ingest.TARGETS_ROOT.resolve() and target_folder.parent != target_folder:
        target_folder = target_folder.parent  # the whole target folder (source, audit, workspace)
    mirror = knowledge_mirror()
    prompt += (f"\n\nPaths for this run: KNOWLEDGE={mirror}/knowledge and DOCS={mirror}/docs (read-only copies; "
               "read heuristic cards and specs there, not under the repo path). Run the CLI as `scsi ...`.")
    command = ["claude", "-p", prompt, "--permission-mode", "acceptEdits",
               *audit_permissions(target_folder, mirror, dependency_sources()),
               "--output-format", "stream-json", "--verbose"]
    job.log("$ claude -p " + prompt.splitlines()[0])
    # Print mode otherwise stops background subagents (hunters, the fuzzer) 10 minutes after the
    # orchestrator's last turn, which ends the audit before the report.
    env = os.environ | {"CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS": "0"}
    shims = sandbox.shim_dir([target_folder], root=ingest.SCSI_HOME / "sandbox" / job.id)
    # `scsi` on PATH at a path without spaces: agents' Bash rules match `scsi ...`, not the quoted repo path.
    (shims / "scsi").unlink(missing_ok=True)
    (shims / "scsi").symlink_to(PROJECT_ROOT / ".venv" / "bin" / "scsi")
    env["PATH"] = f"{shims}{os.pathsep}{env.get('PATH', '')}"
    job.log("sandbox: " + ("tools run in macOS Seatbelt, writes limited to the target folder"
                           if sandbox.available() else "unavailable, tools run unsandboxed"))
    # Own process group, so cancelling reaches the subagents and sandboxed tools it starts.
    process = subprocess.Popen(command, cwd=PROJECT_ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, env=env, start_new_session=True)
    jobs.register_process(job.id, process)
    assert process.stdout is not None
    limit = None
    try:
        for line in process.stdout:
            try:
                summary = _summarize_stream_line(line)
            except Exception:  # an unexpected event shape must not end the audit
                summary = ""
            if summary:
                job.log(summary)
            if '"type":"result"' in line and LIMIT_RE.search(line):
                limit = _limit_message(line)
        code = process.wait()
    finally:
        jobs.stop_process(process, grace=5)  # no-op when it already exited
    shutil.rmtree(ingest.SCSI_HOME / "sandbox" / job.id, ignore_errors=True)
    _refresh_report(job, target)
    if code != 0:
        if limit:
            raise RuntimeError(limit)
        raise RuntimeError(f"claude exited with {code}")


def _refresh_report(job: jobs.Job, target: ingest.Target) -> None:
    """PoC writers and late skeptics can finish after report.md was written (or the run can stop
    between them): rebuild an existing report when any verdict or PoC result is newer than it."""
    audit_dir = _audit_dir(target)
    report = audit_dir / "report.md"
    if not report.exists():
        return
    written = report.stat().st_mtime
    results = [*audit_dir.glob("pocs/*.json"), *audit_dir.glob("verdicts/*.json"), *audit_dir.glob("hypotheses/*.json")]
    if not any(path.stat().st_mtime > written for path in results):
        return
    from scsi.audit.report import full_report

    try:
        text, _, merged, _ = full_report(audit_dir, Path(target.root).name)
    except Exception as exc:  # keep the agents' report rather than fail the job over a rebuild
        job.log(f"report not refreshed: {exc}")
        return
    report.write_text(text, encoding="utf-8")
    job.log(f"report refreshed with results that finished after it ({len(merged)} findings)")


# Claude's wording varies: "session limit", "usage limit", "You've hit your 5-hour limit · resets 11:10am".
LIMIT_RE = re.compile(r"session limit|usage limit|hit your [\w-]+ limit|limit\W+resets", re.IGNORECASE)


def _limit_message(line: str) -> str:
    match = re.search(r"resets ([^\"\\]+?)(?:\\n|\"|$)", line)
    when = f" (resets {match.group(1).strip()})" if match else ""
    return (f"Claude usage limit reached{when}. Artifacts written so far stay in the audit folder; "
            "run the audit again after the reset.")


class ReauditRequest(BaseModel):
    ref: str = ""   # branch, tag or commit to move to; empty = latest commit of the default branch


@app.post("/api/targets/{target_id}/reaudit")
def reaudit(target_id: str, request: ReauditRequest) -> JSONResponse:
    """Re-audit a GitHub target at a newer commit: keep the previous audit (copied to
    `.scsi-audit-<old commit>`), move the checkout, rebuild, and run the skill's re-audit
    mode, which scopes hunters to the changed functions and reviews earlier fixes."""
    target = _target_or_404(target_id)
    if target.kind != "github":
        raise HTTPException(400, "re-audit needs a GitHub target (fetch the new version as a new target otherwise)")
    if not (_audit_dir(target) / "audit-map.json").exists():
        raise HTTPException(400, "no earlier audit to compare with: run recon and an audit first")
    ref = request.ref.strip()
    if ref and not ingest.REF_RE.match(ref):
        raise HTTPException(400, "invalid ref")
    if not shutil.which("claude"):
        raise HTTPException(503, "Claude Code CLI not found; install it and log in to run audits")

    def work(job: jobs.Job) -> dict:
        started = time.time()
        root = Path(target.root)
        old = target.commit or ingest.git_head(root)
        if not old:
            raise RuntimeError("could not read the audited commit of this checkout; fetch the new version as a new target")
        new = ingest.move_checkout(root, ref)
        if new == old:
            raise RuntimeError(f"already at {old[:12]}: nothing changed to re-audit")
        keep = root / f".scsi-audit-{old[:12]}"
        if not keep.exists():
            shutil.copytree(_audit_dir(target), keep, ignore=shutil.ignore_patterns("workspace"))
        job.log(f"previous audit kept in {keep.name}; {old[:12]} -> {new[:12]}")
        target.commit, target.ref = new, ref or target.ref
        ingest.prepare(target)
        job.log(f"build {'ok' if target.build_ok else 'FAILED'}")
        _headless_audit(job, f"/scsi-audit {target.root}\n\nRe-audit mode: the previous audit covered commit {old}; "
                             f"the project is now at {new}. The previous audit folder is kept at {keep}. "
                             "Follow the skill's re-audit mode, including the fix review of every earlier finding.",
                       target)
        _require_report(target, started)
        _warn_if_unverified(job, target, started)
        return {"base": old, "head": new} | _audit_summary(target)

    job = jobs.start("audit", {"reaudit": True, "ref": ref}, work, target_id=target_id,
                     conflict=_target_busy(target_id, audit=True))
    return accepted(job)


def _summarize_stream_line(line: str) -> str:
    """Keep the job log readable: one short line per meaningful stream-json event, "" to skip one."""
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        return line.rstrip()[:500]
    kind = event.get("type", "?")
    if kind == "assistant":
        parts = event.get("message", {}).get("content", [])
        text = " ".join(p.get("text", "") for p in parts if p.get("type") == "text").strip()
        tools = []
        for part in parts:
            if part.get("type") != "tool_use":
                continue
            args = part.get("input") or {}
            detail = args.get("description") or args.get("command") or args.get("file_path") or ""
            tools.append(f"{part.get('name', '')}: {str(detail)[:120]}" if detail else part.get("name", ""))
        if not text and not tools:
            return ""
        return (f"[assistant] {text[:300]}" if text else "") + (("\n" if text else "") + "\n".join(f"  -> {t}" for t in tools) if tools else "")
    if kind == "user":
        errors = [str(p.get("content"))[:200] for p in event.get("message", {}).get("content", [])
                  if isinstance(p, dict) and p.get("type") == "tool_result" and p.get("is_error")]
        return "\n".join(f"  !! {e}" for e in errors)
    if kind == "rate_limit_event":
        info = event.get("rate_limit_info", {})
        return "" if info.get("status") == "allowed" else f"[rate limit] {info.get('status')} until {info.get('resetsAt')}"
    if kind == "result":
        return f"[result] {str(event.get('result', ''))[:500]}"
    return ""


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


# Runs: targets + held-out evaluation runs, with artifact-derived progress -----

def _run_or_404(run_id: str) -> runs.Run:
    run = runs.get_run(run_id)
    if run is None:
        raise HTTPException(404, "run not found")
    return run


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


@app.get("/api/runs")
def list_runs() -> list[dict]:
    return [_run_summary(run) for run in runs.list_runs()]


@app.get("/api/runs/{run_id}")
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


@app.get("/api/runs/{run_id}/events")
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


@app.get("/api/runs/{run_id}/findings")
def run_findings(run_id: str) -> list[dict]:
    return runs.findings(_run_or_404(run_id))


class TriageRequest(BaseModel):
    status: str
    note: str = ""


@app.post("/api/runs/{run_id}/findings/{finding_id}/triage")
def triage_finding(run_id: str, finding_id: str, request: TriageRequest) -> dict:
    run = _run_or_404(run_id)
    if finding_id not in {row["id"] for row in runs.findings(run)}:
        raise HTTPException(404, "finding not found")
    try:
        return runs.set_triage(run, finding_id, request.status, request.note.strip()[:2000])
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None


@app.get("/api/runs/{run_id}/assurance")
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


def _json_or(path: Path, default):
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return default


class VerifyRequest(BaseModel):
    tools: list[str] = ["halmos", "echidna"]
    timeout: int = 1800


@app.post("/api/runs/{run_id}/verify")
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


@app.post("/api/runs/{run_id}/impact")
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


@app.get("/api/estimate")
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


@app.get("/api/runs/{run_id}/source")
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


@app.get("/api/findings")
def all_findings() -> list[dict]:
    return [row for run in runs.list_runs() for row in runs.findings(run)]


@app.get("/api/runs/{run_id}/report.md", response_class=PlainTextResponse)
def run_report_markdown(run_id: str) -> str:
    run = _run_or_404(run_id)
    if not (run.audit_dir / "hypotheses").exists():
        raise HTTPException(404, "no findings yet")
    from scsi.audit.report import full_report

    return full_report(run.audit_dir, run.label)[0]


@app.get("/api/runs/{run_id}/report.pdf")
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


@app.get("/api/runs/{run_id}/report.json")
def run_report_json(run_id: str) -> dict:
    run = _run_or_404(run_id)
    from scsi.audit.report import provenance

    return {"run": runs.as_dict(run), "pipeline": runs.pipeline(run), "findings": runs.findings(run),
            "provenance": provenance(run.audit_dir)}


@app.post("/api/jobs/{job_id}/cancel")
def cancel_job(job_id: str) -> dict:
    if jobs.load(job_id) is None:
        raise HTTPException(404, "job not found")
    if not jobs.cancel(job_id):
        raise HTTPException(409, "job is not running a cancellable process")
    return {"cancelled": True}


TOOL_VERSIONS_TTL = 600  # seconds; installed tool versions rarely change


def _version(command: list[str]) -> str | None:
    if not shutil.which(command[0]):
        return None
    try:
        out = subprocess.run(command, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (out.stdout or out.stderr).strip()
    return text.splitlines()[0] if text else None


def _tool_versions() -> dict:
    import time

    hit = _CACHE.get("tools")
    if hit and time.time() - hit[0][0] < TOOL_VERSIONS_TTL:
        return hit[1]  # type: ignore[return-value]
    from scsi.audit.verify import _tool

    def local(name: str) -> str | None:  # project venv first, then PATH
        binary = _tool(name)
        return _version([binary, "--version"]) if binary else None

    from scsi.targets import onchain

    heimdall = onchain.heimdall_binary()
    tools = {"forge": _version(["forge", "--version"]), "claude": _version(["claude", "--version"]),
             "halmos": local("halmos"), "echidna": local("echidna"),
             "heimdall": _version([heimdall, "--version"]) if heimdall else None}
    _CACHE["tools"] = ((time.time(),), tools)
    return tools


def _card_summary() -> dict:
    def compute() -> dict:
        cards = [heuristics.validate(family) for family in heuristics.available()]
        return {"families": len(cards), "variants": sum(c.variants for c in cards),
                "with_errors": [c.family for c in cards if c.errors]}
    return _cached("cards", sorted(heuristics.HEURISTICS_DIR.glob("*.yaml")), compute)


@app.get("/api/system")
def system() -> dict:
    stats = kb_stats()
    all_jobs = jobs.list_jobs()
    return {
        "tools": _tool_versions(),
        "knowledge_bank": {k: stats[k] for k in ("findings", "duplicates", "exploits", "exploits_with_poc",
                                                 "checklist", "documents")},
        "cards": _card_summary(),
        "jobs": {status: sum(job.status == status for job in all_jobs)
                 for status in ("queued", "running", "done", "failed", "cancelled", "interrupted")},
        "privacy": "Audits run through Claude Code: source files the agents read are sent to Anthropic's API "
                   "under your Claude account. The knowledge bank, builds, fuzzing and PoCs run locally.",
    }


class SettingsUpdate(BaseModel):
    model_config = {"extra": "allow"}


@app.get("/api/settings")
def get_settings() -> dict:
    """Editable settings plus a read-only view of the environment. Secrets: presence only."""
    from scsi import sandbox
    from scsi.audit import impact, native
    from scsi.audit.verify import _tool as _verify_tool
    from scsi.config import kb_path

    def present(name: str) -> bool:
        return bool(os.environ.get(name))

    tools = _tool_versions() | {
        "slither": _version([binary, "--version"]) if (binary := _verify_tool("slither")) else None,
        "aderyn": _version(["aderyn", "--version"]), "cargo": _version(["cargo", "--version"]),
        "go": _version(["go", "version"])}
    return {
        "settings": settings.load(),
        "defaults": settings.DEFAULTS,
        "limits": settings.LIMITS,
        "storage": {"settings": str(settings.path()), "targets": str(ingest.TARGETS_ROOT),
                    "legacy_targets": str(ingest.LEGACY_TARGETS_ROOT), "jobs": str(jobs.JOBS_ROOT),
                    "knowledge_bank": str(kb_path()), "monitor": str(monitor.MONITOR_ROOT)},
        "integrations": {
            "ETHERSCAN_API_KEY": {"set": present("ETHERSCAN_API_KEY"), "use": "verified source when Sourcify has none"},
            "GITHUB_TOKEN": {"set": present("GITHUB_TOKEN") or present("GH_TOKEN"), "use": "higher GitHub rate limits for knowledge-bank sync"},
            "SOLODIT_API_KEY": {"set": present("SOLODIT_API_KEY"), "use": "Solodit findings in the knowledge bank"},
            "SCSI_MONITOR_WEBHOOK": {"set": present("SCSI_MONITOR_WEBHOOK"), "use": "monitor alerts posted to a webhook"},
            "SCSI_CHROME": {"set": present("SCSI_CHROME"), "use": "browser used for PDF reports (auto-detected otherwise)"},
        },
        "chains": [{"name": chain, "rpc_override": present(f"SCSI_RPC_{chain.upper().replace('-', '_')}"),
                    "funds_at_risk": chain in impact.ASSETS} for chain in sorted(ingest.PUBLIC_RPC)],
        "ecosystems": [{"name": "evm", "test_command": "forge test"}]
                      + [{"name": name, "test_command": command} for name, _, _, command in native.ECOSYSTEMS],
        "tools": tools,
        "sandbox": sandbox.status(),
        "execution": {"tools": AUDIT_TOOLS, "denied": AUDIT_DENY, "permission_mode": "acceptEdits", "waits_for_background_agents": True,
                      "max_upload_mb": ingest.MAX_UPLOAD_BYTES // (1024 * 1024)},
    }


@app.put("/api/settings")
def put_settings(update: SettingsUpdate) -> dict:
    try:
        return {"settings": settings.update(update.model_dump())}
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None


# Bug-bounty programs and submissions ---------------------------------------

class Payload(BaseModel):
    model_config = {"extra": "allow"}


def _program_or_404(program_id: str) -> bounty.Program:
    try:
        return bounty.load(program_id)
    except (FileNotFoundError, json.JSONDecodeError):
        raise HTTPException(404, "program not found") from None


def _bad_request(exc: Exception):
    raise HTTPException(400, str(exc)) from None


def _program_view(program: bounty.Program) -> dict:
    data = asdict(program)
    counts: dict[str, int] = {}
    for submission in program.submissions:
        counts[submission.status] = counts.get(submission.status, 0) + 1
    data["submission_counts"] = counts
    return data


@app.get("/api/programs")
def list_programs() -> list[dict]:
    return [_program_view(p) for p in bounty.list_programs()]


@app.post("/api/programs")
def create_program(payload: Payload) -> dict:
    try:
        return _program_view(bounty.create_program(payload.model_dump()))
    except bounty.BountyError as exc:
        _bad_request(exc)


@app.get("/api/programs/{program_id}")
def get_program(program_id: str) -> dict:
    program = _program_or_404(program_id)
    data = _program_view(program)
    runs_by_id = {run.id: run for run in runs.list_runs()}
    for asset in data["assets"]:
        asset["run_details"] = [_run_summary(runs_by_id[r]) for r in asset["runs"] if r in runs_by_id]
    return data


@app.patch("/api/programs/{program_id}")
def update_program(program_id: str, payload: Payload) -> dict:
    try:
        return _program_view(bounty.update_program(_program_or_404(program_id), payload.model_dump()))
    except bounty.BountyError as exc:
        _bad_request(exc)


@app.delete("/api/programs/{program_id}")
def delete_program(program_id: str) -> dict:
    _program_or_404(program_id)
    bounty.delete_program(program_id)
    return {"deleted": program_id}


@app.post("/api/programs/{program_id}/assets")
def add_program_asset(program_id: str, payload: Payload) -> dict:
    try:
        return asdict(bounty.add_asset(_program_or_404(program_id), payload.model_dump()))
    except bounty.BountyError as exc:
        _bad_request(exc)


@app.delete("/api/programs/{program_id}/assets/{asset_id}")
def remove_program_asset(program_id: str, asset_id: str) -> dict:
    try:
        bounty.remove_asset(_program_or_404(program_id), asset_id)
    except KeyError:
        raise HTTPException(404, "asset not found") from None
    return {"removed": asset_id}


class ScopeText(BaseModel):
    text: str
    filename: str = ""
    chain: str | None = None


@app.post("/api/programs/{program_id}/scope/parse")
def parse_program_scope(program_id: str, request: ScopeText) -> dict:
    """Pasted program-page text or a JSON/CSV file's contents -> a scope proposal to review. Saves nothing."""
    from scsi import scope_import

    program = _program_or_404(program_id)
    try:
        proposal = scope_import.parse(request.text, request.filename, request.chain)
    except ValueError as exc:
        _bad_request(exc)
    existing = {(a.kind, a.value.lower(), a.chain) for a in program.assets}
    for asset in proposal["assets"]:
        if (asset["kind"], asset["value"].lower(), asset.get("chain")) in existing:
            asset["include"], asset["problem"] = False, "already in scope"
    proposal["rewards_text"] = scope_import.rewards_text(proposal["rewards"])
    return proposal


@app.post("/api/programs/{program_id}/scope/import")
def import_program_scope(program_id: str, payload: Payload) -> dict:
    """Save the reviewed proposal into the program."""
    program = _program_or_404(program_id)
    try:
        changes = bounty.apply_scope(program, payload.model_dump())
    except bounty.BountyError as exc:
        _bad_request(exc)
    return {"changes": changes, "program": _program_view(program)}


class ScopeTargetRequest(BaseModel):
    asset_ids: list[str] | None = None   # default: every address asset on `chain`
    chain: str | None = None             # default: the chain most of the program's addresses are on
    follow_proxy: bool = True


def scope_context(program: bounty.Program) -> str:
    """The program's rules, written into the scope target's README for the auditor."""
    lines = [f"Program: {program.name} ({platforms.profile(program.platform).name})" + (f", {program.url}" if program.url else "")]
    if program.primacy:
        lines.append(f"Primacy of {program.primacy}: " + ("in-scope impacts on out-of-scope assets count."
                                                          if program.primacy == "impact" else "only the listed assets count."))
    if program.poc_required is not None:
        lines.append("A runnable PoC is " + ("required." if program.poc_required else "not required."))
    if program.impacts:
        lines += ["", "In-scope impacts (report only these):", *[f"- {i.get('severity') or '?'}: {i['impact']}" for i in program.impacts]]
    if program.rewards:
        lines += ["", "Rewards:", program.rewards]
    if program.out_of_scope:
        lines += ["", "Out of scope (skeptics reject findings that need any of these):", *[f"- {r}" for r in program.out_of_scope]]
    return "\n".join(lines)


@app.post("/api/programs/{program_id}/scope-target")
def program_scope_target(program_id: str, request: ScopeTargetRequest) -> JSONResponse:
    """Fetch several in-scope addresses as ONE target with a shared fork harness, and link the run to each asset."""
    program = _program_or_404(program_id)
    if program.status != "active":
        raise HTTPException(400, f"the program is {program.status}")
    addresses = [a for a in program.assets if a.kind == "address"]
    if request.asset_ids is not None:
        addresses = [a for a in addresses if a.id in set(request.asset_ids)]
    chains = [a.chain for a in addresses if a.chain]
    chain = request.chain or (max(set(chains), key=chains.count) if chains else None)
    selected = [a for a in addresses if a.chain == chain]
    if not selected:
        raise HTTPException(400, "no in-scope contract addresses on that chain")
    skipped = [a.value for a in addresses if a.chain != chain]
    contracts = [(a.value, a.notes.split(" - ")[0].strip()) for a in selected]
    context = scope_context(program)

    def work(job: jobs.Job) -> dict:
        job.log(f"fetching {len(contracts)} contracts of {program.name} on {chain} as one target")
        if skipped:
            job.log(f"not included (other chains; audit them as a separate target): {', '.join(skipped)}")
        target = ingest.from_scope(contracts, chain, name=program.name, follow_proxy=request.follow_proxy,
                                   context=context)
        job.target_id = target.id
        for note in target.notes:
            job.log(note)
        current = bounty.load(program.id)  # re-read: the program may have changed while the contracts were fetched
        for asset in selected:
            try:
                bounty.link_run(current, asset.id, target.id)
            except KeyError:
                job.log(f"asset {asset.value} was removed from the program meanwhile; not linked")
        job.log(f"build {'ok' if target.build_ok else 'FAILED'}")
        return {"target_id": target.id, "build_ok": target.build_ok, "contracts": len(contracts), "chain": chain}

    job = jobs.start("fetch", {"program": program.id, "chain": chain, "contracts": [c[0] for c in contracts]}, work)
    return accepted(job, chain=chain, contracts=len(contracts), skipped=skipped)


class LinkRequest(BaseModel):
    run_id: str


@app.post("/api/programs/{program_id}/assets/{asset_id}/runs")
def link_program_run(program_id: str, asset_id: str, request: LinkRequest) -> dict:
    _run_or_404(request.run_id)
    try:
        return asdict(bounty.link_run(_program_or_404(program_id), asset_id, request.run_id))
    except KeyError:
        raise HTTPException(404, "asset not found") from None


class DraftRequest(BaseModel):
    run_id: str
    finding_id: str


@app.post("/api/programs/{program_id}/submissions")
def draft_submission(program_id: str, request: DraftRequest) -> dict:
    program = _program_or_404(program_id)
    finding = next((row for row in runs.findings(_run_or_404(request.run_id)) if row["id"] == request.finding_id), None)
    if finding is None:
        raise HTTPException(404, "finding not found")
    try:
        submission, warnings = bounty.draft_submission(program, finding)
    except bounty.BountyError as exc:
        _bad_request(exc)
    return asdict(submission) | {"warnings": warnings}


@app.patch("/api/programs/{program_id}/submissions/{submission_id}")
def update_submission(program_id: str, submission_id: str, payload: Payload) -> dict:
    try:
        return asdict(bounty.update_submission(_program_or_404(program_id), submission_id, payload.model_dump()))
    except KeyError:
        raise HTTPException(404, "submission not found") from None
    except bounty.BountyError as exc:
        _bad_request(exc)


@app.get("/api/programs/{program_id}/submissions/{submission_id}/report.md", response_class=PlainTextResponse)
def submission_markdown(program_id: str, submission_id: str) -> str:
    program, submission = _submission_or_404(program_id, submission_id)
    return bounty.render_submission(program, submission, _poc_source(submission))


def _submission_or_404(program_id: str, submission_id: str) -> tuple[bounty.Program, bounty.Submission]:
    program = _program_or_404(program_id)
    submission = next((s for s in program.submissions if s.id == submission_id), None)
    if submission is None:
        raise HTTPException(404, "submission not found")
    return program, submission


def _poc_source(submission: bounty.Submission) -> str | None:
    """The PoC test the audit kept for this finding (pocs/<id>.t.sol), to paste into the report."""
    run = runs.get_run(submission.run_id)
    if run is None:
        return None
    path = run.audit_dir / "pocs" / f"{submission.finding_id}.t.sol"
    if not re.fullmatch(r"[\w.-]+", submission.finding_id) or not path.is_file():
        return None
    return path.read_text(encoding="utf-8", errors="replace")


@app.get("/api/programs/{program_id}/submissions/{submission_id}/check")
def submission_check(program_id: str, submission_id: str) -> dict:
    """What the platform requires and what still blocks this submission."""
    program, submission = _submission_or_404(program_id, submission_id)
    profile = platforms.profile(program.platform)
    return {"blockers": bounty.readiness(program, submission), "platform": profile.name,
            "min_severity": profile.min_severity, "poc_required": profile.poc_required, "scale": profile.scale,
            "rules": profile.rules, "source": profile.source,
            "impacts": platforms.IMMUNEFI_IMPACTS if program.platform == "immunefi" else {}}


@app.get("/api/submissions")
def find_submissions(run_id: str | None = None, finding_id: str | None = None) -> list[dict]:
    """Submissions across programs, optionally for one finding (the finding page shows where it went)."""
    rows = []
    for program in bounty.list_programs():
        for submission in program.submissions:
            if (run_id is None or submission.run_id == run_id) and (finding_id is None or submission.finding_id == finding_id):
                rows.append(asdict(submission) | {"program_id": program.id, "program_name": program.name})
    return rows


# Live monitoring of deployed contracts -------------------------------------

class WatchRequest(BaseModel):
    address: str
    chain: str = "mainnet"
    label: str = ""


def _monitor_view() -> dict:
    mon = monitor.Monitor()
    state = mon.state()
    return {"chains": sorted(monitor.PUBLIC_RPC),
            "watchlist": [asdict(w) | {"key": w.key, "state": asdict(state[w.key]) if w.key in state else None}
                          for w in mon.watchlist()],
            "alerts": mon.alerts(100)}


@app.get("/api/monitor")
def get_monitor() -> dict:
    return _monitor_view()


@app.post("/api/monitor")
def add_watch(request: WatchRequest) -> dict:
    try:
        watch = monitor.Monitor().add(request.chain, request.address.strip(), request.label)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    return asdict(watch) | {"key": watch.key}


@app.delete("/api/monitor/{key}")
def remove_watch(key: str) -> dict:
    if not monitor.Monitor().remove(key):
        raise HTTPException(404, "not on the watchlist")
    return {"removed": key}


@app.post("/api/monitor/check")
def check_monitor() -> JSONResponse:
    """Check every watched contract now (a background job: RPC calls can be slow)."""
    def work(job: jobs.Job) -> dict:
        alerts = monitor.Monitor().check(stop=lambda: jobs.cancelled(job.id))
        for item in alerts:
            job.log(f"{item.severity} {item.watch}: {item.message}")
        return {"alerts": len(alerts)}
    return accepted(jobs.start("monitor", {}, work, cancellable=True))


@app.get("/api/jobs/{job_id}")
def get_job(job_id: str) -> dict:
    job = jobs.load(job_id)
    if job is None:
        raise HTTPException(404, "job not found")
    return asdict(job) | {"log": job.tail()}
