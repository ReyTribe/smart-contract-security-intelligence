"""Targets (fetch from GitHub / chain / zip), recon, audits and re-audits run by headless Claude Code."""

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from dataclasses import asdict
from pathlib import Path

from fastapi import APIRouter, File, HTTPException, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from scsi.audit import research
from scsi.audit.hypotheses import build_report
from scsi.audit.recon import recon, to_json, to_markdown
from scsi.config import PROJECT_ROOT
from scsi.targets import ingest
from scsi.web import jobs, settings
from scsi.web.routes.common import accepted, _target_or_404, _audit_dir, _target_busy

router = APIRouter()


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
# and sealed evaluation answers are never readable. Absolute paths: since Claude Code 2.1.329 a `./**`
# rule denies writes everywhere, the target folder included, which stopped audits after recon.
_REPO = PROJECT_ROOT.resolve()
AUDIT_DENY = [f"Edit(/{_REPO}/**)", f"Read(/{_REPO}/data/eval/*/grading/**)","Read(~/.ssh/**)", "Read(~/.aws/**)",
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


def audit_permissions(target_folder: Path, knowledge: Path | None = None, extra_read: list[Path] | None = None,
                      web: bool = False) -> list[str]:
    """Per-job CLI flags: the target folder is the only place agents may write; `knowledge` (the mirror)
    and `extra_read` (dependency sources) are readable but not writable. `web` (scsi.audit.research) lets
    the researcher search, minus the blocked sites; without it web tools are denied outright, so a
    held-out contest's run cannot look up its own published results."""
    folder = str(target_folder.resolve())
    read_only = ([] if knowledge is None else [str(knowledge.resolve())]) + [str(p.resolve()) for p in extra_read or []]
    web_tools = ["WebSearch", "WebFetch"]
    return ["--add-dir", folder, *[x for path in read_only for x in ("--add-dir", path)],
            "--allowedTools", *AUDIT_TOOLS, *(web_tools if web else []), f"Read(/{folder}/**)", f"Edit(/{folder}/**)",
            *[f"Read(/{path}/**)" for path in read_only],
            "--disallowedTools", *AUDIT_DENY, *(research.deny_rules() if web else web_tools),
            *[f"Edit(/{path}/**)" for path in read_only]]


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


# Targets ------------------------------------------------------------------

class TargetRequest(BaseModel):
    source: str
    ref: str | None = None
    chain: str = "mainnet"
    follow_proxy: bool = True


class ReplayRequest(BaseModel):
    uid: str                    # a DeFiHackLabs exploit, e.g. defihacklabs:20260905:DHC
    addresses: list[str] = []   # contracts to audit; default: every project contract the PoC header names


@router.post("/api/replays")
def create_replay(request: ReplayRequest) -> JSONResponse:
    """Fetch a hacked contract for an exploit-replay audit (scsi.audit.replay); run the audit on the target next."""
    from scsi.audit import replay as replays

    try:
        found = replays.incident(request.uid)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc
    labels = {v["address"].lower(): v["label"] for v in found["victims"]}
    addresses = request.addresses or [v["address"] for v in found["victims"]][:6]
    if not addresses or not all(ingest.ADDRESS_RE.match(a) for a in addresses) or not found["chain"]:
        raise HTTPException(400, "no victim addresses or chain in the PoC header: pass `addresses`")

    def work(job: jobs.Job) -> dict:
        job.log(f"replay {found['uid']} ({found['date']}): fetching {', '.join(addresses)} on {found['chain']}")
        target = (ingest.from_chain(addresses[0], found["chain"], follow_proxy=True) if len(addresses) == 1 else
                  ingest.from_scope([(a, labels.get(a.lower(), "contract")) for a in addresses], found["chain"],
                                    name=found["name"]))
        job.target_id = target.id
        for note in target.notes:
            job.log(note)
        folder = Path(target.root).resolve()
        while folder.parent != ingest.TARGETS_ROOT.resolve() and folder.parent != folder:
            folder = folder.parent
        (folder / "replay.json").write_text(json.dumps({**found, "addresses": addresses, "judgment": None}, indent=1))
        return {"target_id": target.id, "replay": found["uid"]}

    return accepted(jobs.start("fetch", {"replay": found["uid"], "addresses": addresses}, work))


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


@router.post("/api/targets")
def create_target(request: TargetRequest) -> JSONResponse:
    job = jobs.start("fetch", request.model_dump(), _fetch_job(request))
    return accepted(job)


MAX_ZIP_BYTES = 2 * 1024**3  # the archive itself; extraction has its own source-size limit (ingest)


@router.post("/api/targets/upload")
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


@router.get("/api/targets")
def list_targets() -> list[dict]:
    return [asdict(target) | {"audit": _audit_summary(target)} for target in ingest.list_targets()]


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


@router.get("/api/targets/{target_id}")
def get_target(target_id: str) -> dict:
    target = _target_or_404(target_id)
    audit = _audit_dir(target)
    data = asdict(target) | {"audit": _audit_summary(target), "jobs": [asdict(j) for j in jobs.list_jobs(target_id)]}
    if (audit / "audit-map.json").exists():
        data["audit_map"] = json.loads((audit / "audit-map.json").read_text())
    return data


@router.post("/api/targets/{target_id}/recon")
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


@router.post("/api/targets/{target_id}/audit")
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
        _learn_from_audit(job)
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


def _learn_from_audit(job: jobs.Job) -> None:
    """Feed the finished audit's confirmed and skeptic-accepted findings into the knowledge bank (the own-audits
    source), so later audits and hunters learn from them. Runs in the server, not the sandboxed auditor, which may
    only write inside the target folder. Never fails the audit: a problem here is logged and skipped."""
    try:
        from scsi.knowledge.store import connect
        from scsi.knowledge.sync import sync

        conn = connect()
        try:
            stats = sync(conn, ["own-audits"])[0]
        finally:
            conn.close()
        job.log(f"knowledge bank: {stats.findings} new or changed own findings indexed from {stats.parsed} updated audits"
                + (f" ({len(stats.failed)} failed: {'; '.join(stats.failed[:3])})" if stats.failed else ""))
    except Exception as exc:  # learning is a bonus, the report is the job
        job.log(f"knowledge bank update skipped: {exc}")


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
    from scsi.audit import replay as replays

    replay = replays.find(Path(target.root))
    if replay:  # blind to the hack: cards scrubbed of it and everything later; kb cut off at its date
        mirror = ingest.SCSI_HOME / "kb-mirror-replays" / target.id
        stats = replays.build_mirror(mirror, replay["date"])
        job.log(f"exploit replay of {replay['uid']}: knowledge before {replay['date']} only ({stats})")
        prompt += ("\n\nThis is an exploit-replay evaluation of a deployed contract: audit it as an unknown "
                   "target; never use web tools.")
    else:
        mirror = knowledge_mirror()
    prompt += (f"\n\nPaths for this run: KNOWLEDGE={mirror}/knowledge and DOCS={mirror}/docs (read-only copies; "
               "read heuristic cards and specs there, not under the repo path). Run the CLI as `scsi ...`.")
    web = research.status(Path(target.root), settings.load()["web_research"])
    job.log(f"web research: {'on' if web.allowed else 'off'} ({web.reason})")
    command = ["claude", "-p", prompt, "--permission-mode", "acceptEdits",
               *audit_permissions(target_folder, mirror, dependency_sources(), web=web.allowed),
               "--output-format", "stream-json", "--verbose"]
    job.log("$ claude -p " + prompt.splitlines()[0])
    # Print mode otherwise stops background subagents (hunters, the fuzzer) 10 minutes after the
    # orchestrator's last turn, which ends the audit before the report.
    env = os.environ | {"CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS": "0"}
    if replay:
        env["SCSI_KB_BEFORE"] = replay["date"]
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
    limit = network = None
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
            elif '"type":"result"' in line and NETWORK_RE.search(line):
                network = NETWORK_RE.search(line).group(0)
        code = process.wait()
    finally:
        jobs.stop_process(process, grace=5)  # no-op when it already exited
    shutil.rmtree(ingest.SCSI_HOME / "sandbox" / job.id, ignore_errors=True)
    _refresh_report(job, target)
    if code != 0:
        if limit:
            raise jobs.Paused(limit, reset_time(limit))
        if network:  # the connection to Claude dropped: temporary, so retry soon instead of failing the audit
            retry = datetime.now(timezone.utc) + NETWORK_RETRY - RESUME_GRACE
            raise jobs.Paused(f"Connection to Claude failed ({network}). Artifacts stay in the audit folder; "
                              "it resumes automatically.", retry.isoformat())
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
NETWORK_RE = re.compile(r"ECONNREFUSED|ENOTFOUND|ECONNRESET|ETIMEDOUT|Can't reach the API server|Connection refused|"
                        r"overloaded_error|Overloaded")
NETWORK_RETRY = timedelta(minutes=10)
LIMIT_RE = re.compile(r"session limit|usage limit|hit your [\w-]+ limit|limit\W+resets", re.IGNORECASE)


def reset_time(message: str, now: datetime | None = None) -> str | None:
    """"... resets 8:50pm (Africa/Lagos) ..." -> the next such moment, as ISO UTC (None if unparseable).
    The weekly limit names a date as well: "resets Jan 3, 2027 at 6pm (Africa/Lagos)" (the year may be left out)."""
    match = re.search(r"resets (?:([A-Za-z]{3})[a-z]*\.?\s+(\d{1,2})(?:,\s*(\d{4}))?\s+at\s+)?"
                      r"(\d{1,2})(?::(\d{2}))?\s*([ap]m)(?:\s*\(([\w/+-]+)\))?", message, re.IGNORECASE)
    if not match:
        return None
    month_name, day, year, hour_text, minute_text, meridiem, zone_name = match.groups()
    hour, minute = int(hour_text) % 12 + (12 if meridiem.lower() == "pm" else 0), int(minute_text or 0)
    try:
        zone = ZoneInfo(zone_name) if zone_name else datetime.now().astimezone().tzinfo
    except (ZoneInfoNotFoundError, ValueError):
        zone = datetime.now().astimezone().tzinfo
    now = (now or datetime.now(timezone.utc)).astimezone(zone)
    if month_name:
        months = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
        if month_name.lower() not in months:
            return None
        try:
            moment = datetime(int(year or now.year), months.index(month_name.lower()) + 1, int(day), hour, minute,
                              tzinfo=zone)
        except ValueError:
            return None
        if not year and moment <= now:
            moment = moment.replace(year=moment.year + 1)
        return moment.astimezone(timezone.utc).isoformat()
    moment = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if moment <= now:
        moment += timedelta(days=1)
    return moment.astimezone(timezone.utc).isoformat()


RESUME_GRACE = timedelta(minutes=3)  # the limit's reset is not instant to the minute


def resume_paused(now: datetime | None = None) -> list[str]:
    """Restart audits paused by a usage limit once their reset time has passed (Settings: auto_resume).
    Only a target's latest audit job counts, and only while no other audit holds the capacity; a target
    still paused is tried again on the next tick. Returns the job ids started."""
    if not settings.load()["auto_resume"]:
        return []
    now = now or datetime.now(timezone.utc)
    started = []
    latest: dict[str, jobs.Job] = {}
    for job in jobs.list_jobs():  # newest first
        if job.kind == "audit" and job.target_id and job.target_id not in latest:
            latest[job.target_id] = job
    for target_id, job in sorted(latest.items(), key=lambda item: item[1].created_at):
        resume_at = (job.result or {}).get("resume_at")
        if job.status != "paused" or not resume_at or datetime.fromisoformat(resume_at) + RESUME_GRACE > now:
            continue
        try:
            if "recheck" in (job.params or {}):
                response = recheck_findings(target_id)  # a paused recheck round resumes as a recheck round
            else:
                response = run_audit(target_id)  # no body: keeps the paused run's scope and focus
        except jobs.JobConflict:
            break  # capacity taken (another audit runs): wait for the next tick
        except HTTPException as exc:
            if exc.status_code == 400 and "recheck" in (job.params or {}):
                continue  # the paused round's findings were all settled before the pause: nothing to resume
            break
        started.append(json.loads(response.body)["job_id"])
    return started


def _limit_message(line: str) -> str:
    match = re.search(r"resets ([^\"\\]+?)(?:\\n|\"|$)", line)
    when = f" (resets {match.group(1).strip()})" if match else ""
    return (f"Claude usage limit reached{when}. Artifacts written so far stay in the audit folder; "
            "run the audit again after the reset.")


class ReauditRequest(BaseModel):
    ref: str = ""   # branch, tag or commit to move to; empty = latest commit of the default branch


@router.post("/api/targets/{target_id}/reaudit")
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
        _learn_from_audit(job)
        return {"base": old, "head": new} | _audit_summary(target)

    job = jobs.start("audit", {"reaudit": True, "ref": ref}, work, target_id=target_id,
                     conflict=_target_busy(target_id, audit=True))
    return accepted(job)


@router.post("/api/targets/{target_id}/recheck")
def recheck_findings(target_id: str) -> JSONResponse:
    """One recheck round: every finding in the recheck lane (signals disagree, not proven yet, or asked for by a
    reviewer) gets a fresh skeptic and a PoC attempt, then the report is rewritten. Nothing is dropped."""
    from scsi.audit import recheck
    from scsi.audit.hypotheses import apply_program_rules, apply_results, load_hypotheses, merge

    target = _target_or_404(target_id)
    audit_dir = _audit_dir(target)
    if not (audit_dir / "merged.json").exists():
        raise HTTPException(400, "no finished audit to recheck: run an audit first")
    hypotheses, _ = load_hypotheses(audit_dir)
    merged = merge(hypotheses)
    apply_results(audit_dir, merged)
    apply_program_rules(audit_dir, merged)
    pending = recheck.queue(recheck.classify(audit_dir, merged))
    if not pending:
        raise HTTPException(400, "the recheck queue is empty: every finding's signals agree")
    if not shutil.which("claude"):
        raise HTTPException(503, "Claude Code CLI not found; install it and log in to run audits")
    ids = [row["id"] for row in pending]

    def work(job: jobs.Job) -> dict:
        started = time.time()
        job.log(f"recheck round for {len(ids)} findings: {', '.join(ids)}")
        _headless_audit(job, f"/scsi-audit {target.root}\n\nRecheck mode: follow the skill's recheck mode for "
                             f"these findings only: {', '.join(ids)}. Do not re-run recon, mapping or hunting.",
                       target)
        _require_report(target, started)
        _learn_from_audit(job)
        return {"rechecked": ids} | _audit_summary(target)

    job = jobs.start("audit", {"recheck": ids}, work, target_id=target_id, conflict=_target_busy(target_id, audit=True))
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


@router.get("/api/targets/{target_id}/results")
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
