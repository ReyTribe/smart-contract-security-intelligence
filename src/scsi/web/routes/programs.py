"""Bug-bounty programs, their scope and submissions."""

import json
import re
from dataclasses import asdict

from fastapi import APIRouter, HTTPException, UploadFile
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel

from scsi import bounty
from scsi.targets import ingest
from scsi import platforms
from scsi.web import jobs, runs
from scsi.web.routes.common import accepted, _run_or_404
from scsi.web.routes.results import _run_summary

router = APIRouter()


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


@router.get("/api/programs")
def list_programs() -> list[dict]:
    return [_program_view(p) for p in bounty.list_programs()]


@router.post("/api/programs")
def create_program(payload: Payload) -> dict:
    try:
        program = bounty.create_program(payload.model_dump())
    except bounty.BountyError as exc:
        _bad_request(exc)
    _watch(program)
    return _program_view(program)


def _watch(program: bounty.Program) -> list[str]:
    """In-scope deployed contracts go on the Monitor watchlist: an upgrade or drain alerts and calls for a re-audit."""
    from scsi import discover
    return discover.watch_assets(program)


def _unused() -> None:
    try:
        pass
    except bounty.BountyError as exc:
        _bad_request(exc)


@router.get("/api/programs/{program_id}")
def get_program(program_id: str) -> dict:
    program = _program_or_404(program_id)
    data = _program_view(program)
    runs_by_id = {run.id: run for run in runs.list_runs()}
    for asset in data["assets"]:
        asset["run_details"] = [_run_summary(runs_by_id[r]) for r in asset["runs"] if r in runs_by_id]
    return data


@router.patch("/api/programs/{program_id}")
def update_program(program_id: str, payload: Payload) -> dict:
    try:
        return _program_view(bounty.update_program(_program_or_404(program_id), payload.model_dump()))
    except bounty.BountyError as exc:
        _bad_request(exc)


@router.delete("/api/programs/{program_id}")
def delete_program(program_id: str) -> dict:
    _program_or_404(program_id)
    bounty.delete_program(program_id)
    return {"deleted": program_id}


@router.post("/api/programs/{program_id}/assets")
def add_program_asset(program_id: str, payload: Payload) -> dict:
    try:
        program = _program_or_404(program_id)
        asset = bounty.add_asset(program, payload.model_dump())
    except bounty.BountyError as exc:
        _bad_request(exc)
    _watch(program)
    return asdict(asset)


@router.delete("/api/programs/{program_id}/assets/{asset_id}")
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


@router.post("/api/programs/{program_id}/scope/parse")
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


@router.post("/api/programs/{program_id}/scope/import")
def import_program_scope(program_id: str, payload: Payload) -> dict:
    """Save the reviewed proposal into the program."""
    program = _program_or_404(program_id)
    try:
        changes = bounty.apply_scope(program, payload.model_dump())
    except bounty.BountyError as exc:
        _bad_request(exc)
    changes["watched"] = _watch(program)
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


@router.post("/api/programs/{program_id}/scope-target")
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


@router.post("/api/programs/{program_id}/assets/{asset_id}/runs")
def link_program_run(program_id: str, asset_id: str, request: LinkRequest) -> dict:
    _run_or_404(request.run_id)
    try:
        return asdict(bounty.link_run(_program_or_404(program_id), asset_id, request.run_id))
    except KeyError:
        raise HTTPException(404, "asset not found") from None


class DraftRequest(BaseModel):
    run_id: str
    finding_id: str


@router.post("/api/programs/{program_id}/submissions")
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


@router.patch("/api/programs/{program_id}/submissions/{submission_id}")
def update_submission(program_id: str, submission_id: str, payload: Payload) -> dict:
    try:
        return asdict(bounty.update_submission(_program_or_404(program_id), submission_id, payload.model_dump()))
    except KeyError:
        raise HTTPException(404, "submission not found") from None
    except bounty.BountyError as exc:
        _bad_request(exc)


@router.get("/api/programs/{program_id}/submissions/{submission_id}/report.md", response_class=PlainTextResponse)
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


@router.get("/api/programs/{program_id}/submissions/{submission_id}/check")
def submission_check(program_id: str, submission_id: str) -> dict:
    """What the platform requires and what still blocks this submission."""
    program, submission = _submission_or_404(program_id, submission_id)
    profile = platforms.profile(program.platform)
    return {"blockers": bounty.readiness(program, submission), "platform": profile.name,
            "min_severity": profile.min_severity, "poc_required": profile.poc_required, "scale": profile.scale,
            "rules": profile.rules, "source": profile.source,
            "impacts": platforms.IMMUNEFI_IMPACTS if program.platform == "immunefi" else {}}


@router.get("/api/submissions")
def find_submissions(run_id: str | None = None, finding_id: str | None = None) -> list[dict]:
    """Submissions across programs, optionally for one finding (the finding page shows where it went)."""
    rows = []
    for program in bounty.list_programs():
        for submission in program.submissions:
            if (run_id is None or submission.run_id == run_id) and (finding_id is None or submission.finding_id == finding_id):
                rows.append(asdict(submission) | {"program_id": program.id, "program_name": program.name})
    return rows


# Discovery: live bounties and contests worth auditing ------------------------

@router.get("/api/discover")
def discover_list(refresh: bool = False) -> dict:
    from scsi import discover
    return discover.refresh() if refresh else discover.listing()


@router.post("/api/discover/adopt")
def discover_adopt(payload: Payload) -> dict:
    from scsi import discover
    data = payload.model_dump()
    if data.get("authorized") is not True:
        _bad_request(bounty.BountyError("confirm that you accept the program's rules and are testing under them"))
    try:
        return discover.adopt(str(data.get("id") or ""), str(data.get("authorization_note") or "").strip()
                              or "Public program; rules read before testing")
    except KeyError:
        raise HTTPException(404, "opportunity not found: refresh the list") from None
    except bounty.BountyError as exc:
        _bad_request(exc)


@router.post("/api/discover/immunefi")
async def discover_import_immunefi(file: UploadFile) -> dict:
    """Import the bounties.json the user saved from Immunefi in their browser, then rebuild the list (no fetch from Immunefi)."""
    from scsi import discover
    raw = await file.read()
    if len(raw) > 60 * 2**20:
        raise HTTPException(400, "file is larger than 60 MB")
    try:
        summary = discover.import_immunefi(raw.decode("utf-8", errors="replace"))
    except ValueError as exc:
        _bad_request(exc)
    discover.refresh(platforms=False)
    return summary


# Leads: funds at risk, no bug bounty anywhere (unpaid; sales leads and monitoring) ---------

@router.get("/api/leads")
def leads_list(chain: str = "Binance") -> dict:
    from scsi import leads
    return leads.leads(chain)


class LeadContracts(BaseModel):
    slug: str


@router.post("/api/leads/contracts")
def leads_contracts(request: LeadContracts) -> dict:
    """Contracts and repos for a listed lead, read from the protocol's own pages."""
    from scsi import leads
    try:
        return leads.find_contracts(request.slug)
    except KeyError:
        raise HTTPException(404, "protocol not found on DeFiLlama") from None
