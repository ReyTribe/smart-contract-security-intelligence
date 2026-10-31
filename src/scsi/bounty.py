"""
Bug-bounty and audit-program workflow: the programs you are authorized to test,
their in-scope assets (each linked to the audit runs made of it), and the
submissions drafted from audit findings, with their review history.

Storage: one JSON file per program in SCSI_HOME/programs. Bounty platforms have
no submission API, so a submission is exported as Markdown to paste into the
platform, and its report link and outcome are recorded here by hand.
"""

import json
import re
import uuid
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime, timezone
from pathlib import Path

from scsi.knowledge.dedup import jaccard, normalize_title, trigrams
from scsi.targets import ingest
from scsi import platforms
from scsi.fileio import write_json

PLATFORMS = ["immunefi", "cantina", "code4rena", "sherlock", "hackenproof", "hats", "private", "other"]
PROGRAM_STATUSES = ["active", "paused", "closed"]
ASSET_KINDS = ["address", "github", "zip", "other"]
SEVERITIES = ["critical", "high", "medium", "low", "info"]
# Allowed status changes of a submission; "draft" is the only editable state.
TRANSITIONS = {
    "draft": ["submitted", "withdrawn"],
    "submitted": ["acknowledged", "duplicate", "rejected", "accepted", "withdrawn"],
    "acknowledged": ["accepted", "duplicate", "rejected"],
    "accepted": ["paid"],
    "duplicate": [], "rejected": [], "withdrawn": [], "paid": [],
}
SIMILAR_TITLE = 0.55


class BountyError(ValueError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


@dataclass
class Asset:
    id: str
    kind: str
    value: str
    chain: str | None = None
    notes: str = ""
    runs: list[str] = field(default_factory=list)  # audit run ids made of this asset


@dataclass
class Submission:
    id: str
    run_id: str
    finding_id: str
    title: str
    severity: str
    status: str
    created_at: str
    snapshot: dict  # the finding as it was when the submission was drafted
    platform_ref: str = ""
    reward: str = ""
    impact: str = ""  # the platform's impact category (Immunefi v2.3), chosen while drafting
    history: list[dict] = field(default_factory=list)


@dataclass
class Program:
    id: str
    name: str
    platform: str
    url: str
    status: str
    authorized: bool
    authorization_note: str
    created_at: str
    rewards: str = ""
    out_of_scope: list[str] = field(default_factory=list)
    assets: list[Asset] = field(default_factory=list)
    submissions: list[Submission] = field(default_factory=list)
    impacts: list[dict] = field(default_factory=list)  # in-scope impacts from the program page: {severity, impact}
    poc_required: bool | None = None                    # the program's own PoC rule, when its page states one
    primacy: str | None = None                          # Immunefi "impact" | "rules"


def root() -> Path:
    return ingest.SCSI_HOME / "programs"


def _path(program_id: str) -> Path:
    if not re.fullmatch(r"prg-[0-9a-f]{10}", program_id):
        raise FileNotFoundError(program_id)
    return root() / f"{program_id}.json"


def _known(cls, data: dict) -> dict:
    """Only the fields this version knows: a program saved by a newer version still loads."""
    names = {f.name for f in fields(cls)}
    return {k: v for k, v in data.items() if k in names}


def _from_dict(data: dict) -> Program:
    data = _known(Program, data)
    data["assets"] = [Asset(**_known(Asset, a)) for a in data.get("assets", [])]
    data["submissions"] = [Submission(**_known(Submission, s)) for s in data.get("submissions", [])]
    return Program(**data)


def load(program_id: str) -> Program:
    return _from_dict(json.loads(_path(program_id).read_text()))


def save(program: Program) -> Program:
    write_json(_path(program.id), asdict(program))
    return program


def list_programs() -> list[Program]:
    if not root().exists():
        return []
    return sorted((load(p.stem) for p in root().glob("prg-*.json")), key=lambda p: p.created_at, reverse=True)


def _text(value, name: str, limit: int, required: bool = False) -> str:
    text = str(value or "").strip()
    if required and not text:
        raise BountyError(f"{name} is required")
    if len(text) > limit:
        raise BountyError(f"{name} is longer than {limit} characters")
    return text


def _asset(data: dict) -> Asset:
    kind = data.get("kind")
    if kind not in ASSET_KINDS:
        raise BountyError(f"asset kind must be one of {', '.join(ASSET_KINDS)}")
    value = _text(data.get("value"), "asset", 300, required=True)
    chain = data.get("chain") or None
    if kind == "address":
        if not ingest.ADDRESS_RE.match(value):
            raise BountyError("an address asset must be 0x followed by 40 hex characters")
        if chain not in ingest.PUBLIC_RPC:
            raise BountyError(f"chain must be one of {', '.join(sorted(ingest.PUBLIC_RPC))}")
    if kind == "github" and not ingest.GITHUB_RE.match(value):
        raise BountyError("a GitHub asset must be https://github.com/<owner>/<repo>")
    return Asset(id=_id("ast"), kind=kind, value=value, chain=chain if kind == "address" else None,
                 notes=_text(data.get("notes"), "notes", 500))


def create_program(data: dict) -> Program:
    if data.get("authorized") is not True:
        raise BountyError("confirm that you are authorized to test this program (a public bounty or written permission)")
    platform = data.get("platform") or "other"
    if platform not in PLATFORMS:
        raise BountyError(f"platform must be one of {', '.join(PLATFORMS)}")
    url = _text(data.get("url"), "url", 300)
    if url and not url.startswith(("https://", "http://")):
        raise BountyError("url must start with https://")
    program = Program(
        id=_id("prg"), name=_text(data.get("name"), "name", 120, required=True), platform=platform, url=url,
        status="active", authorized=True,
        authorization_note=_text(data.get("authorization_note"), "authorization note", 500, required=True),
        created_at=_now(), rewards=_text(data.get("rewards"), "rewards", 2000),
        out_of_scope=[_text(x, "out-of-scope rule", 300) for x in data.get("out_of_scope", []) if str(x).strip()][:50],
        assets=[_asset(a) for a in data.get("assets", [])][:100],
    )
    return save(program)


def delete_program(program_id: str) -> None:
    """Remove a program and its submissions. The linked audit runs are kept."""
    _path(program_id).unlink()


def update_program(program: Program, data: dict) -> Program:
    if "status" in data:
        if data["status"] not in PROGRAM_STATUSES:
            raise BountyError(f"status must be one of {', '.join(PROGRAM_STATUSES)}")
        program.status = data["status"]
    for key, limit in (("name", 120), ("url", 300), ("rewards", 2000)):
        if key in data:
            setattr(program, key, _text(data[key], key, limit, required=key == "name"))
    if "out_of_scope" in data:
        program.out_of_scope = [_text(x, "out-of-scope rule", 300) for x in data["out_of_scope"] if str(x).strip()][:50]
    return save(program)


def add_asset(program: Program, data: dict) -> Asset:
    asset = _asset(data)
    if any(a.kind == asset.kind and a.value.lower() == asset.value.lower() and a.chain == asset.chain for a in program.assets):
        raise BountyError("this asset is already in scope")
    program.assets.append(asset)
    save(program)
    return asset


def remove_asset(program: Program, asset_id: str) -> None:
    before = len(program.assets)
    program.assets = [a for a in program.assets if a.id != asset_id]
    if len(program.assets) == before:
        raise KeyError(asset_id)
    save(program)


def apply_scope(program: Program, data: dict) -> dict:
    """Save a reviewed scope import (scope_import.parse, edited by the user): add the included assets that
    are not in scope yet, merge out-of-scope rules, and set impacts, rewards and the PoC rule when given.
    Returns what changed; nothing is saved if any included asset is invalid."""
    added, skipped = [], []
    existing = {(a.kind, a.value.lower(), a.chain) for a in program.assets}
    for item in data.get("assets") or []:
        if not item.get("include", True):
            continue
        asset = _asset({"kind": item.get("kind"), "value": item.get("value"), "chain": item.get("chain"),
                        "notes": " - ".join(x for x in (str(item.get("label") or "").strip(), str(item.get("type") or "").strip()) if x)})
        key = (asset.kind, asset.value.lower(), asset.chain)
        if key in existing:
            skipped.append(asset.value)
            continue
        existing.add(key)
        added.append(asset)
    if len(program.assets) + len(added) > 100:
        raise BountyError("a program holds at most 100 assets")
    program.assets += added
    rules = [_text(x, "out-of-scope rule", 300) for x in data.get("out_of_scope") or [] if str(x).strip()]
    program.out_of_scope = list(dict.fromkeys(program.out_of_scope + rules))[:50]
    if data.get("impacts"):
        impacts = []
        for item in data["impacts"][:60]:
            severity = item.get("severity") if item.get("severity") in SEVERITIES else None
            impacts.append({"severity": severity, "impact": _text(item.get("impact"), "impact", 200, required=True)})
        program.impacts = impacts
    if data.get("rewards"):
        program.rewards = _text(data["rewards"], "rewards", 2000)
    if isinstance(data.get("poc_required"), bool):
        program.poc_required = data["poc_required"]
    if data.get("primacy") in {"impact", "rules"}:
        program.primacy = data["primacy"]
    save(program)
    return {"added": [asdict(a) for a in added], "already_in_scope": skipped, "out_of_scope": len(program.out_of_scope),
            "impacts": len(program.impacts)}


def link_run(program: Program, asset_id: str, run_id: str) -> Asset:
    asset = next((a for a in program.assets if a.id == asset_id), None)
    if asset is None:
        raise KeyError(asset_id)
    if run_id not in asset.runs:
        asset.runs.append(run_id)
        save(program)
    return asset


def _in_scope(program: Program, run_id: str) -> bool:
    return any(run_id in a.runs for a in program.assets)


def similar_submissions(program: Program, title: str, exclude: str | None = None) -> list[Submission]:
    """Earlier submissions to this program that look like the same issue (title trigram overlap)."""
    grams = trigrams(normalize_title(title))
    return [s for s in program.submissions if s.id != exclude and s.status != "withdrawn"
            and jaccard(grams, trigrams(normalize_title(s.title))) >= SIMILAR_TITLE]


def draft_submission(program: Program, finding: dict, allow_unlinked: bool = False) -> tuple[Submission, list[str]]:
    """A draft from an audit finding. Refuses a second live draft of the same finding; warns about lookalikes."""
    if program.status != "active":
        raise BountyError(f"the program is {program.status}")
    run_id, finding_id = finding["run_id"], finding["id"]
    if not allow_unlinked and not _in_scope(program, run_id):
        raise BountyError("this finding's audit run is not linked to any in-scope asset of the program")
    for existing in program.submissions:
        if existing.run_id == run_id and existing.finding_id == finding_id and existing.status != "withdrawn":
            raise BountyError(f"this finding already has submission {existing.id} ({existing.status})")
    keep = ("id", "title", "final_severity", "tier", "family", "locations", "description", "attack_path",
            "preconditions", "impact", "recommendation", "poc", "verdict", "run_label")
    submission = Submission(
        id=_id("sub"), run_id=run_id, finding_id=finding_id, title=finding["title"],
        severity=finding.get("final_severity") or finding.get("severity", "medium"), status="draft",
        created_at=_now(), snapshot={k: finding.get(k) for k in keep},
        history=[{"status": "draft", "note": "drafted from the audit finding", "at": _now()}],
    )
    if program.platform == "immunefi":
        submission.impact = platforms.suggest_impact(submission.severity, str(finding.get("impact") or ""))
    warnings = [f"looks like {s.id} ({s.status}): {s.title}" for s in similar_submissions(program, submission.title)]
    if finding.get("tier") not in {"confirmed", "likely"}:
        warnings.append(f"the finding is in the {finding.get('tier')} tier, not a reported one")
    poc = (finding.get("poc") or {}).get("status")
    warnings += readiness(program, submission)
    program.submissions.append(submission)
    save(program)
    return submission, warnings


def update_submission(program: Program, submission_id: str, data: dict) -> Submission:
    submission = next((s for s in program.submissions if s.id == submission_id), None)
    if submission is None:
        raise KeyError(submission_id)
    note = _text(data.get("note"), "note", 2000)
    if submission.status == "draft":
        if "title" in data:
            submission.title = _text(data["title"], "title", 300, required=True)
        if "severity" in data:
            if data["severity"] not in SEVERITIES:
                raise BountyError(f"severity must be one of {', '.join(SEVERITIES)}")
            submission.severity = data["severity"]
        if "impact" in data:
            impact = _text(data["impact"], "impact", 200)
            if program.platform == "immunefi" and impact and platforms.impact_severity(impact) is None:
                raise BountyError("impact must be one of the Immunefi v2.3 smart-contract impacts")
            submission.impact = impact
    elif {"title", "severity", "impact"} & data.keys():
        raise BountyError("title, severity and impact can only change while the submission is a draft")
    for key, limit in (("platform_ref", 300), ("reward", 200)):
        if key in data:
            setattr(submission, key, _text(data[key], key, limit))
    if "status" in data and data["status"] != submission.status:
        new = data["status"]
        if new not in TRANSITIONS.get(submission.status, []):
            allowed = ", ".join(TRANSITIONS.get(submission.status, [])) or "none (final state)"
            raise BountyError(f"cannot go from {submission.status} to {new}; allowed: {allowed}")
        submission.status = new
        submission.history.append({"status": new, "note": note, "at": _now()})
    elif note:
        submission.history.append({"status": submission.status, "note": note, "at": _now()})
    save(program)
    return submission


def readiness(program: Program, submission: Submission) -> list[str]:
    poc = (submission.snapshot.get("poc") or {}).get("status")
    blockers = platforms.readiness(program.platform, submission.severity, poc, submission.impact)
    # The program's own page overrides the platform default.
    if program.poc_required and poc != "confirmed" and not any("PoC" in b for b in blockers):
        blockers.append("this program requires a PoC and none has passed yet")
    scoped = {i["impact"] for i in program.impacts}
    if scoped and submission.impact and submission.impact not in scoped:
        blockers.append(f"'{submission.impact}' is not among the program's in-scope impacts")
    return blockers


def _poc_section(submission: Submission, poc_source: str | None) -> list[str]:
    """The PoC as triagers need it: the test itself, how to run it, and the fork it ran on."""
    poc = submission.snapshot.get("poc") or {}
    if poc.get("status") != "confirmed":
        return ["Not yet demonstrated by an executable test. Write and run a PoC before submitting."]
    test = str(poc.get("test") or "")
    lines = ["A Foundry test reproduces the impact on the unmodified deployed code"
             + (" (a local fork; nothing was sent to a live network)." if "fork" in test or poc.get("fork_block") else ".")]
    if poc.get("fork_block"):
        lines += ["", f"Fork: {poc.get('chain', 'mainnet')} at block {poc['fork_block']} (archive RPC needed)."]
    if poc_source:
        lines += ["", "```solidity", poc_source.rstrip(), "```"]
    if test:
        lines += ["", "Run:", "", "```bash", f"forge test --match-path {test} -vvv", "```"]
    if poc.get("notes"):
        lines += ["", str(poc["notes"])]
    return lines


def render_submission(program: Program, submission: Submission, poc_source: str | None = None) -> str:
    """Platform-ready write-up in the layout the platform's triagers expect. Says plainly what is and is not proven."""
    f = submission.snapshot
    p = platforms.profile(program.platform)
    locations = ", ".join(f"`{loc}`" for loc in f.get("locations") or [])
    steps = [f"{i}. {step}" for i, step in enumerate(f.get("attack_path") or [], 1)]
    pre = [f"- {item}" for item in f.get("preconditions") or []]
    description, impact = str(f.get("description") or ""), str(f.get("impact") or "")
    recommendation = str(f.get("recommendation") or "")
    poc = _poc_section(submission, poc_source)
    head = [f"# {submission.title}", "", f"**Severity:** {submission.severity.capitalize()}  ",
            f"**Program:** {program.name} ({p.name})  "]
    if p.layout == "immunefi":
        head += [f"**Impact:** {submission.impact or '(choose a v2.3 impact)'}  "]
        body = ["## Brief/Intro", "", description.split("\n\n")[0], "",
                "## Vulnerability Details", "", description, *([""] + steps if steps else []), "",
                "## Impact Details", "", impact, "",
                "## References", "", f"Affected code: {locations}" if locations else "-", "",
                "## Proof of Concept", "", *poc]
    elif p.layout == "sherlock":
        body = ["## Summary", "", description.split("\n\n")[0], "", "## Root Cause", "", description,
                f"\nIn {locations}" if locations else "", "", "## Internal Pre-conditions", "", *(pre or ["None"]), "",
                "## External Pre-conditions", "", "None beyond the internal ones.", "", "## Attack Path", "",
                *(steps or ["-"]), "", "## Impact", "", impact, "", "## PoC", "", *poc]
    elif p.layout == "cantina":
        body = ["## Summary", "", description.split("\n\n")[0], "", "## Finding Description", "", description,
                f"\nAffected code: {locations}" if locations else "", "", "## Impact Explanation", "", impact, "",
                "## Likelihood Explanation", "", *(pre or ["No special preconditions."]), "",
                "## Proof of Concept", "", *(steps + [""] if steps else []), *poc]
    elif p.layout == "hackenproof":
        body = ["## Overview", "", description.split("\n\n")[0], "", "## Description", "", description,
                f"\nAffected code: {locations}" if locations else "", "", "### Steps to reproduce", "",
                *(steps or ["-"]), "", "## Impact", "", impact, "", "## Proof of concept", "", *poc]
    else:
        body = ["## Summary", "", description, *(["", "## Preconditions", ""] + pre if pre else []),
                *(["", "## Attack path", ""] + steps if steps else []), "", "## Impact", "", impact, "",
                "## Proof of concept", "", *poc]
        if locations:
            head.append(f"**Affected code:** {locations}")
    if recommendation:
        body += ["", "## Recommendation", "", recommendation]
    return "\n".join(head + [""] + body) + "\n"
