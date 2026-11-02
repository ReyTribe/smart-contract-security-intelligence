"""Health, installed tooling and settings."""

import os
import shutil
import subprocess

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from scsi import monitor
from scsi.knowledge import heuristics
from scsi.targets import ingest
from scsi.web import jobs, settings
from scsi.web.routes.common import _CACHE, _cached
from scsi.web.routes.kb import kb_stats
from scsi.web.routes.targets import AUDIT_DENY, AUDIT_TOOLS

router = APIRouter()


@router.get("/api/health")
def health() -> dict:
    from scsi.targets import onchain

    # heimdall is optional: without it, bytecode-only contracts get selectors and disassembly but no decompilation.
    return {"ok": True, "forge": bool(shutil.which("forge")), "claude": bool(shutil.which("claude")),
            "heimdall": bool(onchain.heimdall_binary())}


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


@router.get("/api/system")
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


@router.get("/api/settings")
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


@router.put("/api/settings")
def put_settings(update: SettingsUpdate) -> dict:
    try:
        return {"settings": settings.update(update.model_dump())}
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
