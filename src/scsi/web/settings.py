"""
Workbench settings, stored as JSON in SCSI_HOME (default ~/.scsi/settings.json).

Only settings the backend enforces live here; everything else on the
Settings page is read-only environment information. Secrets are never
stored or returned: integrations report only whether a key is set.
"""

import json
from pathlib import Path

from scsi.targets import ingest
from scsi.fileio import write_json

DEFAULTS = {
    "default_chain": "mainnet",        # preselected on New audit
    "follow_proxy": True,              # follow EIP-1967 proxies when fetching an address
    "max_concurrent_audits": 1,        # audits started while this many run are refused (usage limits)
    "auto_price_funds": True,          # price the contract's holdings when an address audit starts
    "sandbox_network": True,           # sandboxed project code may reach the internet (fork tests need RPC)
    "auto_resume": True,               # restart an audit paused by the Claude usage limit once the limit resets
    "web_research": True,              # audits may search the web for earlier audits, forks, advisories (never held-out)
}
LIMITS = {"max_concurrent_audits": (1, 4)}


def path() -> Path:
    return ingest.SCSI_HOME / "settings.json"


def load() -> dict:
    try:
        stored = json.loads(path().read_text())
    except (OSError, json.JSONDecodeError):
        stored = {}
    return DEFAULTS | {k: v for k, v in stored.items() if k in DEFAULTS and isinstance(v, type(DEFAULTS[k]))}


def update(changes: dict) -> dict:
    """Validate and persist a partial update; raises ValueError naming the first bad field."""
    current = load()
    for key, value in changes.items():
        if key not in DEFAULTS:
            raise ValueError(f"unknown setting: {key}")
        if not isinstance(value, type(DEFAULTS[key])) or isinstance(value, bool) != isinstance(DEFAULTS[key], bool):
            raise ValueError(f"{key} must be a {type(DEFAULTS[key]).__name__}")
        if key == "default_chain" and value not in ingest.PUBLIC_RPC:
            raise ValueError(f"default_chain must be one of {', '.join(sorted(ingest.PUBLIC_RPC))}")
        if key in LIMITS:
            low, high = LIMITS[key]
            if not low <= value <= high:
                raise ValueError(f"{key} must be between {low} and {high}")
        current[key] = value
    write_json(path(), current)
    return current
