"""
Release check: is the audited commit a tagged release, and does the project's
upstream default branch carry security documents the checkout lacks?

Bounty programs often require the PoC to run against a tagged release (Obol),
and a KNOWN_ISSUES.md added upstream after the audited commit (Charon: added
2026-11-03, audit of an older commit) decides what is a duplicate. Writes
AUDIT/release.json and returns notes for context.md.
"""

import json
import re
import subprocess
import urllib.request
from pathlib import Path

SECURITY_DOCS = ("KNOWN_ISSUES.md", "SECURITY.md", "AUDITS.md", "docs/KNOWN_ISSUES.md")


def _git(project: Path, *args: str) -> str | None:
    try:
        out = subprocess.run(["git", "-C", str(project), *args], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout.strip() if out.returncode == 0 else None


def _github_repo(origin: str) -> str | None:
    match = re.search(r"github\.com[/:]([^/]+/[^/.]+?)(?:\.git)?/?$", origin or "")
    return match.group(1) if match else None


def _upstream_has(repo: str, path: str, fetch=None) -> bool:
    fetch = fetch or (lambda url: urllib.request.urlopen(urllib.request.Request(url, method="HEAD"), timeout=20).status)
    try:
        return fetch(f"https://raw.githubusercontent.com/{repo}/HEAD/{path}") == 200
    except Exception:
        return False


def check(project: Path, origin: str = "", fetch=None) -> dict:
    commit = _git(project, "rev-parse", "HEAD")
    exact = _git(project, "describe", "--tags", "--exact-match", "HEAD")
    nearest = _git(project, "describe", "--tags", "--abbrev=0", "HEAD")
    repo = _github_repo(origin or (_git(project, "remote", "get-url", "origin") or ""))
    missing = [path for path in SECURITY_DOCS if not (project / path).exists()
               and repo and _upstream_has(repo, path, fetch)]
    notes = []
    if commit and not exact:
        notes.append(f"Commit {commit[:12]} is not a tagged release" + (f" (nearest earlier tag {nearest})" if nearest else "")
                     + ": programs that require a PoC on a tagged release need the finding reproduced on a tag.")
    if commit is None:
        notes.append("No git history in the checkout: tag and upstream checks could not run.")
    for path in missing:
        notes.append(f"Upstream {repo} has {path} but this checkout does not: read "
                     f"https://github.com/{repo}/blob/HEAD/{path} (known issues decide what is a duplicate).")
    return {"commit": commit, "tag": exact, "nearest_tag": nearest, "repo": repo,
            "upstream_only_docs": missing, "notes": notes}


def write(audit_dir: Path, result: dict) -> None:
    audit_dir.mkdir(parents=True, exist_ok=True)
    (audit_dir / "release.json").write_text(json.dumps(result, indent=1) + "\n")
