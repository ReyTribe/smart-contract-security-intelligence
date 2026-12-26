"""
Our own audits: findings this system confirmed on real targets feed back into the knowledge bank.

Every `.scsi-audit` directory under ~/.scsi/targets is one document. Its hypotheses go through the
same pipeline as the report (merge duplicates, apply skeptic verdicts and PoC results, apply the
program's severity caps), and two groups are kept:

    confirmed   a PoC ran against unmodified code and showed the impact   -> validity "valid"
    likely      a skeptic accepted it (verdict valid or needs-poc), no PoC -> validity "unconfirmed"

Rejected and informational hypotheses stay out. So do the benchmark runs under data/eval (they are
scored against contest results, and ingesting them would leak answers into later scoring) and any
target whose name matches a held-out evaluation project.

Nothing leaves the machine: discover and fetch read local files only.
"""

import hashlib
import json
import re
from pathlib import Path

from scsi.knowledge.markdown import ParsedFinding
from scsi.knowledge.sources.base import DocRef, ParsedDocument, ParsedReport, held_out


FIRM = "Shieldrey (own audit)"
AUDIT_DIR = ".scsi-audit"
MAX_DEPTH = 7
TIMESTAMP_RE = re.compile(r"-\d{8}(T\d{6})?$")
PREFIX_RE = re.compile(r"^(gh|up|scope|mainnet)-")
RESULT_PARTS = ("hypotheses", "verdicts", "pocs")
RESULT_FILES = ("program-rules.json",)


def targets_root() -> Path:
    from scsi.targets.ingest import SCSI_HOME
    return SCSI_HOME / "targets"


def project_name(target_dir: str) -> str:
    """`gh-perps-core-20261129T052001` -> `perps-core`."""
    return PREFIX_RE.sub("", TIMESTAMP_RE.sub("", target_dir)) or target_dir


def find_audits(root: Path) -> list[Path]:
    found = []

    def walk(directory: Path, depth: int) -> None:
        if depth > MAX_DEPTH:
            return
        try:
            children = sorted(directory.iterdir())
        except OSError:
            return
        for child in children:
            if not child.is_dir() or child.is_symlink():
                continue
            if child.name == AUDIT_DIR:
                if (child / "hypotheses").is_dir():
                    found.append(child)
            elif child.name not in {"node_modules", "lib", "out", "cache", "target", ".git"}:
                walk(child, depth + 1)

    if root.is_dir():
        walk(root, 0)
    return found


def _fingerprint(audit_dir: Path) -> str:
    """Changes whenever a hypothesis, verdict, PoC result or the program rules change."""
    digest = hashlib.sha256()
    paths = [p for part in RESULT_PARTS for p in sorted((audit_dir / part).glob("*.json"))]
    paths += [audit_dir / name for name in RESULT_FILES if (audit_dir / name).is_file()]
    for path in paths:
        stat = path.stat()
        digest.update(f"{path.relative_to(audit_dir)}:{stat.st_size}:{stat.st_mtime_ns}\n".encode())
    return digest.hexdigest()[:16]


def collect(audit_dir: Path) -> list[dict]:
    """The confirmed and likely findings of one audit, as plain dicts (the cached document)."""
    from scsi.audit.hypotheses import apply_program_rules, apply_results, load_hypotheses, merge

    hypotheses, _ = load_hypotheses(audit_dir)
    merged = merge(hypotheses)
    apply_results(audit_dir, merged)
    apply_program_rules(audit_dir, merged)
    rows = []
    for h in merged:
        tier = h.tier
        if tier == "likely" and not (h.verdict and h.verdict.get("verdict") in {"valid", "needs-poc"}):
            continue  # nobody reviewed it: not knowledge yet
        if tier not in {"confirmed", "likely"}:
            continue
        rows.append({
            "id": h.id, "tier": tier, "family": h.family, "variant": h.variant, "title": h.title,
            "severity": h.final_severity, "locations": h.locations, "description": h.description,
            "attack_path": h.attack_path, "preconditions": h.preconditions, "impact": h.impact,
            "recommendation": h.recommendation, "related_findings": h.related_findings,
            "verdict_reason": (h.verdict or {}).get("reason") or (h.verdict or {}).get("notes") or "",
            "poc": {k: v for k, v in (h.poc or {}).items() if k in {"status", "test", "file", "notes", "summary"}},
        })
    return rows


def _body(row: dict) -> str:
    parts = [f"Family {row['family']} / variant {row['variant']}. Tier: {row['tier']}.",
             f"Locations: {', '.join(row['locations'])}", "", row["description"]]
    if row["preconditions"]:
        parts += ["", "Preconditions:", *[f"- {p}" for p in row["preconditions"]]]
    if row["attack_path"]:
        parts += ["", "Attack path:", *[f"{i}. {step}" for i, step in enumerate(row["attack_path"], 1)]]
    parts += ["", f"Impact: {row['impact']}"]
    if row["verdict_reason"]:
        parts += ["", f"Skeptic: {row['verdict_reason']}"]
    if row["poc"]:
        parts += ["", f"PoC: {json.dumps(row['poc'])[:4000]}"]
    if row["recommendation"]:
        parts += ["", f"Recommendation: {row['recommendation']}"]
    return "\n".join(parts)


class OwnAuditsSource:
    name = "own-audits"
    licence = "private (own work)"
    version = "1"

    def __init__(self, root: Path | None = None):
        self.root = root

    def discover(self, http=None):
        root = self.root or targets_root()
        for audit_dir in find_audits(root):
            relative = audit_dir.relative_to(root)
            target = relative.parts[0]
            if held_out(project_name(target)) or held_out(str(relative)):
                continue
            yield DocRef(
                external_id=str(relative),
                fetch_url=str(audit_dir),
                url=audit_dir.as_uri(),
                title=f"{project_name(target)} ({target})",
                version=_fingerprint(audit_dir),
                extra={"project": project_name(target), "target": target},
            )

    def fetch(self, http, ref: DocRef) -> str | None:
        rows = collect(Path(ref.fetch_url))
        return json.dumps({"project": ref.extra.get("project"), "findings": rows}, indent=1)

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        data = json.loads(content)
        project = data.get("project") or ref.title
        reports = []
        for tier, validity in (("confirmed", "valid"), ("likely", "unconfirmed")):
            findings = [
                ParsedFinding(
                    local_id=row["id"],
                    severity_original=row["severity"].capitalize(),
                    title=row["title"],
                    body=_body(row),
                    url=ref.url,
                    description=row["description"],
                    impact=row["impact"],
                    recommendation=row["recommendation"] or None,
                    poc=json.dumps(row["poc"]) if row["poc"] else None,
                    location=", ".join(row["locations"]),
                    finders=[FIRM],
                    status=tier,
                    source_tags=[row["family"]] if row["family"] else [],
                )
                for row in data.get("findings", []) if row["tier"] == tier
            ]
            if findings:
                reports.append(ParsedReport(firm=FIRM, protocol=project, findings=findings,
                                            audit_type="own-audit", validity=validity,
                                            summary=f"{len(findings)} {tier} finding(s) from our audit of {project}"))
        return ParsedDocument(reports=reports)
