"""
The full audit report: executive summary, findings, scope and provenance,
limitations, invariant appendix. Everything is derived from the run's
artifacts; nothing is written by hand.

`hypotheses.build_report` stays the fast path the workbench uses to list
findings; this module adds the parts that need tool versions, git and the
knowledge bank, so it only runs when a report is generated.
"""

import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from scsi.audit.hypotheses import (Hypothesis, _invariant_section, apply_results, finding_labels, load_hypotheses,
                                   merge, ordered_findings, render_report)

REPORTED = ("confirmed", "likely")
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def executive_summary(hypotheses: list[Hypothesis]) -> list[str]:
    reported = [h for h in ordered_findings(hypotheses) if h.tier in REPORTED]
    serious = [h for h in reported if h.final_severity in {"critical", "high", "medium"}]
    confirmed = sum(h.tier == "confirmed" for h in serious)
    rejected = sum(h.tier == "rejected" for h in hypotheses)
    lines = ["## Executive summary", ""]
    if serious:
        worst = serious[0].final_severity
        lines.append(f"{len(serious)} finding{'s' if len(serious) != 1 else ''} at Medium or above "
                     f"({confirmed} confirmed by an executable proof of concept, {len(serious) - confirmed} likely); "
                     f"the most severe is {worst}.")
    else:
        lines.append("No finding at Medium or above survived review. This is not evidence that the code is secure: "
                     "see Limitations.")
    lines.append(f"{_plural(len(hypotheses), 'hypothesis', 'hypotheses')} raised after merging "
                 f"duplicates; {rejected} rejected by skeptic review or a failed proof of concept (kept in the appendix).")
    tiers = [t for t in ("confirmed", "likely", "informational") if any(h.tier == t for h in hypotheses)]
    if tiers:
        lines += ["", "| Severity | " + " | ".join(t.capitalize() for t in tiers) + " |",
                  "|---|" + "---|" * len(tiers)]
        for severity in SEVERITY_ORDER:
            row = [sum(h.final_severity == severity and h.tier == t for h in hypotheses) for t in tiers]
            if any(row):
                lines.append(f"| {severity.capitalize()} | " + " | ".join(str(n) for n in row) + " |")
    if reported:
        labels = finding_labels(hypotheses)
        lines += ["", "**Key findings**", ""]
        for h in reported[:10]:
            proof = "PoC confirmed" if h.tier == "confirmed" else "not yet proven"
            where = h.locations[0] if h.locations else "-"
            lines.append(f"- [{labels[h.id]}] {h.title} (`{where}`; {proof})")
    return lines


def _json(path: Path, default):
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return default


_VERSIONS: dict[str, tuple[float, str | None]] = {}
_KB_COUNTS: dict[tuple, dict] = {}
VERSION_TTL = 600  # seconds


def _version(command: list[str]) -> str | None:
    import time

    key = " ".join(command)
    hit = _VERSIONS.get(key)
    if hit and time.time() - hit[0] < VERSION_TTL:
        return hit[1]
    value = _run_version(command)
    _VERSIONS[key] = (time.time(), value)
    return value


def _run_version(command: list[str]) -> str | None:
    if not shutil.which(command[0]) and not Path(command[0]).exists():
        return None
    try:
        out = subprocess.run(command, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (out.stdout or out.stderr).strip()
    return text.splitlines()[0][:80] if text else None


def _target(project_root: Path) -> dict:
    for folder in [project_root, *list(project_root.parents)[:3]]:
        data = _json(folder / "target.json", None)
        if isinstance(data, dict):
            return data
    return {}


def _own_git_commit(project: Path) -> str | None:
    """HEAD of the project's own checkout. A repository further up (e.g. a home directory under version
    control) does not describe the audited code, so its commit is not reported."""
    top = subprocess.run(["git", "-C", str(project), "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    if top.returncode != 0:
        return None
    root = Path(top.stdout.strip()).resolve()
    if root == Path.home().resolve() or not project.is_relative_to(root) or len(project.relative_to(root).parts) > 3:
        return None
    head = subprocess.run(["git", "-C", str(project), "rev-parse", "HEAD"], capture_output=True, text=True)
    return head.stdout.strip() or None


def _plural(n: int, word: str, many: str | None = None) -> str:
    return f"{n:,} {word if n == 1 else many or word + 's'}"


def provenance(audit_dir: Path) -> dict:
    """Where the code came from and what ran on it, for the report and its JSON export."""
    from scsi.audit import usage
    from scsi.audit.verify import _tool
    from scsi.config import kb_path

    project = audit_dir.resolve().parent
    target = _target(project)
    commit = target.get("commit") or (_own_git_commit(project) if not target or target.get("kind") == "github" else None)
    audit_map = _json(audit_dir / "audit-map.json", {})
    kb = kb_path()
    kb_counts = None
    if kb.exists():
        stamp = (str(kb), kb.stat().st_mtime_ns)
        if stamp not in _KB_COUNTS:
            from scsi.knowledge import query
            from scsi.knowledge.store import connect
            conn = connect()
            try:
                stats = query.stats(conn)
                _KB_COUNTS[stamp] = {"findings": stats["findings"] - stats["duplicates"], "exploits": stats["exploits"]}
            finally:
                conn.close()
        kb_counts = _KB_COUNTS[stamp]
    from scsi.knowledge import heuristics
    families = heuristics.available()
    variants = sum(len(heuristics.load(f).get("variants") or []) for f in families)
    records = usage.load(audit_dir)
    return {
        "origin": target.get("origin") or project.name,
        "kind": target.get("kind") or ("evaluation" if "eval" in project.parts else "local"),
        "chain": target.get("chain"),
        "implementation": target.get("implementation"),
        "ref": target.get("ref"),
        "commit": commit,
        "fetched_at": target.get("created_at"),
        "files": len(audit_map.get("sources", [])) if isinstance(audit_map, dict) else None,
        "lines_of_code": audit_map.get("lines_of_code") if isinstance(audit_map, dict) else None,
        "compiled": audit_map.get("compiled") if isinstance(audit_map, dict) else None,
        # PoCs or fuzz results prove the workspace compiled, even when recon's own build failed or timed out
        "executed": any((audit_dir / "pocs").glob("*.json")) or (audit_dir / "fuzz" / "results.json").exists(),
        "ecosystem": audit_map.get("ecosystem") if isinstance(audit_map, dict) else None,
        "test_command": audit_map.get("test_command") if isinstance(audit_map, dict) else None,
        "knowledge_bank": {"updated_at": datetime.fromtimestamp(kb.stat().st_mtime, timezone.utc).isoformat()
                           if kb.exists() else None, **(kb_counts or {}), "families": len(families),
                           "heuristic_variants": variants},
        "tools": {"forge": _version(["forge", "--version"]),
                  **{name: _version([binary, "--version"]) if (binary := _tool(name)) else None
                     for name in ("halmos", "echidna", "slither")},
                  "aderyn": _version(["aderyn", "--version"]),
                  "claude": _version(["claude", "--version"])},
        "usage": usage.summary(records) if records else None,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def provenance_section(info: dict) -> list[str]:
    rows = [("Source", f"{info['origin']} ({info['kind']})")]
    if info.get("chain"):
        rows.append(("Chain", info["chain"]))
    if info.get("implementation"):
        rows.append(("Implementation", f"`{info['implementation']}`"))
    if info.get("ref"):
        rows.append(("Ref", f"`{info['ref']}`"))
    rows.append(("Commit", f"`{info['commit']}`" if info.get("commit") else "not a git checkout"))
    if info.get("fetched_at"):
        rows.append(("Fetched", info["fetched_at"][:19].replace("T", " ") + " UTC"))
    if info.get("lines_of_code") is not None:
        rows.append(("Scope", f"{_plural(info['files'] or 0, 'file')}, {_plural(info['lines_of_code'], 'line')} of code; "
                              + _build_note(info)))
    kb = info["knowledge_bank"]
    if kb.get("findings") is not None:
        rows.append(("Knowledge bank", f"{kb['findings']:,} audit findings, {kb['exploits']:,} exploits, "
                                       f"{kb['families']} families / {kb['heuristic_variants']} heuristic variants"
                                       + (f"; updated {kb['updated_at'][:10]}" if kb.get("updated_at") else "")))
    tools = ", ".join(_tool(name, version) for name, version in info["tools"].items() if version)
    rows.append(("Tools", tools or "none recorded"))
    if info.get("usage"):
        u = info["usage"]
        rows.append(("Agent work", f"{u['agents']} agents, {u['tokens']:,} tokens, {u['agent_hours']} agent-hours"
                                   + (f", {u['failed_or_stopped']} stopped" if u["failed_or_stopped"] else "")))
    rows.append(("Generated", info["generated_at"][:19].replace("T", " ") + " UTC"))
    return ["", "## Scope and provenance", "", "| | |", "|---|---|"] + [f"| {k} | {v} |" for k, v in rows]


def _non_evm(info: dict) -> bool:
    return bool(info.get("ecosystem")) and info["ecosystem"] != "evm"


def _build_note(info: dict) -> str:
    # `compiled` tracks the solc build only; non-EVM code is built by its own toolchain (cargo, go) in the PoC stage.
    if info.get("compiled"):
        return "compiled"
    if info.get("executed") and not _non_evm(info):
        return "compiled in the PoC workspace (recon's build failed or timed out, so the code map is source-text based)"
    if _non_evm(info):
        return f"{info['ecosystem']}, built with its native toolchain" + (f" (`{info['test_command']}`)"
                                                                          if info.get("test_command") else "")
    return "did not compile (text-only review)"


def _tool(name: str, version: str) -> str:
    """"forge Version: 1.7.1" -> "forge 1.7.1"; "Halmos 0.1.13" -> "halmos 0.1.13"."""
    import re

    number = re.search(r"\d+\.\d+(?:\.\d+)?", version)
    return f"{name} {number.group(0)}" if number else f"{name} {version}"


def research_section(audit_dir: Path) -> list[str]:
    """Public sources the external researcher consulted (scsi.audit.research), so a reader can follow them."""
    leads = _json(audit_dir / "research.validated.json", {}).get("leads") or []
    if not leads:
        return []
    lines = ["## External sources consulted", "",
             "Leads gathered by web search and checked against the code by the hunters; a source is listed "
             "here because it was consulted, not because it is a finding.", ""]
    lines += [f"- [{lead['id']}] {lead['title']} ({lead['kind']}): {lead['url']}" for lead in leads]
    return lines + [""]


def second_look_section(audit_dir: Path, hypotheses: list[Hypothesis]) -> list[str]:
    """
    Advisory list from `scsi learn score` (AUDIT/triage-model.json): hypotheses
    graded below Medium that the learned ranker rates likely real. It changes
    no tier or severity; it only says where a PoC attempt may be worth it.
    """
    data = _json(audit_dir / "triage-model.json", {})
    ids = data.get("second_look") if isinstance(data, dict) else None
    if not ids:
        return []
    by_id = {h.id: h for h in hypotheses}
    items = {it.get("id"): it for it in data.get("hypotheses", []) if isinstance(it, dict)}
    labels = finding_labels(hypotheses)
    lines = ["## Second look (advisory)", "",
             "Graded below Medium, but a ranker trained on earlier audits' official results rates these likely "
             f"real ({data.get('model', 'model')}). Advisory only: their tier and severity are unchanged.", ""]
    for hid in ids:
        if hid in by_id:
            h, item = by_id[hid], items.get(hid, {})
            lines.append(f"- [{labels[hid]}] `{hid}` {h.title} (p={item.get('probability')}; "
                         f"{'; '.join(item.get('why', []))})")
    return lines + [""]


def limitations_section(audit_dir: Path, hypotheses: list[Hypothesis], info: dict) -> list[str]:
    items = ["An automated review finds some bugs, not all. A clean result is not evidence that the code is secure, "
             "and Confirmed only means a test demonstrates the specific impact it asserts.",
             "Trusted roles are assumed to act as documented; attacks that need them to act maliciously are out of "
             "scope unless the documentation promises a limit."]
    if info.get("compiled") is False and not info.get("executed") and not _non_evm(info):
        items.append("The code did not compile: no proof of concept or fuzzing could run, so nothing could be "
                     "confirmed by execution.")
    if (audit_dir / "audit-map.json").exists() and (audit_dir / "coverage").exists():
        from scsi.audit.coverage import ledger
        try:
            table = ledger(audit_dir)
        except (OSError, ValueError, KeyError):
            table = {}
        # Scope = the files the system map covers (mappers are given the in-scope files only).
        mapped = {str(note.get("function", "")).rpartition(":")[0] for path in (audit_dir / "map").glob("*.json")
                  for note in _json(path, []) if isinstance(note, dict)}
        if mapped:
            table = {point: hunters for point, hunters in table.items() if point.rpartition(":")[0] in mapped}
        missed = [point for point, hunters in table.items() if not hunters]
        if missed:
            items.append(f"{len(missed)} of {len(table)} in-scope entry points were not examined by any specialist: "
                         + ", ".join(f"`{p}`" for p in missed[:8]) + (" ..." if len(missed) > 8 else ""))
    invariants = _json(audit_dir / "invariants.json", [])
    fuzzed = {r.get("invariant") for r in _json(audit_dir / "fuzz" / "results.json", []) if isinstance(r, dict)
              and r.get("status") not in {"skipped", "error"}}
    not_fuzzed = [i.get("id") for i in invariants if isinstance(i, dict) and i.get("testable") and i.get("id") not in fuzzed]
    if not_fuzzed:
        items.append(f"Testable invariants with no recorded fuzzing result: {', '.join(not_fuzzed)}.")
    partial = [r.get("invariant") for r in _json(audit_dir / "fuzz" / "results.json", [])
               if isinstance(r, dict) and r.get("status") == "partial"]
    if partial:
        items.append("Invariants fuzzed only in part (a case the property names, such as clearing the whole "
                     f"position, was not exercised): {', '.join(partial)}.")
    unproven = [h for h in hypotheses if h.tier == "likely" and h.final_severity in {"critical", "high", "medium"}]
    if unproven:
        labels = finding_labels(hypotheses)
        items.append("Reported without a passing proof of concept: " + ", ".join(labels[h.id] for h in unproven) + ".")
    ecosystem = (_json(audit_dir / "audit-map.json", {}) or {}).get("ecosystem")
    if ecosystem and ecosystem != "evm":
        items.append(f"Non-EVM codebase ({ecosystem}): the map comes from framework conventions rather than a compiler "
                     "AST, and fewer analyzers exist than for Solidity.")
    return ["", "## Limitations", ""] + [f"- {item}" for item in items]


def claims_section(audit_dir: Path) -> list[str]:
    """
    Client claim check (AUDIT/claims.json): each security property the project states, quoted with its
    source, and what the audit found. A founder reads this first, so it sits right after the summary.
    Entries: {"claim", "source", "result": holds|partly|broken|untested, "evidence": [ids or tests], "note"}.
    """
    claims = _json(audit_dir / "claims.json", [])
    rows = [c for c in claims if isinstance(c, dict) and c.get("claim")] if isinstance(claims, list) else []
    if not rows:
        return []
    word = {"holds": "Holds", "partly": "Partly", "broken": "Does not hold", "untested": "Not tested"}
    cell = lambda text: str(text or "").replace("|", "\\|").replace("\n", " ")
    lines = ["## Client claim check", "",
             "Each security property the project states, and what the audit found.", "",
             "| Claim | Source | Result | Evidence |", "|---|---|---|---|"]
    for c in rows:
        result = word.get(str(c.get("result", "untested")).lower(), "Not tested")
        note = f"{result}. {c['note']}" if c.get("note") else result
        evidence = ", ".join(str(e) for e in c.get("evidence") or []) or "-"
        lines.append(f"| {cell(c['claim'])} | {cell(c.get('source'))} | {cell(note)} | {cell(evidence)} |")
    return lines + [""]


def full_report(audit_dir: Path, project: str) -> tuple[str, list[str], list[Hypothesis], dict]:
    from scsi.audit.impact import load as load_impact

    hypotheses, errors = load_hypotheses(audit_dir)
    merged = merge(hypotheses)
    errors += apply_results(audit_dir, merged)
    info = provenance(audit_dir)
    from scsi.audit import recheck

    rows = recheck.classify(audit_dir, merged)
    summary = (executive_summary(merged) + [""] + claims_section(audit_dir)
               + recheck.render(rows).rstrip("\n").split("\n"))
    text = render_report(project, merged, load_impact(audit_dir), summary=summary,
                         lanes={row["id"]: row for row in rows})
    text += "\n".join(provenance_section(info) + research_section(audit_dir)
                      + second_look_section(audit_dir, merged) + limitations_section(audit_dir, merged, info)) + "\n"
    text += _invariant_section(audit_dir)
    return text, errors, merged, info
