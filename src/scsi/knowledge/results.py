"""
Contest results pasted from a platform's web app (issue, title, severity, finder, payout).

Platforms publish final payouts only in their web apps, so the user copies the
results page and this module

1. parses the paste (`parse`): a line-oriented state machine, configured per
   platform by a `Profile` (severity tokens, header count labels, footer keys).
   Rows copied from a table (tab-separated) are parsed too;
2. matches each result to the bank's findings of that contest (`import_results`):
   by issue number (from the finding URL), else by title similarity, with the
   finder's handle in the finding's credits and the severity as tie-breakers,
   and by elimination when one result and one finding are left per severity;
3. stores payout, finder, official severity and issue number in
   `contest_results` (one row per result and matched finding), contest-level
   facts in `contests`, and creates title-only findings for results the bank
   has no write-up for.

The payout is the rarity signal: an issue few wardens found pays most.
"""

import re
import sqlite3
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from scsi.config import kb_raw_root
from scsi.knowledge.dedup import jaccard, normalize_title, trigrams
from scsi.knowledge.store import as_json


@dataclass
class Profile:
    name: str
    firm: str
    # Severity token (exact line, case-sensitive) -> normalized severity.
    severities: dict[str, str]
    # Bank sources whose findings belong to this platform's contests.
    sources: tuple[str, ...]
    issue_url: str | None = None  # format(slug=, issue=)


_WORD_SEVERITIES = {"Critical": "critical", "High": "high", "Medium": "medium", "Low": "low",
                    "Informational": "info", "QA": "low", "Gas": "gas"}

PROFILES = {
    "sherlock": Profile("sherlock", "Sherlock", {"H": "high", "M": "medium", "L": "low", "I": "info"},
                        ("sherlock", "sherlock-reports"),
                        "https://github.com/sherlock-audit/{slug}-judging/issues/{issue}"),
    "code4rena": Profile("code4rena", "Code4rena",
                         {"H": "high", "M": "medium", "L": "low", "QA": "low", "G": "gas", **_WORD_SEVERITIES},
                         ("code4rena", "code4rena-reports")),
    "cantina": Profile("cantina", "Cantina",
                       {"C": "critical", "H": "high", "M": "medium", "L": "low", "I": "info", **_WORD_SEVERITIES},
                       ("cantina",)),
}

COUNT_LABELS = {"issues": "issues", "critical": "critical", "high": "high", "medium": "medium", "low": "low",
                "invalid": "invalid", "valid": "valid", "submissions": "issues", "findings": "issues"}
MONEY_RE = re.compile(r"^\$\s?([\d,]+(?:\.\d+)?)$")
POT_RE = re.compile(r"^\$?([\d,]+(?:\.\d+)?)\s*([A-Z]{2,6})?$")
DATE_RE = re.compile(r"^\d{1,2} [A-Z][a-z]{2} 20\d\d(?:, \d{1,2}:\d\d)?$")
COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$")
INT_RE = re.compile(r"^#?(\d{1,5})$")
FOOTER_START = {"Total Rewards", "Status", "Start Time", "End Time", "Judging Rules", "Leaderboard"}
MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), start=1)}


@dataclass
class Result:
    issue: int | None
    title: str
    severity: str           # normalized
    severity_label: str     # as pasted
    finder: str | None
    payout: float | None
    currency: str | None = "USD"


@dataclass
class ContestFacts:
    name: str | None = None
    counts: dict[str, int] = field(default_factory=dict)
    total_rewards: float | None = None
    currency: str | None = None
    nsloc: int | None = None
    start: str | None = None
    end: str | None = None
    commit: str | None = None
    roles: dict[str, str] = field(default_factory=dict)


@dataclass
class Parsed:
    platform: str
    facts: ContestFacts
    results: list[Result]
    warnings: list[str] = field(default_factory=list)


def _money(text: str) -> float | None:
    match = MONEY_RE.match(text)
    return float(match.group(1).replace(",", "")) if match else None


def _iso(date: str) -> str:
    day, month, rest = date.split(" ", 2)
    year, _, time = rest.partition(", ")
    return f"{year}-{MONTHS[month]:02d}-{int(day):02d}" + (f"T{time}" if time else "")


def parse(text: str, platform: str = "sherlock") -> Parsed:
    profile = PROFILES[platform]
    lines = [line.strip() for line in text.replace("\r", "").split("\n")]
    if any("\t" in line for line in lines):
        rows = _parse_tabular(lines, profile)
        if rows:
            return Parsed(platform, _parse_facts(lines), rows)
    lines = [line for line in lines if line]
    facts = _parse_facts(lines)
    results, warnings = [], []
    i = _results_start(lines)
    while i < len(lines):
        if lines[i] in FOOTER_START:
            break
        block = _result_at(lines, i, profile)
        if block is None:
            i += 1
            continue
        result, i = block
        results.append(result)
    if not results:
        warnings.append("no results recognised")
    graded = sum(1 for r in results if r.severity in {"critical", "high", "medium"})
    expected = sum(facts.counts.get(k, 0) for k in ("critical", "high", "medium"))
    if expected and graded != expected:
        warnings.append(f"header says {expected} critical/high/medium issues, parsed {graded}")
    return Parsed(platform, facts, results, warnings)


def _results_start(lines: list[str]) -> int:
    """Skip the header (title, description, "692 Issues 9 High ..." counts)."""
    start = 0
    for i, line in enumerate(lines):
        if line in {"Contest Results", "Results"}:
            start = i + 1
    i = start
    while i + 1 < len(lines) and INT_RE.match(lines[i].replace(",", "")) and lines[i + 1].lower() in COUNT_LABELS:
        i += 2
    return i


def _result_at(lines: list[str], i: int, profile: Profile) -> tuple[Result, int] | None:
    """issue number, title line(s), severity token, finder handle, optional $payout."""
    number = INT_RE.match(lines[i])
    if not number:
        return None
    for j in range(i + 2, min(i + 6, len(lines))):
        if lines[j] in profile.severities:
            title_lines = lines[i + 1: j]
            if any(INT_RE.match(t) or _money(t) is not None or t in profile.severities for t in title_lines):
                return None
            finder = lines[j + 1] if j + 1 < len(lines) and lines[j + 1] not in FOOTER_START else None
            if finder is not None and (_money(finder) is not None or INT_RE.match(finder)):
                finder = None
            end = j + 1 + (finder is not None)
            payout = _money(lines[end]) if end < len(lines) else None
            if payout is not None:
                end += 1
            return Result(int(number.group(1)), " ".join(title_lines), profile.severities[lines[j]],
                          lines[j], finder, payout), end
    return None


def _parse_tabular(lines: list[str], profile: Profile) -> list[Result]:
    """Rows copied from a table: issue, title, severity, finder, payout in any column order."""
    results = []
    for line in lines:
        cells = [c.strip() for c in line.split("\t") if c.strip()]
        if len(cells) < 3:
            continue
        issue = next((int(m.group(1)) for c in cells if (m := INT_RE.match(c))), None)
        severity = next((c for c in cells if c in profile.severities), None)
        payout = next((p for c in cells if (p := _money(c)) is not None), None)
        rest = [c for c in cells if not INT_RE.match(c) and c != severity and _money(c) is None]
        if severity is None or not rest:
            continue
        title = max(rest, key=len)
        finder = next((c for c in rest if c != title), None)
        results.append(Result(issue, title, profile.severities[severity], severity, finder, payout))
    return results


def _parse_facts(lines: list[str]) -> ContestFacts:
    facts = ContestFacts()
    lines = [line for line in lines if line]
    dates = []
    for i, line in enumerate(lines):
        nxt = lines[i + 1] if i + 1 < len(lines) else ""
        if INT_RE.match(line.replace(",", "")) and nxt.lower() in COUNT_LABELS and COUNT_LABELS[nxt.lower()] not in facts.counts:
            facts.counts[COUNT_LABELS[nxt.lower()]] = int(line.replace(",", ""))
        elif line == "Total Rewards" and (pot := POT_RE.match(nxt)):
            facts.total_rewards = float(pot.group(1).replace(",", ""))
            facts.currency = pot.group(2) or "USD"
        elif line.endswith(" nSLOC"):
            facts.nsloc = int(line.split()[0].replace(",", ""))
        elif DATE_RE.match(line):
            dates.append(_iso(line))
        elif COMMIT_RE.match(line) and not line.isdigit():
            facts.commit = line
        elif line in {"Lead Senior Watson", "Lead Judge", "Judge", "Lead Watson"} and nxt:
            facts.roles[line] = nxt
        elif line == "Leaderboard" and nxt:
            facts.name = re.sub(r"\s+-\s+[\d,]+.*$", "", nxt)
    if facts.name is None and len(lines) > 1 and lines[0] == "Contests":
        facts.name = lines[1]
    if dates:
        facts.start, facts.end = dates[0], dates[-1] if len(dates) > 1 else None
    return facts


# Matching ---------------------------------------------------------------------

ISSUE_URL_RE = re.compile(r"/issues/(\d+)\b")
FOUND_BY_RE = re.compile(r"^#+\s*Found by\s*\n(.+?)\n", re.MULTILINE | re.IGNORECASE)


def _handles(body: str) -> set[str]:
    found = FOUND_BY_RE.search(body or "")
    text = found.group(1) if found else (body or "")[:600]
    text = text.replace("\\_", "_")
    return {h.strip().lower() for h in re.split(r"[,\s]+", text) if h.strip()}


def contest_findings(conn: sqlite3.Connection, slug: str, profile: Profile) -> list[sqlite3.Row]:
    sources = ",".join("?" * len(profile.sources))
    rows = conn.execute(
        f"""
        SELECT f.uid, f.title, f.severity, f.url, f.body, d.source, d.external_id
        FROM findings f JOIN reports r ON r.id = f.report_id JOIN documents d ON d.id = r.document_id
        WHERE d.source IN ({sources}) AND (d.external_id = ? OR d.external_id LIKE ? OR f.url LIKE ?)
        """,
        (*profile.sources, slug, f"{slug}-%", f"%/{slug}-%"),
    ).fetchall()
    return rows


def _similarity(result: Result, row: sqlite3.Row) -> float:
    a, b = normalize_title(result.title), normalize_title(row["title"])
    words_a, words_b = set(a.split()), set(b.split())
    word_score = len(words_a & words_b) / max(1, min(len(words_a), len(words_b)))
    return max(jaccard(trigrams(a), trigrams(b)), 0.8 * word_score)


def match(results: list[Result], rows: list[sqlite3.Row]) -> list[tuple[Result, sqlite3.Row, str, float]]:
    """Match per source document: a result maps to at most one finding of each report."""
    by_document: dict[str, list[sqlite3.Row]] = {}
    for row in rows:
        by_document.setdefault(f"{row['source']}:{row['external_id']}", []).append(row)
    matches = []
    for findings in by_document.values():
        matches += _match_document(results, findings)
    return matches


def _match_document(results, findings):
    free_results = set(range(len(results)))
    free_findings = set(range(len(findings)))
    out = []
    issue_of = [int(m.group(1)) if (m := ISSUE_URL_RE.search(f["url"] or "")) else None for f in findings]

    for ri, result in enumerate(results):
        if result.issue is None:
            continue
        for fi in list(free_findings):
            if issue_of[fi] == result.issue:
                out.append((result, findings[fi], "issue-number", 1.0))
                free_results.discard(ri)
                free_findings.discard(fi)
                break

    handles = [_handles(f["body"]) for f in findings]
    pairs = []
    for ri in free_results:
        result = results[ri]
        for fi in free_findings:
            score = _similarity(result, findings[fi])
            finder = bool(result.finder and result.finder.lower() in handles[fi])
            same_severity = result.severity == findings[fi]["severity"]
            total = score + (0.2 if finder else 0) - (0 if same_severity else 0.25)
            pairs.append((total, score, finder, ri, fi))
    for total, _score, finder, ri, fi in sorted(pairs, reverse=True):
        if ri in free_results and fi in free_findings and total >= 0.45:
            out.append((results[ri], findings[fi], "title+finder" if finder else "title", round(total, 3)))
            free_results.discard(ri)
            free_findings.discard(fi)

    # Elimination: the platform lists every valid issue once, so when a
    # severity has as many unmatched results as unmatched findings and each
    # finder is credited on the finding, pair them by best title score.
    for severity in {results[ri].severity for ri in free_results}:
        rs = [ri for ri in free_results if results[ri].severity == severity]
        fs = [fi for fi in free_findings if findings[fi]["severity"] == severity]
        if not rs or len(rs) != len(fs):
            continue
        for _, ri, fi in sorted(((_similarity(results[ri], findings[fi]), ri, fi) for ri in rs for fi in fs),
                                reverse=True):
            if ri in free_results and fi in free_findings and results[ri].finder \
                    and results[ri].finder.lower() in handles[fi]:
                out.append((results[ri], findings[fi], "elimination+finder", 0.4))
                free_results.discard(ri)
                free_findings.discard(fi)
    return out


# Import -----------------------------------------------------------------------


def import_results(conn: sqlite3.Connection, parsed: Parsed, slug: str, raw_text: str | None = None,
                   dry_run: bool = False) -> dict:
    profile = PROFILES[parsed.platform]
    rows = contest_findings(conn, slug, profile)
    matches = match(parsed.results, rows)
    matched_ids = {id(result) for result, *_ in matches}
    unmatched = [r for r in parsed.results if id(r) not in matched_ids]
    summary = {
        "platform": parsed.platform, "contest": slug, "facts": asdict(parsed.facts),
        "results": len(parsed.results), "bank_findings": len(rows),
        "documents": sorted({f"{r['source']}:{r['external_id']}" for r in rows}),
        "matched": [{"issue": r.issue, "title": r.title, "severity": r.severity, "finder": r.finder,
                     "payout": r.payout, "uid": row["uid"], "bank_title": row["title"], "method": method,
                     "score": score} for r, row, method, score in matches],
        "created": [], "warnings": parsed.warnings,
    }
    if dry_run:
        summary["created"] = [asdict(r) for r in unmatched]
        return summary

    now = datetime.now(timezone.utc).isoformat()
    conn.execute("DELETE FROM contest_results WHERE platform = ? AND contest = ?", (parsed.platform, slug))
    for result, row, method, score in matches:
        _insert_result(conn, parsed.platform, slug, result, row["uid"], method, score, now)

    raw_path = _save_raw(parsed.platform, slug, raw_text)
    external_id = f"{parsed.platform}:{slug}"
    conn.execute("DELETE FROM documents WHERE source = 'contest-results' AND external_id = ?", (external_id,))
    if unmatched:
        summary["created"] = _create_title_only(conn, profile, slug, parsed, unmatched, raw_path, now)
    facts = parsed.facts
    conn.execute(
        """
        INSERT OR REPLACE INTO contests (platform, slug, name, total_rewards, currency, counts, nsloc,
                                         start_time, end_time, commit_ref, roles, raw_path, imported_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (parsed.platform, slug, facts.name, facts.total_rewards, facts.currency, as_json(facts.counts),
         facts.nsloc, facts.start, facts.end, facts.commit, as_json(facts.roles), raw_path, now),
    )
    conn.commit()
    return summary


def _insert_result(conn, platform, slug, result: Result, uid, method, score, now) -> None:
    conn.execute(
        """
        INSERT OR REPLACE INTO contest_results (finding_uid, platform, contest, issue_number, title, severity,
                                                severity_label, finder, payout, currency, match_method,
                                                match_score, imported_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (uid, platform, slug, result.issue, result.title, result.severity, result.severity_label, result.finder,
         result.payout, result.currency, method, score, now),
    )


def _save_raw(platform: str, slug: str, raw_text: str | None) -> str:
    path = kb_raw_root() / "contest-results" / f"{platform}__{slug}.txt"
    if raw_text is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(raw_text, encoding="utf-8")
    return str(path)


def _create_title_only(conn, profile, slug, parsed, results, raw_path, now) -> list[dict]:
    import hashlib

    date = parsed.facts.start[:10] if parsed.facts.start else (f"{slug[:7]}-01" if re.match(r"20\d\d-\d\d", slug) else None)
    doc_id = conn.execute(
        """
        INSERT INTO documents (source, external_id, url, title, licence, content_hash, raw_path, fetched_at,
                               parsed_with)
        VALUES ('contest-results', ?, ?, ?, 'user-pasted', ?, ?, ?, 'contest-results-1')
        """,
        (f"{parsed.platform}:{slug}", profile.issue_url.split("/issues")[0].format(slug=slug)
         if profile.issue_url else "", f"{profile.firm} {slug} results",
         hashlib.sha256(raw_path.encode()).hexdigest(), raw_path, now),
    ).lastrowid
    report_id = conn.execute(
        """
        INSERT INTO reports (document_id, firm, protocol, audit_type, report_date, date_method, audited_commit,
                             summary)
        VALUES (?, ?, ?, 'contest', ?, ?, ?, ?)
        """,
        (doc_id, profile.firm, parsed.facts.name or re.sub(r"^20\d\d-\d\d-", "", slug), date,
         "contest-start" if parsed.facts.start else "contest-month", parsed.facts.commit,
         "Title-only findings from the platform's published contest results."),
    ).lastrowid
    created = []
    for result in results:
        key = result.issue if result.issue is not None else hashlib.sha1(result.title.encode()).hexdigest()[:8]
        uid = f"contest-results:{parsed.platform}:{slug}:{key}"
        url = profile.issue_url.format(slug=slug, issue=result.issue) if profile.issue_url and result.issue else None
        body = (f"{result.title}\n\n(Title only: from {profile.firm}'s published contest results; "
                f"the bank has no write-up for this issue.)")
        finding_id = conn.execute(
            """
            INSERT OR REPLACE INTO findings (uid, report_id, local_id, title, severity_original, severity, validity,
                                             status, url, body, tags, tag_method)
            VALUES (?, ?, ?, ?, ?, ?, 'valid', 'title-only', ?, ?, ?, 'contest-results')
            """,
            (uid, report_id, f"#{result.issue}" if result.issue else None, result.title, result.severity_label,
             result.severity, url, body, as_json(["title-only"])),
        ).lastrowid
        conn.execute("INSERT INTO knowledge_fts (kind, ref_id, title, body, tags) VALUES ('finding', ?, ?, ?, ?)",
                     (finding_id, result.title, body, '["title-only"]'))
        _insert_result(conn, parsed.platform, slug, result, uid, "created-title-only", None, now)
        created.append({"uid": uid, **asdict(result)})
    return created


def payouts(conn: sqlite3.Connection, uid: str) -> list[dict]:
    return [dict(row) for row in conn.execute(
        "SELECT * FROM contest_results WHERE finding_uid = ? ORDER BY payout DESC", (uid,))]


def max_payouts(conn: sqlite3.Connection, uids: list[str]) -> dict[str, float]:
    if not uids:
        return {}
    rows = conn.execute(
        f"SELECT finding_uid, max(payout) FROM contest_results WHERE finding_uid IN ({','.join('?' * len(uids))}) "
        "GROUP BY finding_uid", uids)
    return {uid: payout for uid, payout in rows if payout is not None}


def read_input(path: str) -> str:
    import sys
    return sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
