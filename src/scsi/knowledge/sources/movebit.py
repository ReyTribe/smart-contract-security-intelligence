"""
MoveBit's sampled audit reports (github.com/movebit/Sampled-Audit-Reports): 29 PDFs of Sui, Aptos and
Starcoin audits, 2022 to 2024. No licence is declared; the reports are published by MoveBit with client
consent, and every finding keeps the report's GitHub URL.

This source owns MoveBit reports: the move-vuln-db source (synced after it) skips database entries whose
report is already here, so a MoveBit report counts once.

MoveBit uses two layouts. Both write each finding as a labelled block in report order:

    Severity: Major                       (Critical / Major / Medium / Minor / Informational)
    Status: Fixed
    Code Location: lending_core/sources/logic.move#L89      (or "Commit: ..." first)
    Descriptions: ...
    Suggestion: ...
    Resolution: ...                       (or "Confirmed: ...")

- 2023+: a summary table "ID Title Severity Status" (`POOL-01 Missing Permission Validation Critical Fixed`,
  the title may wrap) and finding headings `POOL-01 Missing Permission Validation`.
- 2022 to early 2023: no table; headings `5.1 Title` in the findings section.

pypdf often emits a page's finding heading after the body text it heads, so headings cannot mark block
boundaries. The `Severity:` lines can: they come in report order. Titles come from the summary table (or
the numbered headings) in the same order, and a report is only accepted when the two agree: the same
number of findings and, with a table, the same severity for at least 80% of them (a few reports rate a
finding differently in the table and in its section; the section's rating is kept). Otherwise the report
yields nothing. Image-only PDFs (three Starcoin reports, MoveDID and Transit Finance have no text layer)
yield nothing too.

Fetching is sequential, about one request per second. Downloaded PDFs are parsed as text, never executed.
"""

import re
import threading
import time
from pathlib import PurePosixPath

from scsi.knowledge.http import Http, blob_url, raw_url
from scsi.knowledge.markdown import ParsedFinding, find_date
from scsi.knowledge.pdftext import pdf_text
from scsi.knowledge.sources.base import DocRef, ParsedDocument, ParsedReport, held_out, held_out_text
from scsi.knowledge.taxonomy import infer_categories, report_chains


REPO = "movebit/Sampled-Audit-Reports"
BRANCH = "main"
MIN_INTERVAL = 1.0
MAX_BODY = 20000
FIRM = "MoveBit"

# Parser quality gate (>= 80% of the reports yield findings; 10 spot-checked findings have the right
# title, severity and boundaries). See the module docstring of tests/test_move_sources.py for the result.
GATE_PASSED = True

SEVERITIES = {"critical": "Critical", "major": "High (Major)", "medium": "Medium", "minor": "Low (Minor)",
              "informational": "Informational", "info": "Informational"}
SEV_WORDS = r"Critical|Major|Medium|Minor|Informational|Info"
SEVERITY_RE = re.compile(rf"^Severity\s*:\s*({SEV_WORDS})\b", re.IGNORECASE)
TABLE_HEAD_RE = re.compile(r"^ID\s+Title\s+Severity\s+Status\b")
ID = r"[A-Z][A-Z0-9_]{0,15}(?:-[A-Z0-9_]{1,10})?-\d{1,3}"
ROW_START_RE = re.compile(rf"^({ID})\s+(\S.*)$")
STATUS = r"Fixed|Partially Fixed|Acknowledged|Confirmed|Pending|Mitigated|Resolved|Declined|Won'?t Fix|Unresolved"
ROW_END_RE = re.compile(rf"^(.*?)\s*\b({SEV_WORDS})\s+({STATUS})\s*$", re.IGNORECASE)
NUMBERED_RE = re.compile(r"^(\d{1,2})\.(\d{1,3})\s+(\S.*)$")
FINDINGS_HEAD_RE = re.compile(r"^(\d{1,2})\s+Findings\s*$")
SECTION_HEAD_RE = re.compile(r"^\d{1,2}\s+(?:Findings|Participant Process|Summary(?: of Findings)?|Methodology|"
                             r"MoveBit Audit Break ?Down)\s*$")
TOTAL_RE = re.compile(r"^Total\s+(\d{1,3})\b")
NOISE_RE = re.compile(r"^(?:MoveBit|●|•|\d{1,3}|\d{1,3}/\d{1,3}|https://twitter\.com/movebit_|contact@movebit\.xyz)$")
END_RE = re.compile(r"^(?:\d{1,2}\s+)?Appendix\b|^Issue Level$|^Disclaimer\b|^The following are the SHA1 hashes|"
                    rf"^(?:{SEV_WORDS}) issues (?:are|is)\b", re.IGNORECASE)
LABEL_RE = re.compile(r"^(Severity|Status|Code Locations?|Commit|Descriptions?|Suggestions?|Recommendations?|"
                      r"Resolution|Confirmed|Impact|Proof of Concept|Attack Scenario)\s*:\s*(.*)$", re.IGNORECASE)
LABEL_ALIASES = {"descriptions": "description", "suggestion": "recommendation", "suggestions": "recommendation",
                 "recommendations": "recommendation", "code locations": "code location", "confirmed": "resolution"}
NAME_NOISE_RE = re.compile(r"(?:-(?:Aptos|Sui))?(?:-Smart)?(?:-Contracts?)?(?:-Audit)?(?:-Report)?$", re.IGNORECASE)


def normalise_severity(word: str) -> str:
    """MoveBit's scale on the bank's: Major -> "High (Major)", Minor -> "Low (Minor)"."""
    return SEVERITIES.get(word.strip().lower(), word.strip().capitalize())


def protocol_from_path(path: str) -> str:
    """`reports/Navi-Smart-Contract-Audit-Report.pdf` -> "Navi"."""
    stem = PurePosixPath(path).stem
    name = NAME_NOISE_RE.sub("", stem) or stem
    return name.replace("-", " ").strip()


def _clean(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip() and not NOISE_RE.match(line.strip())]


def summary_rows(lines: list[str]) -> list[dict]:
    """
    Rows of the "ID Title Severity Status" table, in order. Titles may wrap over several lines, and pypdf
    can emit the rows of a page after the finding blocks drawn on it, so rows are read up to the end.
    """
    start = next((i for i, line in enumerate(lines) if TABLE_HEAD_RE.match(line)), None)
    if start is None:
        return []
    rows: list[dict] = []
    seen: set[tuple[str, str]] = set()
    current: dict | None = None
    for line in lines[start + 1:]:
        match = ROW_START_RE.match(line)
        if match:
            current = {"id": match.group(1), "parts": [match.group(2)]}  # a new row (or a finding heading)
        elif current is None:
            continue  # page furniture between rows ("3 Participant Process", role descriptions)
        else:
            current["parts"].append(line)
        joined = re.sub(r"Informatio\s*n\s*al\b", "Informational", " ".join(current["parts"]))
        end = ROW_END_RE.match(joined)
        if end:
            key = (current["id"], end.group(1).strip())
            if key not in seen:
                seen.add(key)
                rows.append({"id": current["id"], "title": end.group(1).strip(), "severity": end.group(2),
                             "status": end.group(3)})
            current = None
        elif len(current["parts"]) > 6:
            current = None  # a finding heading, not a table row
    return rows


def numbered_headings(lines: list[str]) -> list[str]:
    """`5.1 Title` headings of the findings section (2022 layout), wrapped titles joined, in order."""
    section = next((m.group(1) for line in lines if (m := FINDINGS_HEAD_RE.match(line))), None)
    if section is None:
        return []
    titles: list[str] = []
    for index, line in enumerate(lines):
        match = NUMBERED_RE.match(line)
        if not match or match.group(1) != section:
            continue
        title = match.group(3).strip()
        nxt = lines[index + 1] if index + 1 < len(lines) else ""
        # A heading that fills the line wraps: the next line continues it unless it is a label or heading.
        if len(line) >= 65 and nxt and not (LABEL_RE.match(nxt) or NUMBERED_RE.match(nxt) or END_RE.match(nxt)):
            title = f"{title} {nxt}"
        titles.append(re.sub(r"\s+", " ", title).strip())
    return titles


def _blocks(lines: list[str]) -> list[list[str]]:
    """The finding blocks: from each `Severity:` line to the next one (the last stops at the appendix)."""
    starts = [i for i, line in enumerate(lines) if SEVERITY_RE.match(line)]
    blocks = []
    for number, start in enumerate(starts):
        end = starts[number + 1] if number + 1 < len(starts) else len(lines)
        block = lines[start:end]
        if number + 1 == len(starts):
            stop = next((i for i, line in enumerate(block) if END_RE.match(line)), len(block))
            block = block[:stop]
        blocks.append(block)
    return blocks


def _sections(block: list[str], headings: set[str]) -> dict[str, str]:
    """Labelled sections of a block. A section stops at the next label or at a stray finding heading."""
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in block:
        label = LABEL_RE.match(line)
        if label:
            key = re.sub(r"\s+", " ", label.group(1).lower())
            current = LABEL_ALIASES.get(key, key)
            sections.setdefault(current, [])
            if label.group(2).strip():
                sections[current].append(label.group(2).strip())
            continue
        if SECTION_HEAD_RE.match(line):
            continue  # "4 Findings" drawn inside a block
        if line in headings or END_RE.match(line):
            # A heading drawn out of order. A sentence cut by it continues after it; after a finished
            # sentence, what follows may belong to another finding (code drawn later on the page).
            last = sections[current][-1] if current and sections.get(current) else ""
            if not last or re.search(r"[.:;!?)]$", last) or END_RE.match(line):
                current = None
            continue
        if current:
            sections[current].append(line)
    return {key: "\n".join(value).strip() for key, value in sections.items() if "\n".join(value).strip()}


def _heading_lines(lines: list[str], titles: list[tuple[str, str]]) -> set[str]:
    """The lines that draw finding headings (incl. their wrapped tails), so section text can skip them."""
    marks: set[str] = set()
    starts = {f"{local_id} {title}".split()[0] for local_id, title in titles}
    for index, line in enumerate(lines):
        if ROW_START_RE.match(line) and line.split()[0] in starts or NUMBERED_RE.match(line):
            marks.add(line)
            for title in (t for _, t in titles):
                head = re.sub(r"\s+", " ", line.split(" ", 1)[-1]).strip()
                if title.startswith(head) and title != head and index + 1 < len(lines):
                    marks.add(lines[index + 1])
    return marks


def parse_movebit(text: str, url: str | None) -> list[ParsedFinding]:
    lines = _clean(text)
    blocks = _blocks(lines)
    if not blocks:
        return []
    block_severities = [SEVERITY_RE.match(block[0]).group(1).lower() for block in blocks]

    rows = summary_rows(lines)
    if rows:
        agree = sum(row["severity"].lower() == severity for row, severity in zip(rows, block_severities))
        if len(rows) != len(blocks) or agree < 0.8 * len(blocks):
            return []  # table and blocks disagree: titles would land on the wrong findings
        titles = [(row["id"], row["title"]) for row in rows]
        statuses = [row["status"] for row in rows]
    else:
        headings = numbered_headings(lines)
        total = next((int(m.group(1)) for line in lines if (m := TOTAL_RE.match(line))), None)
        if len(headings) != len(blocks) or (total is not None and total != len(blocks)):
            return []
        titles = [(f"{index}", title) for index, title in enumerate(headings, start=1)]
        statuses = [None] * len(blocks)

    marks = _heading_lines(lines, titles)
    findings = []
    for (local_id, title), status, block in zip(titles, statuses, blocks):
        sections = _sections(block, marks)
        severity = normalise_severity(SEVERITY_RE.match(block[0]).group(1))
        status = status or sections.get("status", "").split("\n")[0] or None
        body_lines = [line for line in block if line not in marks and not SECTION_HEAD_RE.match(line)]
        body = "\n".join([f"# {local_id} {title}", *body_lines]).strip()
        findings.append(ParsedFinding(
            local_id=local_id if not local_id.isdigit() else f"MB-{local_id}",
            severity_original=severity,
            title=re.sub(r"\s+", " ", title).strip().rstrip(" .")[:300],
            body=body[:MAX_BODY],
            url=url,
            description=sections.get("description"),
            impact=sections.get("impact"),
            recommendation=sections.get("recommendation"),
            poc=sections.get("proof of concept"),
            team_response=sections.get("resolution"),
            location=sections.get("code location"),
            status=_status(status),
        ))
    return findings


def _status(raw: str | None) -> str | None:
    text = (raw or "").lower()
    if "partially" in text:
        return "partially_fixed"
    if "fixed" in text or "resolved" in text or "mitigated" in text:
        return "fixed"
    if "acknowledg" in text or "confirmed" in text or "pending" in text:
        return "acknowledged"
    return None


def platform_chains(text: str, path: str) -> list[str]:
    """Chains from the report (`Platform Sui`, repeated mentions) or, failing that, the file name."""
    chains = [chain for chain in report_chains(text) if chain in ("sui", "aptos")]
    platform = re.search(r"^Platform\s+(Sui|Aptos|Starcoin)\b", text, re.M | re.IGNORECASE)
    if platform and platform.group(1).lower() not in chains:
        chains.insert(0, platform.group(1).lower())
    lowered = path.lower()
    for chain in ("sui", "aptos", "starcoin"):
        if not chains and re.search(rf"\b{chain}\b", lowered.replace("-", " ")):
            chains.append(chain)
    return chains


class MoveBitSource:
    name = "movebit"
    licence = "none-declared (published by MoveBit; report URL kept)"
    version = "1"
    workers = 1

    _lock = threading.Lock()
    _last = 0.0

    def _get(self, http: Http, url: str):
        with self._lock:
            wait = MIN_INTERVAL - (time.monotonic() - MoveBitSource._last)
            if wait > 0:
                time.sleep(wait)
            try:
                return http.request("GET", url)
            finally:
                MoveBitSource._last = time.monotonic()

    def discover(self, http: Http):
        if not GATE_PASSED:
            print(f"  [{self.name}] parser incomplete (failed the quality gate): nothing is ingested")
            return
        from scsi.knowledge.sources.audit_archive import known_document_urls, url_key

        known = known_document_urls(self.name)
        counts = {"reports": 0, "held-out": 0, "already in bank": 0}
        for item in http.github_tree(REPO, BRANCH):
            path = item["path"]
            if not (path.startswith("reports/") and path.lower().endswith(".pdf")):
                continue
            counts["reports"] += 1
            if held_out(PurePosixPath(path).stem):
                counts["held-out"] += 1
                continue
            url = blob_url(REPO, BRANCH, path)
            if url_key(url) in known:
                counts["already in bank"] += 1
                continue
            yield DocRef(external_id=path, fetch_url=raw_url(REPO, BRANCH, path), url=url,
                         title=PurePosixPath(path).stem.replace("-", " "),
                         version=item.get("sha"),  # git blob sha: unchanged files are not refetched
                         extra={"protocol": protocol_from_path(path)})
        print(f"  [{self.name}] " + ", ".join(f"{key} {value}" for key, value in counts.items()))

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        response = self._get(http, ref.fetch_url)
        if response is None or response.content[:5] != b"%PDF-":
            return None
        text = pdf_text(response.content)
        if held_out_text(text):
            return None  # cites an evaluation contest: never let it into the knowledge bank
        return text

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        if not GATE_PASSED:
            return ParsedDocument()
        findings = parse_movebit(content, ref.url)
        date = find_date(content[:6000])
        categories = infer_categories(f"{ref.extra.get('protocol') or ''}\n{content[:6000]}")
        return ParsedDocument(reports=[ParsedReport(
            firm=FIRM,
            protocol=ref.extra.get("protocol") or protocol_from_path(ref.external_id),
            findings=findings,
            categories=categories,
            category_method="keyword-v1" if categories else None,
            chains=platform_chains(content, ref.external_id),
            language="move",
            audit_type="private",
            report_date=date,
            date_method="text" if date else None,
            validity="valid",
        )])
