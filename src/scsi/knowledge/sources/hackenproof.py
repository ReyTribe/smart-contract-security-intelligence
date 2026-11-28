"""
HackenProof's public audit portfolio (github.com/hackenproof-public/portfolio).

README.md holds one table row per engagement: company, completion date (DD.MM.YYYY), audit type and
report links. A link into `audits/` is a PDF in the repository; other rows link to a hackenproof.com
"audit program" page or say NDA. Only the PDFs carry findings: an audit-program page shows the
program's scope, rules and rewards but no submitted reports (checked 2026-11-28 without login or
JavaScript), so those rows are skipped, as are NDA rows, pentests, API (Web2) engagements and held-out
projects. Each PDF's blob sha from the GitHub tree is its version, so a re-sync skips unchanged files.

HackenProof is a crowdsourced security marketplace, a different firm from Hacken (whose reports are in
the x23 dataset). Reports use two templates:

- older contest summaries ("Valid Reports Statistics"): a findings list only, one entry per finding:
  `KINETIAC-148` / title lines / `Low 17.02.2025 Disclosed`.
- newer reports ("Audit Summary"): a findings list grouped under severity headers (`Critical`, `HIGH`,
  `Medium`, `LOW`, `None`), with the status fused onto titles (`ResolvedFunding fee claims ...`),
  optionally followed by one detail block per finding, opened either by
  `FINDING DETAILS` / title / `Report ID: CUS-1` / `Status:` / `Severity:` or by
  `ADIAUDIT-22 Title ...` / `CRITICAL` / `Target ...` / `Status:` / `Severity:`.

Findings with a detail block get description, impact, recommendation and proof of concept; list-only
findings keep the title, severity and status. Reports name researchers only per report ("Top hackers",
"Audited by"), never per finding, so `finders` stays empty. PDFs are untrusted data: text is extracted
and parsed, nothing in them is executed.
"""

import re
import time
from dataclasses import dataclass, field
from urllib.parse import unquote

import httpx

from scsi.knowledge.http import Http, blob_url, raw_url
from scsi.knowledge.markdown import ParsedFinding, find_date
from scsi.knowledge.pdftext import pdf_text
from scsi.knowledge.sources.audit_archive import clean_title, known_document_urls, url_key
from scsi.knowledge.sources.base import DocRef, ParsedDocument, ParsedReport, held_out, held_out_text
from scsi.knowledge.taxonomy import infer_categories, report_chains, report_language

REPO = "hackenproof-public/portfolio"
BRANCH = "main"
USER_AGENT = "scsi-knowledge-bank/1.0 (smart-contract security research; sequential, rate-limited)"
PAUSE = 1.0
# Reports are up to ~83 MB: allow slow reads; httpx applies the read timeout per chunk, not per file.
TIMEOUT = httpx.Timeout(60.0, read=600.0)
MIN_TEXT = 200  # characters: below this the PDF is images only (no text layer)
MAX_BODY = 20000
SKIP_MARK = "<!-- scsi:skip "


# README table -----------------------------------------------------------------------------------


@dataclass
class Row:
    number: str
    company: str
    date: str | None  # YYYY-MM-DD
    audit_type: str
    links: list[tuple[str, str]] = field(default_factory=list)  # (label, href)
    nda: bool = False


ROW_RE = re.compile(r"^\|\s*(\d+)\s*\|(.*)\|\s*$")
LINK_RE = re.compile(r"\[([^\]]*)\]\(([^)\s]+)\)")
DATE_RE = re.compile(r"^(\d{1,2})\.(\d{1,2})\.(\d{4})$")


def parse_readme(text: str) -> list[Row]:
    rows = []
    for line in text.splitlines():
        match = ROW_RE.match(line.strip())
        if not match:
            continue
        cells = [cell.strip() for cell in match.group(2).split("|")]
        if len(cells) < 4:
            continue
        company, date, audit_type, report = cells[0], cells[1], cells[2], "|".join(cells[3:])
        day = DATE_RE.match(date)
        links = [(re.sub(r"[^\w .&()-]", "", label).strip(), href) for label, href in LINK_RE.findall(report)]
        rows.append(Row(number=match.group(1), company=company,
                        date=f"{day.group(3)}-{int(day.group(2)):02d}-{int(day.group(1)):02d}" if day else None,
                        audit_type=audit_type, links=links, nda="NDA" in report and not links))
    return rows


def out_of_scope(row: Row) -> str | None:
    """Why a row is not a smart-contract or blockchain audit, or None when it is."""
    kind = row.audit_type.lower()
    if "pentest" in kind or "penetration" in kind:
        return "pentest"
    if re.search(r"\b(api|web2?|mobile|web app)\b", kind):
        return "Web2/API engagement"
    return None


@dataclass
class Plan:
    refs: list[DocRef]
    skipped: list[tuple[str, str]]  # (what, reason)


def plan(readme: str, tree: list[dict], known: set[str] | None = None) -> Plan:
    """Report PDFs to fetch, and every README row or PDF left out with the reason."""
    shas = {item["path"]: item.get("sha") for item in tree if item.get("path", "").lower().endswith(".pdf")}
    known = known or set()
    refs, skipped, linked = [], [], set()
    for row in parse_readme(readme):
        what = f"#{row.number} {row.company} ({row.audit_type})"
        if row.nda:
            skipped.append((what, "NDA"))
            continue
        pdfs = [(label, unquote(href)) for label, href in row.links if unquote(href).startswith("audits/")]
        linked.update(path for _, path in pdfs)
        reason = out_of_scope(row)
        if reason:
            skipped.append((what, reason))
            continue
        if not pdfs:
            skipped.append((what, "audit-program page only: findings are not public"))
            continue
        for label, path in pdfs:
            protocol = label if label and label.lower() != "report" else row.company
            if held_out(protocol) or held_out(row.company) or held_out(path):
                skipped.append((f"{what} {path}", "held-out project"))
                continue
            if path not in shas:
                skipped.append((f"{what} {path}", "PDF not in the repository tree"))
                continue
            url = blob_url(REPO, BRANCH, path)
            if url_key(url) in known:
                skipped.append((f"{what} {path}", "already held by another source"))
                continue
            refs.append(DocRef(external_id=path, fetch_url=raw_url(REPO, BRANCH, path), url=url,
                               title=f"HackenProof {row.audit_type}: {protocol}", version=shas[path],
                               extra={"company": row.company, "protocol": protocol, "date": row.date,
                                      "audit_type": row.audit_type, "row": row.number}))
    for path in sorted(set(shas) - linked):
        skipped.append((path, "not in the README table (no completion date or audit type)"))
    return Plan(refs, skipped)


# Report parser ----------------------------------------------------------------------------------

STATUS = r"Resolved|Informative|Disclosed|Acknowledged|Accepted|Fixed|Triaged|Paid|Duplicate|Open|Closed"
SEVERITY = r"Critical|High|Medium|Low|None|Informative|Informational"
ID_RE = re.compile(r"(?<![A-Za-z0-9])([A-Z][A-Z0-9]{2,15})-\s?(\d(?:\s?\d){0,4})(?![\d.])")
HEADER_RE = re.compile(rf"^(Critical|High|Medium|Low|None)(?:\s+(?:{STATUS}))*\s*$", re.IGNORECASE)
STRAY_RE = re.compile(rf"^(?:\d{{1,3}}|(?:{STATUS}))(?:\s*(?:\d{{1,3}}|{STATUS}))*$")
LIST_START_RE = re.compile(r"^(?:Findings list|FINDINGS LIST)$")
LIST_END_RE = re.compile(r"^(?:Vulnerability Details|FINDING DETAILS|Security [Rr]esearchers|Top hackers|About [Pp]roject|"
                         r"Conclusion|Disclaimer|HackenProof Disclaimer|Technical [Dd]isclaimer)$")
DETAILS_END_RE = re.compile(r"^(?:About [Pp]roject|HackenProof Disclaimer|Disclaimer|Technical [Dd]isclaimer|"
                            r"Security [Rr]esearchers|Top hackers)$")
NOISE_RE = re.compile(r"^(?:\d{1,3}|Private Security Audit|Audit Contest|Vulnerability Details|"
                      r"Expert crowdsourced security provider|Globally Trusted Cybersecurity Partner|"
                      r"ID Report name Severity Status|ID|Report name|Severity|Status)$")
TRAILING_SEVERITY_RE = re.compile(
    rf"^(.*?)\s*\b({SEVERITY})\b(?:\s*\(\d+\))?(?:\s+\d\d\.\d\d\.\d{{4}})?(?:\s+({STATUS}))?\s*$", re.IGNORECASE)
LEADING_STATUS_RE = re.compile(rf"^(?:{STATUS})(?=\S)")
TRAILING_STATUS_RE = re.compile(rf"(?:\s+(?:{STATUS}))+\s*$")
DETAIL_SEVERITY_RE = re.compile(r"^(CRITICAL|HIGH|MEDIUM|LOW|NONE)$")
GLUED_ID_RE = re.compile(rf"([A-Z][A-Z0-9]{{2,15}})-\s?(\d(?:\s?\d){{0,4}})\s+(?:{SEVERITY})\b")
CONTEST_MARK_RE = re.compile(r"Valid Reports Statistics|Signal-to-noise ratio|\b(?:Critical|Informative) - \d+")
CONTEST_END_RE = re.compile(r"^(?:Security [Rr]esearchers|Top hackers|Conclusion|Technical [Dd]isclaimer|Payment Statistics)$")
CONTEST_SEVERITY_RE = re.compile(
    rf"^(.*?)\s*\b({SEVERITY})\b(?:\s*\(\d+\))?(?:\s+\d\d\.\d\d\.\d{{4}})?(?:\s+({STATUS}))?\s*$")
FIELD_RE = re.compile(r"^(Status|Severity)\s*:\s*(.*)$", re.IGNORECASE)

# Section labels inside a finding's text, compared without spaces (PDF kerning splits words:
# "S teps to r ep r od u ce / Po C :"). A label stands alone on its line or is followed by a colon.
LABELS = {
    "description": "description", "summary": "description", "rootcause": "description",
    "vulnerabilitydetails": "description", "vulnerabilitydetail": "description", "details": "description",
    "bugdescription": "description",
    "impact": "impact",
    "recommendation": "recommendation", "recommendations": "recommendation", "remediation": "recommendation",
    "mitigation": "recommendation", "possiblefix/mitigation": "recommendation", "fix": "recommendation",
    "suggestedfix": "recommendation", "recommendedfix": "recommendation", "recommendedmitigation": "recommendation",
    "proofofconcept": "poc", "poc": "poc", "stepstoreproduce/poc": "poc", "stepstoreproduce": "poc",
    "validationsteps": "poc", "validationstep": "poc",
    "context": "location", "target": "location", "location": "location",
    "commentshistory": "status",
    "toolsused": "tools",
}


@dataclass
class Entry:
    local_id: str
    title: str = ""
    severity: str | None = None
    status: str | None = None
    body: list[str] = field(default_factory=list)


def _lines(text: str) -> list[str]:
    """Raw lines: trailing spaces are kept, since they tell a wrap at a word gap from a mid-word wrap."""
    return text.splitlines()


def _join(raw: list[str], narrow: bool = False) -> str:
    """
    Join wrapped title lines with a space. A line ending in `-` with no trailing space wrapped inside a
    hyphenated word ("Under-" / "collateralization"). In the narrow list columns of the older template
    (`narrow`), a line without a trailing space also wrapped mid-word ("LeaderViewChangeMess" / "age").
    """
    out, out_raw_space = "", False
    for line in raw:
        piece = line.strip()
        if not piece:
            continue
        glue = out and not out_raw_space and re.match(r"[a-z_]", piece) and (
            out.endswith("-") or (narrow and re.search(r"[A-Za-z_]$", out)))
        out += piece if glue or not out else " " + piece
        out_raw_space = line.endswith(" ")
    return re.sub(r"\s+", " ", out).strip()


def norm_id(prefix: str, number: str) -> str:
    return f"{prefix}-{number.replace(' ', '')}"


def severity_label(word: str | None) -> str | None:
    if not word:
        return None
    word = word.strip().lower()
    if word in ("none", "informative", "informational"):
        return f"Informational ({word.capitalize()})" if word != "informational" else "Informational"
    return word.capitalize()


def _list_entries(lines: list[str]) -> tuple[list[Entry], str | None]:
    """Entries of the findings list, and the ID prefix the report uses."""
    starts = [i for i, line in enumerate(lines) if LIST_START_RE.match(line.strip())]
    if not starts:
        return [], None
    contest = any(CONTEST_MARK_RE.search(line) for line in lines)
    end_re = CONTEST_END_RE if contest else LIST_END_RE
    region = []
    for line in lines[starts[-1] + 1:]:
        if end_re.match(line.strip()):
            break
        region.append(line)
    prefixes: dict[str, int] = {}
    for line in region:
        match = ID_RE.match(line.strip()) or GLUED_ID_RE.search(line.strip())
        if match:
            prefixes[match.group(1)] = prefixes.get(match.group(1), 0) + 1
    if not prefixes:
        return [], None
    prefix = max(prefixes, key=prefixes.get)
    line_id = re.compile(rf"^{prefix}-\s?(\d(?:\s?\d){{0,4}})(?![\d.])\s*(.*)$")
    glued_id = re.compile(rf"{prefix}-\s?(\d(?:\s?\d){{0,4}})\s+((?:{SEVERITY})\b.*)$")

    entries: list[Entry] = []
    raws: list[list[str]] = []
    header: str | None = None
    for line in region:
        stripped = line.strip()
        if not stripped:
            continue
        if not contest and HEADER_RE.match(stripped):
            header = HEADER_RE.match(stripped).group(1)
            continue
        match = line_id.match(stripped)
        glued = None if match else glued_id.search(stripped)
        if match or glued:
            found = match or glued
            entries.append(Entry(norm_id(prefix, found.group(1)), severity=None if contest else header))
            before = stripped[:glued.start()].strip() if glued else ""
            raws.append(([before + " "] if before else []) + ([found.group(2)] if found.group(2).strip() else []))
            continue
        if not entries or NOISE_RE.match(stripped) or (not contest and STRAY_RE.match(stripped)):
            continue
        raws[-1].append(line)

    for entry, raw in zip(entries, raws):
        if contest:
            _contest_entry(entry, raw)
        else:
            _summary_entry(entry, raw)
    return entries, prefix


def _contest_entry(entry: Entry, raw: list[str]) -> None:
    """Older template: title lines, a `Severity [date] [status]` line, then (sometimes) the finding's text."""
    lines = [line for line in raw if line.strip()]
    window = lines[:10]
    pick = next((i for i, line in enumerate(window) if CONTEST_SEVERITY_RE.match(line.strip())
                 and re.search(r"\d\d\.\d\d\.\d{4}", line)), None)
    if pick is None:
        pick = next((i for i, line in enumerate(window) if CONTEST_SEVERITY_RE.match(line.strip())), None)
    if pick is None:
        entry.title = _join(lines, narrow=True)
        return
    match = CONTEST_SEVERITY_RE.match(lines[pick].strip())
    entry.severity, entry.status = match.group(2), match.group(3)
    title_raw = lines[:pick] + ([match.group(1)] if match.group(1) else [])
    entry.title = _join(title_raw, narrow=True).strip(" -")
    entry.body = [line.strip() for line in lines[pick + 1:] if not NOISE_RE.match(line.strip())]


def _summary_entry(entry: Entry, raw: list[str]) -> None:
    """Newer template: severity from the group header or the row's tail; status words fused onto titles."""
    text = _join(raw)
    fused = LEADING_STATUS_RE.match(text)
    if fused:
        entry.status = fused.group(0)
        text = text[fused.end():].strip()
    # Table rows end in "Severity Status" ("... Low Resolved"); a lone trailing word may be part of the title.
    tail = TRAILING_SEVERITY_RE.match(text)
    if tail and tail.group(3):
        entry.severity = tail.group(2)
        entry.status = tail.group(3)
        text = tail.group(1)
    status = re.search(rf"(?:\s+|^)({STATUS})\s*$", text)
    if status:
        entry.status = entry.status or status.group(1)
    text = TRAILING_STATUS_RE.sub("", text).strip()
    lead = re.match(rf"^({SEVERITY})\s+({STATUS})\b\s*", text)
    if lead:
        entry.severity = lead.group(1)
        entry.status = entry.status or lead.group(2)
        text = text[lead.end():]
    entry.title = text.strip(" -")


def _detail_blocks(lines: list[str], prefix: str | None, ids: set[str]) -> dict[str, Entry]:
    """Detail blocks keyed by finding ID."""
    blocks: dict[str, Entry] = {}
    stripped = [line.strip() for line in lines]
    end = len(stripped)
    first = next((i for i, line in enumerate(stripped) if line in ("FINDING DETAILS", "Vulnerability Details")), None)
    if first is None:
        return blocks
    for i in range(first, len(stripped)):
        if DETAILS_END_RE.match(stripped[i]):
            end = i
            break
    region = lines[first:end]
    text = [line.strip() for line in region]

    # Layout 1: FINDING DETAILS / title lines / Report ID: X / Status: / Severity: (value may be on the next line)
    report_ids = [i for i, line in enumerate(text) if line.startswith("Report ID:")]
    if report_ids:
        heads = [i for i, line in enumerate(text) if line == "FINDING DETAILS"]
        for n, head in enumerate(heads):
            stop = heads[n + 1] if n + 1 < len(heads) else len(text)
            rid = next((i for i in range(head, stop) if text[i].startswith("Report ID:")), None)
            if rid is None:
                continue
            found = ID_RE.search(text[rid])
            if not found:
                continue
            entry = Entry(norm_id(found.group(1), found.group(2)), title=_join(region[head + 1:rid]))
            entry.body = _fields(entry, text[rid + 1:stop])
            blocks.setdefault(entry.local_id, entry)
        return blocks

    # Layout 2: `PREFIX-N Title ...` (title wraps; ends at a severity line or a trailing severity word)
    if not prefix:
        return blocks
    start_re = re.compile(rf"^{prefix}-\s?(\d(?:\s?\d){{0,4}})\s+(\S.*)$")
    starts = []
    for i, line in enumerate(text):
        match = start_re.match(line)
        if not match:
            continue
        # A block opens with its title, then a severity line, `Target ...` or `Status:` within a few lines.
        ahead = text[i:i + 7]
        if norm_id(prefix, match.group(1)) in ids or any(
                DETAIL_SEVERITY_RE.match(x) or x.startswith(("Target", "Status:")) for x in ahead[1:]):
            starts.append((i, norm_id(prefix, match.group(1))))
    for n, (head, local_id) in enumerate(starts):
        stop = starts[n + 1][0] if n + 1 < len(starts) else len(text)
        title_raw = [region[head].split(None, 1)[1] if len(region[head].split(None, 1)) > 1 else ""]
        cursor = head + 1
        severity = None
        last = re.search(r"\s(CRITICAL|HIGH|MEDIUM|LOW|NONE)\s*$", title_raw[0])
        while not last and cursor < stop and cursor - head <= 5:
            line = text[cursor]
            if DETAIL_SEVERITY_RE.match(line):
                severity = line
                cursor += 1
                break
            if line.startswith(("Target", "Status:", "Severity:")):
                break
            title_raw.append(region[cursor])
            last = re.search(r"\s(CRITICAL|HIGH|MEDIUM|LOW|NONE)\s*$", line)
            cursor += 1
        title = _join(title_raw)
        tail = re.search(r"\s(CRITICAL|HIGH|MEDIUM|LOW|NONE)\s*$", title)
        if tail:
            severity, title = tail.group(1), title[:tail.start()]
        entry = Entry(local_id, title=title.strip(), severity=severity)
        entry.body = _fields(entry, text[cursor:stop])
        blocks.setdefault(local_id, entry)
    return blocks


def _fields(entry: Entry, body: list[str]) -> list[str]:
    """Take the first Status: and Severity: fields (the value may sit on the next line); return the rest."""
    out: list[str] = []
    seen: set[str] = set()
    i = 0
    while i < len(body):
        line = body[i]
        match = FIELD_RE.match(line)
        if match and match.group(1).lower() not in seen:
            key, value = match.group(1).lower(), match.group(2).strip()
            if not value and i + 1 < len(body) and re.fullmatch(rf"(?:{SEVERITY}|{STATUS})", body[i + 1], re.IGNORECASE):
                value = body[i + 1]
                i += 1
            if key == "severity" and re.match(rf"(?:{SEVERITY})\b", value, re.IGNORECASE):
                entry.severity = re.match(rf"({SEVERITY})", value, re.IGNORECASE).group(1)
            elif key == "status" and value:
                entry.status = value.split()[0]
            seen.add(key)
            i += 1
            continue
        if not NOISE_RE.match(line):
            out.append(line)
        i += 1
    return out


def _sections(body: list[str]) -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current = "description"
    for line in body:
        squashed = re.sub(r"\s+", "", line)
        label, rest = None, ""
        target = re.match(r"^Target\s+(https?://\S+)\s*$", line)
        if target:
            sections.setdefault("location", []).append(target.group(1))
            continue
        if ":" in squashed:
            head, _, after = line.partition(":")
            key = re.sub(r"\s+", "", head).lower()
            if key in LABELS and len(head) <= 40:
                label, rest = LABELS[key], after.strip()
        if label is None and squashed.lower() in LABELS and len(line) <= 40:
            label = LABELS[squashed.lower()]
        if label:
            current = label
            if rest:
                sections.setdefault(current, []).append(rest)
            continue
        sections.setdefault(current, []).append(line)
    return {key: "\n".join(value).strip() for key, value in sections.items() if "\n".join(value).strip()}


SPLIT_CAPITAL_RE = re.compile(r"(?<![\w-])([B-HJ-Z]) ([a-z]{2,})")


def hp_title(title: str) -> str:
    """One clean line: kerning splits drawn by the PDF font joined ("C onfig" -> "Config"), bold markers dropped."""
    title = re.sub(r"\*\*|__", "", title)
    return clean_title(SPLIT_CAPITAL_RE.sub(r"\1\2", title))


def parse_hackenproof(text: str, url: str | None) -> list[ParsedFinding]:
    lines = _lines(text)
    entries, prefix = _list_entries(lines)
    ids = {entry.local_id for entry in entries}
    details = _detail_blocks(lines, prefix, ids)
    order = [entry.local_id for entry in entries] + [key for key in details if key not in ids]
    listed = {entry.local_id: entry for entry in entries}

    findings = []
    for local_id in order:
        item, detail = listed.get(local_id), details.get(local_id)
        title = hp_title((detail.title if detail and detail.title else "") or (item.title if item else ""))
        if not title or title.lower() == "content is hidden":
            continue
        severity = severity_label((detail.severity if detail and detail.severity else None)
                                  or (item.severity if item else None))
        if not severity:
            continue
        status = (detail.status if detail and detail.status else None) or (item.status if item else None)
        body_lines = detail.body if detail else (item.body if item else [])
        sections = _sections(body_lines)
        header = [f"Severity: {severity}"] + ([f"Status: {status}"] if status else [])
        body = "\n".join([f"# {title}", *header, "", *body_lines]).strip()
        findings.append(ParsedFinding(
            local_id=local_id,
            severity_original=severity,
            title=title,
            body=body[:MAX_BODY],
            url=url,
            description=sections.get("description"),
            impact=sections.get("impact"),
            recommendation=sections.get("recommendation"),
            poc=sections.get("poc"),
            team_response=sections.get("status"),
            location=(sections.get("location") or "")[:500] or None,
            status=status,
            source_tags=[] if body_lines else ["list-only"],
        ))
    return findings


# Source -----------------------------------------------------------------------------------------

COVER_LANGUAGE_RE = re.compile(r"^(?:Audit Type|LANGUAGE|Smart Contracts code language|Technology)\s*\n\s*([A-Za-z+]+)",
                               re.MULTILINE)
LANGUAGES = {"solidity", "vyper", "move", "rust", "cairo", "go", "func", "tact", "noir", "circom"}


def cover_language(text: str) -> str | None:
    """The language the report's cover page states ("Audit Type / Solidity"), when it is a known one."""
    match = COVER_LANGUAGE_RE.search(text[:3000])
    word = match.group(1).lower() if match else None
    return word if word in LANGUAGES else None


AUDIT_TYPES = {"curated private audit": "private", "audit contest": "contest", "perp audit contest": "contest"}


def audit_type(kind: str | None) -> str:
    kind = (kind or "").lower()
    if kind in AUDIT_TYPES:
        return AUDIT_TYPES[kind]
    return "contest" if "contest" in kind or "dualdefense" in kind else "private"


class HackenProofSource:
    name = "hackenproof"
    licence = "none-declared (HackenProof public portfolio; provenance URL kept)"
    version = "1"
    workers = 1

    _last = 0.0

    def _wait(self) -> None:
        wait = PAUSE - (time.monotonic() - HackenProofSource._last)
        if wait > 0:
            time.sleep(wait)
        HackenProofSource._last = time.monotonic()

    def discover(self, http: Http):
        readme = http.raw(REPO, BRANCH, "README.md") or ""
        tree = http.github_tree(REPO, BRANCH)
        result = plan(readme, tree, known_document_urls(self.name))
        for what, reason in result.skipped:
            print(f"  [{self.name}] skip {what}: {reason}")
        print(f"  [{self.name}] {len(result.refs)} report PDFs in scope, {len(result.skipped)} rows/files skipped")
        yield from result.refs

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        self._wait()
        response = http.request("GET", ref.fetch_url, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
        HackenProofSource._last = time.monotonic()
        if response is None:
            return None
        if response.content[:5] != b"%PDF-":
            return f"{SKIP_MARK}not a PDF -->\n"
        text = pdf_text(response.content)
        if len(text.strip()) < MIN_TEXT:
            return f"{SKIP_MARK}image-only PDF (no text layer; OCR needed) -->\n"
        if held_out_text(text):
            return f"{SKIP_MARK}held-out evaluation project -->\n"
        return text

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        if content.startswith(SKIP_MARK):
            return ParsedDocument()
        findings = parse_hackenproof(content, ref.url)
        date, method = ref.extra.get("date"), "readme-completion"
        if not date:
            date = find_date(content[:4000])
            method = "text" if date else None
        protocol = ref.extra.get("protocol") or ref.title
        categories = infer_categories(f"{protocol}\n{content[:8000]}")
        scope = re.search(r"github\.com/\s*([\w.-]+/\s*[\w.-]+)", content[:6000])
        return ParsedDocument(reports=[ParsedReport(
            firm="HackenProof",
            protocol=protocol,
            findings=findings,
            categories=categories,
            category_method="keyword-v1" if categories else None,
            chains=report_chains(content),
            language=report_language(content, cover_language(content)),
            audit_type=audit_type(ref.extra.get("audit_type")),
            report_date=date,
            date_method=method,
            scope_repo=re.sub(r"\s+", "", scope.group(1)) if scope else None,
            validity="valid",
        )])
