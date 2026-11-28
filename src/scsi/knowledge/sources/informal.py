"""
Informal Systems audit reports (github.com/informalsystems/audits, <Project>/*.pdf).

Licence: Apache-2.0 (the repository's LICENSE; GitHub reports apache-2.0). Attribution is kept
through each finding's report URL.

Informal audits the Cosmos stack and other L1 infrastructure: CometBFT/Tendermint forks,
Cosmos SDK modules, IBC, Celestia, Namada, dYdX, Osmosis, Neutron, Stride, Babylon, Espresso,
the XRPL EVM sidechain. Only the PDF reports are read (the IBC-GO/Injective markdown pages repeat
their PDFs; the few markdown-only reports are skipped).

The layout changed over the years, but every finding has a title line followed by optional
fields (ID, Severity, Impact, Exploitability, Type, Status, Involved artifacts) and then a
"Description" section, later "Problem Scenarios", "Recommendation", "Status Update". 2025+:

    Vesting Schedule Not Updated on Reward Claim After Unbonding
    ID IF-FINDING-002
    Severity High
    ...
    Description
"""

import re
from collections import Counter
from pathlib import PurePosixPath

from scsi.knowledge.http import Http, blob_url, raw_url
from scsi.knowledge.markdown import ParsedFinding, find_date
from scsi.knowledge.pdftext import pdf_text
from scsi.knowledge.sources.base import DocRef, ParsedDocument, ParsedReport, held_out


REPO = "informalsystems/audits"
BRANCH = "main"
FIRM = "Informal Systems"
CHAIN_BY_FOLDER = {"anoma": "namada", "interlay": "polkadot", "ripple": "xrpl", "espresso": "ethereum",
                   "agoric": "agoric", "apex": "cardano", "babylon": "bitcoin"}
SKIP_PDF_RE = re.compile(r"scope|model\.pdf$", re.IGNORECASE)

NOISE_RE = re.compile(r"^(?:©\s*\d{4}.*Informal Systems.*|\d{1,3}|Findings|•|-|\s*)$")
LABEL_RE = re.compile(r"^(Description|Problem Scenarios?|Problem|Recommendations?|Status Update|Status|"
                      r"Threat|Impact|Exploit Scenario|Fix|Resolution)\s*:?$", re.IGNORECASE)
FIELD_RE = re.compile(r"^(ID|Severity|Impact|Exploitability|Type|Status|Involved artifacts|Issue|Likelihood|"
                      r"Difficulty|Category)\b[:\s]*(.*)$", re.IGNORECASE)
SEVERITY_VALUE_RE = re.compile(r"\b(Critical|High|Medium|Low|Informational|Info)\b", re.IGNORECASE)
LANGUAGE_RES = [("go", re.compile(r"\b[\w/.-]+\.go\b")), ("rust", re.compile(r"\b[\w/.-]+\.rs\b")),
                ("solidity", re.compile(r"\b[\w/.-]+\.sol\b"))]


def _is_title(line: str) -> bool:
    line = line.strip()
    return (3 < len(line) < 140 and not NOISE_RE.match(line) and not FIELD_RE.match(line)
            and not LABEL_RE.match(line) and not line.startswith(("•", "-", "|", "http"))
            and not re.search(r"\.{5,}", line) and not line.endswith((",", ";", ":"))
            and not re.match(r"^(?:Issues?\s*/\s*PRs?|PRs?|Issues?|Links?|References?)\b", line, re.IGNORECASE))


def parse_findings(text: str, url: str) -> list[ParsedFinding]:
    lines = [line.rstrip() for line in text.splitlines()]
    # Skip the table of contents: findings start after the last dotted-leader line.
    start = max((i for i, line in enumerate(lines) if re.search(r"\.{8,}\s*\d+\s*$", line)), default=0)
    starts = []  # (title index, description index, fields)
    for index in range(start, len(lines)):
        if not re.match(r"^Description\s*:?$", lines[index].strip(), re.IGNORECASE):
            continue
        fields: dict[str, str] = {}
        cursor = index - 1
        while cursor > start and index - cursor < 40:
            line = lines[cursor].strip()
            field = FIELD_RE.match(line)
            if field:
                fields.setdefault(field.group(1).lower(), field.group(2).strip())
            elif _is_title(line) and not re.search(r"\.(?:go|rs|sol|md|proto|toml)\b", line):
                break
            cursor -= 1
        else:
            continue
        if starts and cursor <= starts[-1][1]:
            continue
        starts.append((cursor, index, fields))

    findings = []
    for number, (title_index, description_index, fields) in enumerate(starts):
        end = starts[number + 1][0] if number + 1 < len(starts) else len(lines)
        block = [line for line in lines[description_index:end] if not NOISE_RE.match(line.strip())]
        sections: dict[str, list[str]] = {}
        current = "description"
        for line in block:
            label = LABEL_RE.match(line.strip())
            if label:
                current = label.group(1).lower().split()[0]
                current = {"problem": "impact", "exploit": "impact", "threat": "impact", "fix": "status",
                           "resolution": "status", "recommendations": "recommendation"}.get(current, current)
                continue
            sections.setdefault(current, []).append(line)
        # Appendices after the last finding are not part of it.
        if number + 1 == len(starts):
            for key, value in sections.items():
                cut = next((i for i, line in enumerate(value) if re.match(r"^(Appendix|Disclaimer)\b", line)), None)
                if cut is not None:
                    sections[key] = value[:cut]
        if "recommendation" not in sections and "status" not in sections:
            continue
        severity = fields.get("severity") or ""
        match = SEVERITY_VALUE_RE.search(severity)
        title = lines[title_index].strip()
        # A wrapped title: its tail starts lowercase, the head is the line(s) above.
        head = title_index - 1
        while title[:1].islower() and head > start and _is_title(lines[head]) and len(title) < 200:
            title = f"{lines[head].strip()} {title}"
            head -= 1
        join = lambda key: "\n".join(sections.get(key, [])).strip() or None  # noqa: E731, B023  (called within this iteration)
        body = "\n".join([f"# {title}"] + [f"{k.title()}: {v}" for k, v in fields.items() if v] + block).strip()
        findings.append(ParsedFinding(
            local_id=fields.get("id") or f"IF-{number + 1:02d}",
            severity_original=match.group(1) if match else "undetermined",
            title=title,
            body=body[:20000],
            url=url,
            description=join("description"),
            impact=join("impact") or fields.get("impact"),
            likelihood=fields.get("exploitability") or fields.get("likelihood"),
            recommendation=join("recommendation"),
            team_response=join("status") or fields.get("status"),
            location=fields.get("involved artifacts") or None,
        ))
    return findings


def _language(text: str) -> str | None:
    counts = Counter({language: len(pattern.findall(text)) for language, pattern in LANGUAGE_RES})
    language, hits = counts.most_common(1)[0]
    return language if hits >= 3 else None


class InformalSource:
    name = "informal"
    licence = "Apache-2.0"
    version = "2"

    def discover(self, http: Http):
        for item in http.github_tree(REPO, BRANCH):
            path = item["path"]
            if item.get("type") != "blob" or not path.lower().endswith(".pdf") or SKIP_PDF_RE.search(path):
                continue
            if held_out(path):
                continue
            yield DocRef(external_id=path, fetch_url=raw_url(REPO, BRANCH, path), url=blob_url(REPO, BRANCH, path),
                         title=PurePosixPath(path).stem, version=item.get("sha"))

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        response = http.request("GET", ref.fetch_url)
        return pdf_text(response.content) if response is not None else None

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        folder = ref.external_id.split("/", 1)[0]
        stem = PurePosixPath(ref.external_id).stem
        date = re.match(r"(20\d\d)-(\d\d)-(\d\d)", stem)
        report_date = None
        if date and int(date.group(3)) <= 31 and int(date.group(2)) <= 12:
            report_date = date.group(0)
        method = "filename" if report_date else None
        if not report_date:
            report_date = find_date(content[:4000])
            method = "text" if report_date else None
        protocol = re.sub(r"^\d{4}-\d\d-\d\d[ _-]*", "", stem).replace("_", " ").strip() or folder
        return ParsedDocument(reports=[ParsedReport(
            firm=FIRM,
            protocol=f"{folder}: {protocol}" if folder.lower() not in protocol.lower() else protocol,
            findings=parse_findings(content, ref.url),
            chains=[CHAIN_BY_FOLDER.get(folder.lower(), "cosmos")],
            language=_language(content),
            audit_type="audit",
            report_date=report_date,
            date_method=method,
        )])
