"""
Oak Security audit reports (github.com/oak-security/audit-reports, <Client>/*.pdf).

Licence: Creative Commons Attribution-NoDerivatives 4.0 (LICENSE.md; GitHub reports
NOASSERTION). ND allows reproducing and sharing the reports verbatim with attribution and forbids
sharing adapted material, so the extracted findings stay in the local knowledge bank for search
and are not redistributed; attribution is kept through each finding's report URL. Fetched
through GitHub (raw files), no website scraping.

Oak is the main public auditor of the Cosmos ecosystem: CosmWasm contracts, Cosmos SDK modules
and chains (Osmosis, Neutron, Dymension, MANTRA, Injective...), plus some Substrate/Snowbridge,
Gno and Solidity work. The layout is stable since 2021:

    Detailed Findings
    1. The invariant checking the last stream ID will break over time,
    potentially causing the chain to halt
    Severity: Critical
    <description>
    Recommendation
    <recommendation>
    Status: Resolved

Severities are Critical / Major / Minor / Informational.
"""

import re
from pathlib import PurePosixPath

from scsi.knowledge.http import Http, blob_url, raw_url
from scsi.knowledge.markdown import ParsedFinding, find_date
from scsi.knowledge.pdftext import pdf_text
from scsi.knowledge.sources.base import DocRef, ParsedDocument, ParsedReport, held_out, held_out_text
from scsi.knowledge.sources.informal import _language


REPO = "oak-security/audit-reports"
BRANCH = "main"
FIRM = "Oak Security"
# Oak's scale has no "medium": Major is a high, Minor a low.
SEVERITY = {"critical": "Critical", "major": "High", "minor": "Low", "informational": "Informational"}
CHAIN_BY_FOLDER = {"snowbridge": "polkadot", "gno": "gno"}

HEADING_RE = re.compile(r"^(\d{1,3})\.\s+(\S.*)$")
SEVERITY_RE = re.compile(r"^Severity:\s*(\w+)", re.IGNORECASE)
STATUS_RE = re.compile(r"^Status:\s*(.+)$", re.IGNORECASE)
NOISE_RE = re.compile(r"^\s*\d{1,3}\s*$")
END_RE = re.compile(r"^(?:Appendix\b|Appendix:)", re.IGNORECASE)


def parse_findings(text: str, url: str) -> list[ParsedFinding]:
    lines = [line.rstrip() for line in text.splitlines()]
    anchors = [i for i, line in enumerate(lines) if line.strip() == "Detailed Findings"]
    start = anchors[-1] if anchors else 0
    heads = []  # (heading index, severity index, number, title)
    for index in range(start, len(lines)):
        heading = HEADING_RE.match(lines[index].strip())
        if not heading:
            continue
        for offset in range(1, 5):
            if index + offset >= len(lines):
                break
            line = lines[index + offset].strip()
            if HEADING_RE.match(line) or STATUS_RE.match(line):
                break  # a numbered list item inside the previous finding, not a heading
            severity = SEVERITY_RE.match(line)
            if severity:
                title = " ".join([heading.group(2)] + [l.strip() for l in lines[index + 1: index + offset]])
                heads.append((index, index + offset, heading.group(1), title, severity.group(1)))
                break

    findings = []
    for number, (_index, severity_index, local, title, severity) in enumerate(heads):
        end = heads[number + 1][0] if number + 1 < len(heads) else len(lines)
        block = [l for l in lines[severity_index + 1: end] if not NOISE_RE.match(l)]
        cut = next((i for i, l in enumerate(block) if END_RE.match(l.strip())), None)
        if cut is not None:
            block = block[:cut]
        description, recommendation, status = [], [], None
        target = description
        for line in block:
            stripped = line.strip()
            if stripped in ("Recommendation", "Recommendations"):
                target = recommendation
                continue
            match = STATUS_RE.match(stripped)
            if match:
                status = match.group(1).strip()
                target = []
                continue
            target.append(line)
        findings.append(ParsedFinding(
            local_id=local,
            severity_original=SEVERITY.get(severity.lower(), severity),
            title=title.strip(),
            body="\n".join([f"# {title}", f"Severity: {severity}"] + block)[:20000],
            url=url,
            description="\n".join(description).strip() or None,
            recommendation="\n".join(recommendation).strip() or None,
            team_response=status,
            status=status.lower() if status else None,
        ))
    return findings


class OakSource:
    name = "oak"
    licence = "CC-BY-ND-4.0"
    version = "2"

    def discover(self, http: Http):
        for item in http.github_tree(REPO, BRANCH):
            path = item["path"]
            if item.get("type") != "blob" or not path.lower().endswith(".pdf") or held_out(path):
                continue
            yield DocRef(external_id=path, fetch_url=raw_url(REPO, BRANCH, path), url=blob_url(REPO, BRANCH, path),
                         title=PurePosixPath(path).stem, version=item.get("sha"))

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        response = http.request("GET", ref.fetch_url)
        return pdf_text(response.content) if response is not None else None

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        if held_out_text(content):
            return ParsedDocument()
        folder = ref.external_id.split("/", 1)[0]
        stem = PurePosixPath(ref.external_id).stem
        date = re.match(r"20\d\d-\d\d-\d\d", stem)
        report_date = date.group(0) if date else find_date(content[:4000])
        protocol = re.sub(r"^(?:20\d\d-\d\d-\d\d\s*)?(?:Audit Report\s*-\s*)?", "", stem).strip() or folder
        language = _language(content)
        chain = CHAIN_BY_FOLDER.get(folder.lower()) or ("ethereum" if language == "solidity" else "cosmos")
        return ParsedDocument(reports=[ParsedReport(
            firm=FIRM,
            protocol=protocol,
            findings=parse_findings(content, ref.url),
            chains=[chain],
            language=language,
            audit_type="audit",
            report_date=report_date,
            date_method=("filename" if date else "text") if report_date else None,
        )])
