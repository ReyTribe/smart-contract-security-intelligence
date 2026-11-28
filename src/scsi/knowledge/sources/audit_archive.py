"""
Audit reports from the Hugging Face dataset gcf3711/audit-report-archive (companion repo
github.com/gcf3711/audit-report-archive): PDF and HTML reports of ~46 audit firms, collected from
the firms' own publications and redistributed unmodified for research.

Licence: "other / original-publishers". Copyright stays with each firm; every document keeps the
catalog's canonical `report_url` as its provenance URL, and the extracted text stays in the local
knowledge bank for search.

Layout of the dataset:

    catalog/<firm>.json      one entry per report: project, title, date, report_url, local_path, sha256
    reports/<firm>/<file>    the report file (`local_path` without its leading `data/`)

The catalogs are refreshed more often than the mirror, so a catalog entry is only fetched when its
file is in the mirror's file tree (the tree also gives the file's sha256, used as the version).

Each firm lays its findings out in its own way, so each enabled firm has a parser below. Firms whose
layout we cannot parse with high precision stay out of FIRMS (see the comments there): their
reports would add findings with wrong titles, severities or boundaries.
"""

import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Callable
from urllib.parse import unquote, urlsplit

from scsi.knowledge.http import Http
from scsi.knowledge.markdown import ParsedFinding, find_date
from scsi.knowledge.pdftext import pdf_text
from scsi.knowledge.sources.base import DocRef, ParsedDocument, ParsedReport, held_out, held_out_text
from scsi.knowledge.taxonomy import infer_categories, report_chains, report_language


DATASET = "gcf3711/audit-report-archive"
FILES = f"https://huggingface.co/datasets/{DATASET}/resolve/main/"
TREE = f"https://huggingface.co/api/datasets/{DATASET}/tree/main/"
PAUSE = 0.5  # seconds between requests per worker: a CDN, but a shared one
MAX_BODY = 20000


# Shared parsing helpers --------------------------------------------------------------------------


def clean_lines(text: str, noise: re.Pattern[str] | None = None) -> list[str]:
    lines = [line.strip() for line in text.splitlines()]
    return [line for line in lines if line and not (noise and noise.match(line))]


def split_sections(lines: list[str], labels: re.Pattern[str], aliases: dict[str, str],
                   first: str = "description") -> dict[str, str]:
    """
    Body lines split at label lines. `labels` matches a label at the start of a line and captures it in
    group 1; the rest of the line (group 2, may be empty) is the first line of that section, so both
    "Recommendation" alone and "Recommendation Add a check." work.
    """
    sections: dict[str, list[str]] = {}
    current = first
    for line in lines:
        match = labels.match(line)
        if match:
            key = re.sub(r"\s+", " ", match.group(1).strip().lower())
            current = aliases.get(key, key)
            rest = (match.group(2) or "").strip() if match.lastindex and match.lastindex >= 2 else ""
            if rest:
                sections.setdefault(current, []).append(rest)
            continue
        sections.setdefault(current, []).append(line)
    return {key: "\n".join(value).strip() for key, value in sections.items() if "\n".join(value).strip()}


def finding(local_id: str, severity: str, title: str, block: list[str], sections: dict[str, str],
            url: str | None, fields: dict[str, str] | None = None) -> ParsedFinding:
    fields = fields or {}
    header = [f"{key.title()}: {value}" for key, value in fields.items() if value]
    body = "\n".join([f"# {title}", *header, "", *block]).strip()
    return ParsedFinding(
        local_id=local_id,
        severity_original=severity,
        title=clean_title(title),
        body=body[:MAX_BODY],
        url=url,
        description=sections.get("description"),
        impact=sections.get("impact"),
        likelihood=fields.get("likelihood"),
        recommendation=sections.get("recommendation"),
        poc=sections.get("poc"),
        team_response=sections.get("status"),
        location=fields.get("target") or fields.get("location") or sections.get("location"),
    )


KERNING_RE = re.compile(r"(?<![A-Za-z])([TVWYF]|[A-Za-z]+[a-z][TVWY]) ([a-z]{2,})")


def clean_title(title: str) -> str:
    """One line; kerning splits drawn by some PDF fonts repaired ("T rust" -> "Trust", "MetaT ransaction")."""
    title = re.sub(r"\s+", " ", title).strip()
    title = KERNING_RE.sub(lambda m: m.group(1) + m.group(2) if m.group(1)[-1] != "a" else m.group(0), title)
    return title.rstrip(" .:")[:300]


SEVERITY_WORD_RE = re.compile(r"\b(critical|high|medium|low|informational|info|note|undetermined|gas)\b",
                              re.IGNORECASE)


def severity_word(text: str | None) -> str | None:
    match = SEVERITY_WORD_RE.search(text or "")
    return match.group(1).capitalize() if match else None


# PeckShield ---------------------------------------------------------------------------------------
#
# 2019 to today, one layout:
#     3 | Detailed Results
#     3.1 Accommodation of Non-ERC20-Compliant Tokens        (title may wrap onto a second line)
#     • ID: PVE-001
#     • Severity: Low
#     • Likelihood: Low / • Impact: Low / • Target: ... / • Category: ... / • CWE subcategory: ...
#     Description
#     ...
#     Recommendation Accommodate the above-mentioned idiosyncrasy ...
#     Status The issue has been fixed by ...
#     4 | Conclusion

PECK_NOISE_RE = re.compile(r"^(?:\d+/\d+\s+PeckShield Audit Report #:.*|Public|Confidential)$")
PECK_HEADING_RE = re.compile(r"^(\d{1,2})\.(\d{1,3})\s+(\S.*)$")
PECK_FIELD_RE = re.compile(r"^•\s*(ID|Severity|Likelihood|Impact|Targets?|Category|CWE subcategory)\s*:\s*(.*)$",
                           re.IGNORECASE)
PECK_LABEL_RE = re.compile(r"^(Description|Recommendations?|Status|Remark|Note)(?=[A-Z\s:]|$):?\s*(.*)$")
PECK_END_RE = re.compile(r"^(?:\d+\s*\|\s*(?:Conclusion|References|Appendix).*|References|\d+\s+Conclusion)$")


def parse_peckshield(text: str, url: str | None) -> list[ParsedFinding]:
    lines = clean_lines(text, PECK_NOISE_RE)
    starts: list[tuple[int, int]] = []  # (heading line, first field line)
    for index, line in enumerate(lines):
        if not PECK_HEADING_RE.match(line) or re.search(r"\.\s?\.\s?\.", line):
            continue
        for offset in range(1, 4):
            if index + offset < len(lines) and PECK_FIELD_RE.match(lines[index + offset]):
                starts.append((index, index + offset))
                break
    findings = []
    for number, (heading, field_line) in enumerate(starts):
        end = starts[number + 1][0] if number + 1 < len(starts) else len(lines)
        if number + 1 == len(starts):
            end = next((i for i in range(field_line, end) if PECK_END_RE.match(lines[i])), end)
        title = " ".join([PECK_HEADING_RE.match(lines[heading]).group(3), *lines[heading + 1: field_line]])
        fields: dict[str, str] = {}
        cursor = field_line
        while cursor < end and PECK_FIELD_RE.match(lines[cursor]):
            key, value = PECK_FIELD_RE.match(lines[cursor]).groups()
            fields[key.lower().rstrip("s") if key.lower().startswith("target") else key.lower()] = value.strip()
            cursor += 1
        block = lines[cursor: end]
        sections = split_sections(block, PECK_LABEL_RE, {"recommendations": "recommendation", "remark": "status",
                                                          "note": "status"})
        severity = severity_word(fields.get("severity"))
        if not severity or "description" not in sections:
            continue
        findings.append(finding(fields.get("id") or f"PVE-{number + 1:03d}", severity, title, block, sections, url,
                                {k: fields.get(k, "") for k in ("severity", "likelihood", "impact", "target",
                                                                "category")}))
    return findings


# ChainSecurity ------------------------------------------------------------------------------------
#
# 2020 to 2026 (findings in "Open Findings", "Resolved Findings", "Informational", "Notes"):
#     5.1 Unredeemable Troves Can Pay Minimum          (title wraps)
#     Interest Rate
#     Design                                           (category; absent for informational/notes)
#     Medium                                           (Critical / High / Medium / Low / Informational / Note)
#     Version 1
#     Code Partially Corrected                         (status, absent for notes)
#     CS-BOLD-005                                      (id, absent before 2023)
#     <description>
#     Code partially corrected:                        (the response, after the fix review)
#     <response>
# 2026 reports number findings `#001 Title` with one header line `Design High Version 1 Code Corrected ✓`
# and a response label on a line of its own (`Code Corrected`).

CS_NOISE_RE = re.compile(r"^(?:.*ChainSecurity\s*[-|]\s*©.*|\d{1,3}|•)$")
CS_HEADING_RE = re.compile(r"^(\d{1,2})\.(\d{1,3})\s+(\S.*)$")
CS_NEW_HEADING_RE = re.compile(r"^#(\d{3})\s+(\S.*)$")
CS_SEVERITY = r"Critical|High|Medium|Low|Informational|Info|Note"
CS_SEVERITY_RE = re.compile(rf"^({CS_SEVERITY})$")
CS_NEW_HEADER_RE = re.compile(rf"^(?:([A-Z][a-z]+)\s+)?({CS_SEVERITY})\s+Version\s+\d+\b\s*(.*)$")
CS_VERSION_RE = re.compile(r"^Version\s+\d+\b")
CS_CATEGORY_RE = re.compile(r"^(?:Design|Correctness|Security|Trust|Specification|Performance|Optimization|"
                            r"Documentation|Gas|Usability)$")
CS_STATUS = (r"Code (?:Partially )?Corrected|Acknowledged|Risk Accepted|Specification Changed|Description Changed|"
             r"(?:Partially )?Corrected|No Longer Relevant|Code Changed|Fixed|Resolved|Not Fixed|Partially Fixed|"
             r"Mitigated|Accepted|Corrected")
CS_STATUS_LINE_RE = re.compile(rf"^(?:{CS_STATUS})\s*[✓!✗]?\s*$|^CS-[A-Z0-9]+-\d+$|^[✓!✗]$", re.IGNORECASE)
CS_LABEL_RE = re.compile(rf"^((?:{CS_STATUS}|Code changed partially|Specification and code changed))(?::\s*(.*)|\s*$)",
                         re.IGNORECASE)
CS_SECTION_RE = re.compile(r"^\d{1,2}\s+(?:Open Findings|Resolved Findings|Informational|Notes|Findings|"
                           r"Appendix.*|Disclaimer|Limitations.*|Fix Review.*)$")


def _cs_starts(lines: list[str]) -> list[tuple[int, int, str, str]]:
    """(title line, first body line, severity, title) per finding."""
    starts = []
    for index, line in enumerate(lines):
        new = CS_NEW_HEADING_RE.match(line)
        if new and index + 1 < len(lines):
            header = CS_NEW_HEADER_RE.match(lines[index + 1])
            if header:
                starts.append((index, index + 2, header.group(2), new.group(2)))
            continue
        if not CS_VERSION_RE.match(line) or index < 2:
            continue
        severity_at = index - 1
        if not CS_SEVERITY_RE.match(lines[severity_at]):
            continue
        cursor = severity_at - 1
        if CS_CATEGORY_RE.match(lines[cursor]):
            cursor -= 1
        heading = next((i for i in range(cursor, max(cursor - 4, -1), -1) if CS_HEADING_RE.match(lines[i])), None)
        if heading is None:
            continue
        title = " ".join([CS_HEADING_RE.match(lines[heading]).group(3), *lines[heading + 1: cursor + 1]])
        starts.append((heading, index + 1, lines[severity_at], title))
    return starts


def parse_chainsecurity(text: str, url: str | None) -> list[ParsedFinding]:
    lines = clean_lines(text, CS_NOISE_RE)
    starts = _cs_starts(lines)
    findings = []
    for number, (_heading, body_start, severity, title) in enumerate(starts):
        end = starts[number + 1][0] if number + 1 < len(starts) else len(lines)
        end = next((i for i in range(body_start, end) if CS_SECTION_RE.match(lines[i])), end)
        cursor = body_start
        status = []
        while cursor < end and CS_STATUS_LINE_RE.match(lines[cursor]):
            status.append(lines[cursor])
            cursor += 1
        block = lines[cursor: end]
        sections = split_sections(block, CS_LABEL_RE, {}, first="description")
        description = sections.pop("description", None)
        response = [f"{label.capitalize()}: {value}" for label, value in sections.items()]
        if not description or len(description) < 40:
            continue
        local_id = next((s for s in status if s.startswith("CS-")), None) or f"CS-{number + 1:02d}"
        state = " ".join(s for s in status if not s.startswith("CS-"))
        findings.append(finding(local_id, severity, title, block,
                                {"description": description,
                                 "status": "\n".join(response) or state or None}, url,
                                {"severity": severity, "status": state}))
    return findings


# OtterSec -----------------------------------------------------------------------------------------
#
# 2022-23:  OS-BKT-ADV-00 [crit] | Improper Conversion     (or `OS-JET-ADV-00 [Critical] [Resolved]: Title`)
# 2024+:    Unconstrained Allocation-Based Withdrawals CRITICALCRITICAL OS-LUO-ADV -00
#           (severity drawn twice; the id may break before its number; suggestions: `Title OS-SVM-SUG-00`)
# then Description / Proof of Concept / Remediation / Patch. Suggestions carry no severity: informational.

OTTER_NOISE_RE = re.compile(r"^(?:©\s*\d{4}\s*Otter Audits.*|.+ Audit \d{2}\s*[|—–]\s*[A-Z][\w ]+|"
                            r"\d{1,3}(?:\s*/\s*\d{1,3})?)$")
OTTER_SEV = r"CRITICAL|HIGH|MEDIUM|LOW|INFO"
OTTER_OLD_RE = re.compile(r"^(OS-[A-Z0-9]+-(ADV|SUG)-\d+)\s*((?:\[[\w ]+\]\s*)*)[|:]\s*(\S.*)$")
OTTER_NEW_RE = re.compile(rf"^(\S.*?)\s+(?:({OTTER_SEV})\2?\s+)?(OS-[A-Z0-9]+-(ADV|SUG)\s?-\s?\d+)$")
OTTER_SEVERITIES = {"crit": "Critical", "critical": "Critical", "high": "High", "med": "Medium", "medium": "Medium",
                    "low": "Low", "info": "Informational", "informational": "Informational", "note": "Informational"}
OTTER_LABEL_RE = re.compile(r"^(Description|Remediation|Patch|Proof of Concept|Proof-of-Concept|Recommendation|"
                            r"Impact|Exploit Scenario)\s*$()")
OTTER_END_RE = re.compile(r"^(?:Appendi(?:x|ces)\b.*|[A-Z]\s*[|—–]\s*(?:Vulnerability\s?Rating\s?Scale|Procedure).*|"
                          r"Vulnerability\s?Rating\s?Scale|\d{2}\s*[|—–]\s*[A-Z][\w ]+)$")


def _otter_heading(line: str):
    """(id, kind, severity or None, title) for a finding heading, else None."""
    if re.search(r"(?:\.\s?){4,}\s*\d*$", line):
        return None  # table of contents
    old = OTTER_OLD_RE.match(line)
    if old:
        words = [w.lower() for w in re.findall(r"\[([\w ]+)\]", old.group(3))]
        severity = next((OTTER_SEVERITIES[w] for w in words if w in OTTER_SEVERITIES), None)
        return old.group(1), old.group(2), severity, old.group(4)
    new = OTTER_NEW_RE.match(line)
    if new:
        severity = OTTER_SEVERITIES.get((new.group(2) or "").lower())
        return re.sub(r"\s", "", new.group(3)), new.group(4), severity, new.group(1)
    return None


OTTER_DOUBLED_RE = re.compile(r"(?<![\w])([\w:.]{3,}?)\1(?![\w])")


def parse_ottersec(text: str, url: str | None) -> list[ParsedFinding]:
    # 2024+ reports draw highlighted code twice: `withdraw_allwithdraw_all` -> `withdraw_all`.
    text = OTTER_DOUBLED_RE.sub(lambda m: m.group(1) if re.search(r"[_:.()]|[a-z][A-Z]", m.group(1)) else m.group(0),
                                text)
    text = re.sub(r"(OS-[A-Z0-9]+-(?:ADV|SUG)\s?-)[ \t]*\n[ \t]*(\d{2,3})[ \t]*$", r"\1\2", text, flags=re.M)  # `ADV -` + `02`
    lines = clean_lines(text, OTTER_NOISE_RE)
    starts = []
    for index, line in enumerate(lines):
        heading = _otter_heading(line)
        # A heading is followed (after at most two wrapped title lines) by a section label.
        if heading and any(OTTER_LABEL_RE.match(l) for l in lines[index + 1: index + 4]):
            starts.append((index, heading))
    findings = []
    for number, (start, (local_id, kind, severity, title)) in enumerate(starts):
        end = starts[number + 1][0] if number + 1 < len(starts) else len(lines)
        end = next((i for i in range(start + 1, end) if OTTER_END_RE.match(lines[i])), end)
        cursor = next(i for i in range(start + 1, len(lines)) if OTTER_LABEL_RE.match(lines[i]))
        title = " ".join([title, *lines[start + 1: cursor]])
        if kind == "SUG":
            severity = severity or "Informational"
        if not severity or cursor >= end:
            continue
        block = lines[cursor: end]
        sections = split_sections(block, OTTER_LABEL_RE,
                                  {"remediation": "recommendation", "patch": "status", "proof of concept": "poc",
                                   "proof-of-concept": "poc", "exploit scenario": "poc"})
        if "description" not in sections:
            continue
        findings.append(finding(local_id, severity, title, block, sections, url, {"severity": severity}))
    return findings


# Halborn ------------------------------------------------------------------------------------------
#
# 2021-24:
#     4.1 (HAL-01) INTEGER OVERFLOW LEADS              (wraps over up to three lines)
#     TO UNFAIR REWARD DISTRIBUTION -
#     CRITICAL(10)                                     (2021-22: `- MEDIUM`, no score)
#     Description: / Code Location: / Proof of Concept: / Risk Level: or BVSS: / Recommendation(s): /
#     Remediation Plan:
# Halborn's 2020 pentest reports have no (HAL-NN) ids and are not parsed.

HAL_NOISE_RE = re.compile(r"^(?:FINDINGS & TECH(?: DETAILS)?|DETAILS|EXECUTIVE OVERVIEW|\d{1,3})$")
HAL_HEADING_RE = re.compile(r"^(?:\d{1,2}\.\d{1,3}\s+)?\((HAL-\d+)\)\s*(.*)$")
HAL_TITLE_RE = re.compile(r"^(.*?)\s*-\s*(CRITICAL|HIGH|MEDIUM|LOW|INFORMATIONAL|INFO)\s*(?:\(\s*[\d.]+\s*\))?$",
                          re.IGNORECASE)
HAL_LABEL_RE = re.compile(r"^(Description|Code Location|Proof of Concept|Risk Level|BVSS|Recommendations?|"
                          r"Remediation Plan|Remediation|References|Likelihood|Impact|Exploit Scenario)\s*:\s*(.*)$",
                          re.IGNORECASE)
HAL_END_RE = re.compile(r"^(?:\d{1,2}\s+)?(?:AUTOMATED TESTING|AUTOMATED ANALYSIS|MANUAL TESTING|"
                        r"REVIEW NOTES|APPENDIX.*|THANK YOU.*)$")


def _sentence_case(title: str) -> str:
    if title.upper() != title:
        return title
    return re.sub(r"\b[A-Z][A-Z]+\b", lambda m: m.group(0).lower(), title).capitalize()


def parse_halborn(text: str, url: str | None) -> list[ParsedFinding]:
    lines = clean_lines(text, HAL_NOISE_RE)
    starts = []
    for index, line in enumerate(lines):
        heading = HAL_HEADING_RE.match(line)
        if not heading or not re.match(r"^\d", line):
            continue
        # The title wraps until `- SEVERITY`, its score sometimes on the next line: `- HIGH` + `(7.5)`.
        parts, head, cursor = [heading.group(2)], None, index + 1
        while cursor <= index + 6 and cursor < len(lines):
            head = HAL_TITLE_RE.match(" ".join(parts).strip())
            if head:
                if re.fullmatch(r"\(\s*[\d.]+\s*\)", lines[cursor]):
                    cursor += 1
                break
            parts.append(lines[cursor])
            cursor += 1
        if not head:
            continue
        label = next((i for i in range(cursor, min(cursor + 6, len(lines)))
                      if HAL_LABEL_RE.match(lines[i]) and HAL_LABEL_RE.match(lines[i]).group(1).lower() == "description"),
                     None)
        if label is not None:
            starts.append((index, label, heading.group(1), head.group(1), head.group(2).capitalize()))
    findings = []
    for number, (_index, label, local_id, title, severity) in enumerate(starts):
        end = starts[number + 1][0] if number + 1 < len(starts) else len(lines)
        end = next((i for i in range(label, end) if HAL_END_RE.match(lines[i])), end)
        block = lines[label: end]
        sections = split_sections(block, HAL_LABEL_RE, {
            "recommendations": "recommendation", "remediation plan": "status", "remediation": "status",
            "code location": "location", "proof of concept": "poc", "exploit scenario": "poc",
            "risk level": "risk", "bvss": "risk"})
        if not sections.get("description"):
            continue
        findings.append(finding(local_id, severity, _sentence_case(title), block, sections, url,
                                {"severity": severity}))
    return findings


# MixBytes -----------------------------------------------------------------------------------------
#
# 2020-22:  WRN-1 Potential front running attack ...   2023+:  L-1 Inconsistent PriceStorage bounds ...
#           File ERC20Permit.sol                                Severity Low Status Fixed in a7f20d7c
#           Severity Warning                                    Description
#           Status Acknowledged                                 Recommendation
#           DESCRIPTION / RECOMMENDATION / CLIENT'S COMMENTARY  Client's Commentary:
# The old scale (Critical / Major / Warning / Comment) maps to Critical / High / Medium / Informational;
# the original word is kept in brackets.

MIX_NOISE_RE = re.compile(r"^\d{1,3}$")
MIX_HEADING_RE = re.compile(r"^((?:C|H|M|L|I|CRI|CRT|MJR|MAJ|WRN|CMT|INF)-\d{1,3})\.?\s+(\S.*)$")
MIX_FIELD_RE = re.compile(r"^(File|Files|Severity|Status|Location)\b\s*:?\s*(.*)$")
MIX_SEVERITY_RE = re.compile(r"\bSeverity\s*:?\s*(Critical|High|Medium|Low|Major|Warning|Comment|Info(?:rmational)?)\b",
                             re.IGNORECASE)
MIX_STATUS_RE = re.compile(r"\bStatus\s*:?\s*(.+)$")
MIX_SCALE = {"major": "High (Major)", "warning": "Medium (Warning)", "comment": "Informational (Comment)"}
MIX_LABEL_RE = re.compile(r"^(Description|Recommendations?|Client'?s Commentary|Client'?s Comment|Proof of Concept|"
                          r"Exploit Scenario)\s*:?\s*(.*)$", re.IGNORECASE)
MIX_END_RE = re.compile(r"^(?:\d\.\s?)?(?:ABOUT MIXBYTES|About MixBytes|Appendix.*|APPENDIX.*)$")


def parse_mixbytes(text: str, url: str | None) -> list[ParsedFinding]:
    lines = clean_lines(text, MIX_NOISE_RE)
    starts = []
    for index, line in enumerate(lines):
        heading = MIX_HEADING_RE.match(line)
        if not heading or re.search(r"\.{4,}", line):
            continue
        cursor, title = index + 1, [heading.group(2)]
        while cursor < min(index + 4, len(lines)) and not MIX_FIELD_RE.match(lines[cursor]):
            title.append(lines[cursor])
            cursor += 1
        fields = {}
        while cursor < len(lines) and MIX_FIELD_RE.match(lines[cursor]):
            fields.setdefault(MIX_FIELD_RE.match(lines[cursor]).group(1).lower(), lines[cursor])
            cursor += 1
        severity = MIX_SEVERITY_RE.search(" ".join(fields.values()))
        if severity and cursor < len(lines) and MIX_LABEL_RE.match(lines[cursor]):
            starts.append((index, cursor, heading.group(1), " ".join(title), severity.group(1), fields))
    findings = []
    for number, (_index, body, local_id, title, severity, fields) in enumerate(starts):
        end = starts[number + 1][0] if number + 1 < len(starts) else len(lines)
        end = next((i for i in range(body, end) if MIX_END_RE.match(lines[i]) or re.match(r"^2\.\d\s+[A-Z]", lines[i])),
                   end)
        block = lines[body: end]
        sections = split_sections(block, MIX_LABEL_RE, {
            "recommendations": "recommendation", "client's commentary": "status", "clients commentary": "status",
            "client's comment": "status", "clients comment": "status", "proof of concept": "poc",
            "exploit scenario": "poc"})
        if not sections.get("description"):
            continue
        status = MIX_STATUS_RE.search(" ".join(v for k, v in fields.items() if k == "status") or "")
        severity = MIX_SCALE.get(severity.lower(), severity.capitalize())
        location = fields.get("file") or fields.get("files") or fields.get("location") or ""
        findings.append(finding(local_id, severity, title, block, sections, url,
                                {"severity": severity, "status": status.group(1) if status else "",
                                 "location": MIX_FIELD_RE.match(location).group(2) if location else ""}))
    return findings


# Spearbit / Cantina layout (shared with Nethermind's 2022-23 drafts) -------------------------------
#
#     3.1 Medium Risk
#     3.1.1 Out-of-sync DSRAuthOracle's pot data leads to       (title wraps until the Severity line)
#     conversion factor jumps
#     Severity: Medium Risk                                     (Critical / High / Medium / Low Risk,
#     Context: DSRAuthOracle.sol#L68                             Gas Optimization, Informational)
#     Description: ...
#     Recommendation: ...
#     Spark: Fixed in PR 23.                                    (the client's answer, then the reviewer's)
#     Cantina Managed: Verified.

SB_HEADING_RE = re.compile(r"^(\d{1,2}\.\d{1,2}\.\d{1,3})\s+(\S.*)$")
SB_SEVERITY_RE = re.compile(r"^Severity\s*:\s*(.+)$")
SB_SECTION_RE = re.compile(r"^\d{1,2}\.\d{1,2}\s+(?:Critical|High|Medium|Low)\s?Risk$|^\d{1,2}\.\d{1,2}\s+(?:Gas Optimi[sz]ations?|"
                           r"Informational)$|^\d{1,2}\s+(?:Appendix|Conclusion|Disclaimer).*$")
SB_LABEL_RE = re.compile(r"^(Description|Finding Description|Recommendations?|Proof of Concept|Proof Of Concept|"
                         r"Impact Explanation|Likelihood Explanation|Impact|Likelihood|Context|"
                         r"Cantina(?: Managed)?|Spearbit|Nethermind|Update from the client|"
                         r"[A-Z][\w.'&]*(?: [A-Z][\w.'&]*){0,3})\s*:\s*(.*)$")
SB_FIELD_LABELS = {"description", "finding description", "recommendation", "recommendations", "proof of concept",
                   "impact explanation", "likelihood explanation", "impact", "likelihood", "context"}
SB_NOT_RESPONSE = {"note", "example", "data", "summary", "risk", "disclaimer", "warning", "scenario", "step", "result",
                   "output", "input", "error", "fix", "attack", "test", "notes", "reason", "rationale", "assumption"}


def _sb_severity(raw: str) -> str | None:
    raw = re.sub(r"(?<=[a-z])Risk", " Risk", raw.strip().rstrip("."))
    word = severity_word(raw)
    if not word:
        return None
    if word == "Gas":
        return "Gas Optimization"
    return raw.split(",")[0].strip() if word.lower() in raw.lower() else word


def _sb_sections(block: list[str]) -> dict[str, str]:
    """Description / recommendation / responses; a `Name: ...` line after the recommendation starts the responses."""
    sections: dict[str, list[str]] = {}
    current, seen_rec = "description", False
    for line in block:
        match = SB_LABEL_RE.match(line)
        key = match.group(1).lower() if match and not re.match(r"[:({\[]", match.group(2)) else None
        if key and (key in SB_FIELD_LABELS or (seen_rec and key not in SB_NOT_RESPONSE)
                    or key in ("cantina managed", "cantina", "spearbit", "update from the client")):
            if key.startswith("recommendation"):
                current, seen_rec = "recommendation", True
            elif key in ("description", "finding description"):
                current = "description"
            elif key in ("proof of concept",):
                current = "poc"
            elif key in ("impact explanation", "impact"):
                current = "impact"
            elif key in ("likelihood explanation", "likelihood", "context"):
                current = key.split()[0]
            else:
                current = "status"
                sections.setdefault("status", []).append(f"{match.group(1)}: {match.group(2)}".strip())
                continue
            if match.group(2).strip():
                sections.setdefault(current, []).append(match.group(2).strip())
            continue
        if current == "context" and not SB_CONTEXT_RE.match(line):
            current = "description"  # older reviews start the description right after the Context line
        sections.setdefault(current, []).append(line)
    return {key: "\n".join(value).strip() for key, value in sections.items() if "\n".join(value).strip()}


SB_CONTEXT_RE = re.compile(r"^(?:[\w./-]+(?:#L\d+(?:-L?\d+)?)?\s*(?:,\s*|and\s+|$))+$")
SB_NOISE_RE = re.compile(r"^\d{1,3}$")


def parse_spearbit_layout(text: str, url: str | None, noise: re.Pattern[str] | None = None,
                          end: re.Pattern[str] | None = None) -> list[ParsedFinding]:
    lines = clean_lines(text, noise or SB_NOISE_RE)
    starts = []
    for index, line in enumerate(lines):
        heading = SB_HEADING_RE.match(line)
        if not heading or re.search(r"(?:\.\s?){4,}", line):
            continue
        cursor = next((i for i in range(index + 1, min(index + 5, len(lines))) if SB_SEVERITY_RE.match(lines[i])), None)
        if cursor is None or any(SB_HEADING_RE.match(l) for l in lines[index + 1: cursor]):
            continue
        severity = _sb_severity(SB_SEVERITY_RE.match(lines[cursor]).group(1))
        if severity:
            title = " ".join([heading.group(2), *lines[index + 1: cursor]])
            starts.append((index, cursor + 1, heading.group(1), title, severity))
    findings = []
    for number, (_index, body, local_id, title, severity) in enumerate(starts):
        stop = starts[number + 1][0] if number + 1 < len(starts) else len(lines)
        stop = next((i for i in range(body, stop) if SB_SECTION_RE.match(lines[i]) or (end and end.match(lines[i]))),
                    stop)
        block = lines[body: stop]
        sections = _sb_sections(block)
        if not sections.get("description"):
            continue
        findings.append(finding(local_id, severity, title, block, sections, url,
                                {"severity": severity, "location": sections.pop("context", "")}))
    return findings


CANTINA_NOISE_RE = re.compile(r"^\d{1,3}$")


def parse_cantina(text: str, url: str | None) -> list[ParsedFinding]:
    return parse_spearbit_layout(text, url, CANTINA_NOISE_RE)


# Nethermind ---------------------------------------------------------------------------------------
#
# 2023+:    7.1 [Critical] Unauthorized user can update and retract offers   (or 5.1.1 [Info] ...; title wraps)
#           File(s): MangroveAmplifier.sol
#           Description: ... / Recommendation(s): ... / Status: Fixed. / Update from the client: ...
# 2022-23 drafts use the Spearbit layout (4.1.1 Title / Severity: Medium / Context: / Description).
# Severities: Critical / High / Medium / Low / Info / Best Practices / Undetermined.

NM_NOISE_RE = re.compile(r"^(?:NM-?\d{3,4}.*SECURITY REVIEW|\d{1,3})$", re.IGNORECASE)
NM_HEADING_RE = re.compile(r"^(\d{1,2}\.\d{1,3}(?:\.\d{1,3})?)\s+\[(Critical|High|Medium|Low|Info(?:rmational)?|"
                           r"Best\s?Practices?|Undetermined)\]\s*(.*)$", re.IGNORECASE)
NM_FIELD_RE = re.compile(r"^File\(?s?\)?\s*:\s*(.*)$")
NM_LABEL_RE = re.compile(r"^(Description|Recommendations?\(?s?\)?|Status|Update from the client|Update from Nethermind|"
                         r"Proof of Concept|Impact|Likelihood)\s*:\s*(.*)$", re.IGNORECASE)
NM_END_RE = re.compile(r"^\d{1,2}\s+(?:Documentation Evaluation|Test Suite Evaluation|Complementary Checks|"
                       r"About Nethermind|Appendix.*)$|^\d{1,2}\.\d{1,2}\s+\S+\.(?:cairo|sol|rs|vy|move|go)$")  # per-file group
NM_SCALE = {"best practices": "Informational (Best Practices)", "best practice": "Informational (Best Practices)",
            "bestpractices": "Informational (Best Practices)", "info": "Informational", "undetermined": "Undetermined"}


def parse_nethermind(text: str, url: str | None) -> list[ParsedFinding]:
    lines = clean_lines(text, NM_NOISE_RE)
    starts = []
    for index, line in enumerate(lines):
        heading = NM_HEADING_RE.match(line)
        if not heading or re.search(r"(?:\.\s?){4,}", line):
            continue
        cursor = next((i for i in range(index + 1, min(index + 5, len(lines)))
                       if NM_FIELD_RE.match(lines[i]) or NM_LABEL_RE.match(lines[i])), None)
        if cursor is None:
            continue
        starts.append((index, cursor, heading.group(1), " ".join([heading.group(3), *lines[index + 1: cursor]]),
                       heading.group(2)))
    if not starts:
        return parse_spearbit_layout(text, url, NM_NOISE_RE, NM_END_RE)
    findings = []
    for number, (_index, body, local_id, title, severity) in enumerate(starts):
        stop = starts[number + 1][0] if number + 1 < len(starts) else len(lines)
        stop = next((i for i in range(body, stop) if NM_END_RE.match(lines[i])), stop)
        location = ""
        if NM_FIELD_RE.match(lines[body]):
            location = NM_FIELD_RE.match(lines[body]).group(1)
            body += 1
        block = lines[body: stop]
        sections = split_sections(block, NM_LABEL_RE, {
            "recommendation(s)": "recommendation", "recommendations": "recommendation", "update from the client": "status",
            "update from nethermind": "status", "proof of concept": "poc"})
        if not sections.get("description"):
            continue
        severity = NM_SCALE.get(severity.lower(), severity.capitalize())
        findings.append(finding(local_id, severity, title, block, sections, url,
                                {"severity": severity, "location": location}))
    return findings


# ABDK ---------------------------------------------------------------------------------------------
#
# Findings have no titles; the title is the first sentence of the description (or of the recommendation
# when there is no description), cut at a word boundary.
# 2023+:    6 Major Issues                                   (section gives the severity)
#           CVF-4 FIXED                                      (status word)
#           • Category Suboptimal • Source BatchExecutor.sol
#           Description ... / Recommendation ... / Client Comment ...
#           <listing: a whitespace-only line, then numbered code lines>
# 2021-23:  3.1 CVF-1
#           • Severity Moderate • Status Fixed
#           • Category Documentation • Source IAggregationExecutor.sol
#           Description ... / Recommendation ... / Client Comment ... / Listing 1:
# Spec reviews use `Specification Excerpt` and `ABDK Comment` labels. Reports before 2021 (prose
# "Major Flaws" sections) have no CVF ids and are not parsed.

ABDK_NOISE_RE = re.compile(r"^\d{1,3}$")
ABDK_LISTING = "\x00listing"
ABDK_HEADING_RE = re.compile(r"^(?:\d{1,2}\.\d{1,3}\s+)?(CVF-\d+)\.?(?:\s+([A-Za-z][A-Za-z ]{0,30}))?$")
ABDK_SECTION_RE = re.compile(r"^\d{1,2}\s*(Critical|Major|Moderate|Minor)\s+Issues$")
ABDK_FIELD_RE = re.compile(r"•\s*(Severity|Status|Category|Source)\s+(.*?)(?=\s*•|$)")
ABDK_LABEL_RE = re.compile(r"^(Description|Recommendation|Client Comment|Specification Excerpt|ABDK Comment)\b\s*(.*)$")
ABDK_STOP_RE = re.compile(rf"^(?:Listing\s*\d*:?|{ABDK_LISTING})$")
ABDK_CODE_RE = re.compile(r"^\d{1,5}(?:\s+\d{1,5})?\s+[+-]?.*(?:[;{}=]|\)\s*$|//)")
ABDK_SCALE = {"critical": "Critical", "major": "High (Major)", "moderate": "Medium (Moderate)", "minor": "Low (Minor)"}
TITLE_STOPWORDS = {"a", "an", "the", "of", "and", "or", "to", "in", "on", "for", "is", "are", "be", "by", "with",
                   "as", "at", "that", "this", "which", "from", "it", "its", "but", "not", "if", "when"}


def first_sentence_title(text: str, limit: int = 110) -> str:
    """The first sentence of a paragraph, cut at a word boundary when long (words are never added)."""
    text = re.sub(r"(?<=[a-z])-\n(?=[a-z])", "", text)  # "Proceed-\ning"
    text = re.sub(r"\s+", " ", text).strip()
    match = re.search(r"(?<!\be\.g)(?<!\bi\.e)(?<!\betc)(?<!\bvs)[.!?](?=\s+[A-Z“\"‘(`]|[A-Z][a-z]|\s*$)", text)
    sentence = text[: match.start()] if match else text
    if len(sentence) > limit:
        words = sentence[:limit + 1].split(" ")[:-1]
        while words and words[-1].lower().strip(",;:") in TITLE_STOPWORDS:
            words.pop()
        sentence = " ".join(words).rstrip(",;:(")
    return sentence


def _abdk_lines(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        if line and not line.strip():
            out.append(ABDK_LISTING)  # 2023+ reports open each code listing with a whitespace-only line
            continue
        line = line.strip()
        if not line or ABDK_NOISE_RE.match(line):
            continue
        out.append(line)
    # 2021-23 page headers: `ABDK` / project name / `review`
    cleaned = []
    skip = 0
    for index, line in enumerate(out):
        if skip:
            skip -= 1
            continue
        if line == "ABDK" and index + 2 < len(out) and out[index + 2] == "review":
            skip = 2
            continue
        cleaned.append(line)
    return cleaned


ABDK_OLD_SECTION_RE = re.compile(r"^(\d{1,2}\.\d{1,2})\.?\s+([A-Z][\w-]*(?:\s[A-Za-z][\w-]*){0,5})$")
ABDK_OLD_KIND_RE = re.compile(r"Issues?|Flaws?|Bugs?|Behaviou?r|Code|Functionality|Redundancy|Approve")
ABDK_OLD_ITEM_RE = re.compile(r"^(\d{1,3})\.(?:\s+(\S.*))?$")
ABDK_OLD_REF_RE = re.compile(r"^Lines?\s+\d[\d ,\-–and]*:")
ABDK_OLD_TOP_RE = re.compile(r"^\d{1,2}\.\s+[A-Z][\w-]*(?:\s[\w-]+){0,4}$")
ABDK_OLD_NOISE_RE = re.compile(r"^.*\bABDK\s+CONSULTING$|^\d{1,3}$")
ABDK_OLD_LINE_RE = re.compile(r"^(Lines?\s+[\d ,\-–and]+?)\s*:\s*(.*)$", re.DOTALL)


def _abdk_old_severity(section: str) -> str:
    word = next((w for w in ("critical", "major", "moderate", "minor") if w in section.lower()), None)
    return ABDK_SCALE[word] if word else f"Informational ({section})"


def _parse_abdk_old(text: str, url: str | None) -> list[ParsedFinding]:
    """2017-20 reviews: numbered remarks (`1. Line 157 : ...`) under sections such as `4.5 Major Flaws`."""
    lines = clean_lines(text, ABDK_OLD_NOISE_RE)
    findings = []
    index = 0
    while index < len(lines):
        section = ABDK_OLD_SECTION_RE.match(lines[index])
        index += 1
        if not section or not ABDK_OLD_KIND_RE.search(section.group(2)) or re.search(r"(?:\.\s?){4,}", lines[index - 1]):
            continue
        name, expected, item = section.group(2).strip(), 1, None
        items: list[tuple[int, list[str]]] = []
        numbered = False
        while index < len(lines) and not ABDK_OLD_SECTION_RE.match(lines[index]):
            line = lines[index]
            match = ABDK_OLD_ITEM_RE.match(line)
            if re.match(r"^\d{1,2}\.\s+(?:Our Recommendations|Conclusions?|Summary|Appendix)\b", line):
                break
            if match and int(match.group(1)) == expected:
                item = [match.group(2)] if match.group(2) else []
                items.append((expected, item))
                expected, numbered = expected + 1, True
            elif (match and items) or (not numbered and ABDK_OLD_TOP_RE.match(line)):
                break  # a top-level heading such as `5. Our Recommendations`
            elif not numbered and ABDK_OLD_REF_RE.match(line):
                item = [line]  # 2018 reviews: unnumbered `Line 37:` remarks
                items.append((expected, item))
                expected += 1
            elif item is not None:
                item.append(line)
            index += 1
        severity = _abdk_old_severity(name)
        for number, body in items:
            remark = "\n".join(body).strip()
            location = ""
            line_ref = ABDK_OLD_LINE_RE.match(remark)
            if line_ref:
                location, remark = line_ref.group(1).strip(), line_ref.group(2).strip()
            if len(remark) < 15:
                continue
            remark = remark[:1].upper() + remark[1:]
            findings.append(finding(f"{section.group(1)}.{number}", severity, first_sentence_title(remark), body,
                                    {"description": remark}, url,
                                    {"severity": severity, "category": name, "location": location}))
    return findings


ABDK_NOT_FINDING_RE = re.compile(r"^we did ?n[o’']?t (?:review|check|analy[sz]e)|^(?:this|these) (?:files?|contracts?) (?:was|were|is|are) "
                                 r"(?:not|out of) (?:reviewed|scope)|^out of scope", re.IGNORECASE)
ABDK_CODE_TAIL_RE = re.compile(r"^(.{12,}?):\s+.*(?:[;{}]|\bfunction\b|\breturns?\s*\()")


def _abdk_clean_title(title: str) -> str:
    title = re.sub(r"^W e\b", "We", title)  # letter-spaced PDF glyphs that survived the repair
    code = ABDK_CODE_TAIL_RE.match(title)
    return code.group(1).strip() if code else title


def parse_abdk(text: str, url: str | None) -> list[ParsedFinding]:
    """ABDK findings without the review-scope notes ("We didn't review this file"), which are not findings,
    and with titles cut before any code they run into."""
    kept = []
    for item in _parse_abdk(text, url):
        item.title = _abdk_clean_title(item.title)
        if not ABDK_NOT_FINDING_RE.search(item.title):
            kept.append(item)
    return kept


def _parse_abdk(text: str, url: str | None) -> list[ParsedFinding]:
    if not re.search(r"^(?:\d{1,2}\.\d{1,3}\s+)?CVF-\d+", text, re.M):
        return _parse_abdk_old(text, url)
    lines = _abdk_lines(text)
    starts = []
    section = None
    for index, line in enumerate(lines):
        heading_section = ABDK_SECTION_RE.match(line)
        if heading_section:
            section = heading_section.group(1)
            starts.append((index, None, None, None))  # a section heading ends the previous finding
            continue
        heading = ABDK_HEADING_RE.match(line)
        if not heading or index + 1 >= len(lines) or not lines[index + 1].startswith("•"):
            continue
        cursor = index + 1
        while cursor < len(lines) and not ABDK_LABEL_RE.match(lines[cursor]) and not ABDK_STOP_RE.match(lines[cursor]) \
                and cursor < index + 8:
            cursor += 1
        fields = {key.lower(): value.strip() for key, value in ABDK_FIELD_RE.findall(" ".join(lines[index + 1: cursor]))}
        severity = (fields.get("severity") or section or "").split()[0:1]
        if not severity or severity[0].lower() not in ABDK_SCALE:
            continue
        fields["status"] = fields.get("status") or (heading.group(2) or "").strip().capitalize()
        starts.append((index, cursor, heading.group(1), (ABDK_SCALE[severity[0].lower()], fields)))
    findings = []
    for number, (_index, body, local_id, meta) in enumerate(starts):
        if body is None:
            continue
        stop = starts[number + 1][0] if number + 1 < len(starts) else len(lines)
        stop = next((i for i in range(body, stop) if ABDK_STOP_RE.match(lines[i])), stop)
        later = False  # numbered code lines after the comments are a listing without its marker line
        for i in range(body, stop):
            later = later or bool(re.match(r"^(?:Recommendation|Client Comment)\b", lines[i]))
            if (ABDK_CODE_RE.match(lines[i]) and later) or re.match(r"^\d+\s+\d+\s", lines[i]) \
                    or ABDK_FIELD_RE.match(lines[i]):
                stop = i
                break
        block = lines[body: stop]
        sections = split_sections(block, ABDK_LABEL_RE, {"client comment": "status", "abdk comment": "recommendation",
                                                         "specification excerpt": "description"})
        source = sections.get("description") or sections.get("recommendation")
        if not source:
            continue
        severity, fields = meta
        title = first_sentence_title(source)
        findings.append(finding(local_id, severity, title, block, sections, url,
                                {"severity": severity, "status": fields.get("status", ""),
                                 "category": fields.get("category", ""), "location": fields.get("source", "")}))
    return findings


# Bailsec ------------------------------------------------------------------------------------------
#
# 2023+, findings grouped per contract, each contract section opening with an overview and a
# "Privileged Functions" list:
#     Issue_03 Chainlink gas price feed is deemed "unsuitable to use"     (older: `Issue <title>`)
#     Severity High                                                       (Critical / High / Medium / Low /
#     Description As per Chainlink team, ...                               Informational / Governance)
#     Recommendations Consider incorporating ...
#     Comments /
#     Resolution <the team's answer and the fix review>
#     bailsec.io 13                                                       (page footer; or `Bailsec.io - 13 -`)
# The resolution box ends at the next page footer: what follows is the next contract's overview.

BAIL_FOOTER_RE = re.compile(r"^(?:bailsec\.io(?:\s*-?\s*\d{1,3}\s*-?)?|-?\s*\d{1,3}\s*-?)$", re.IGNORECASE)
BAIL_INLINE_FOOTER_RE = re.compile(r"\s*\bBailsec\.io\s*-\s*\d{1,3}\s*-\s*", re.IGNORECASE)
BAIL_HEADING_RE = re.compile(r"^Issue(?:_(\d+))?\s+(\S.*)$")
BAIL_SEVERITY_RE = re.compile(r"^Severity\s+(Critical|High|Medium|Low|Informational|Info|Governance)\b\s*(.*)$",
                              re.IGNORECASE)
BAIL_LABEL_RE = re.compile(r"^(Description|Recommendations?|Comments\s*/\s*Resolution|Comments\s*/|Comments|"
                           r"Resolution)(?=\s|$)\s*(.*)$")
BAIL_END_RE = re.compile(r"^(?:Privileged Functions|Core Invariants:?|Appendix:.*|\d{1,2}\.\s+(?:Detections|Appendix|Disclaimer).*|"
                         r"[\w./-]+\.(?:sol|rs|cairo|vy|move|go)(?:\s+\S.*)?)$")  # next contract's overview
BAIL_SCALE = {"governance": "Informational (Governance)", "info": "Informational"}


def parse_bailsec(text: str, url: str | None) -> list[ParsedFinding]:
    raw = clean_lines(text)
    lines = [line for line in raw if line not in ("-",)]
    starts = []
    for index, line in enumerate(lines):
        heading = BAIL_HEADING_RE.match(line)
        if not heading:
            continue
        cursor = next((i for i in range(index + 1, min(index + 4, len(lines))) if BAIL_SEVERITY_RE.match(lines[i])), None)
        if cursor is None or any(BAIL_FOOTER_RE.match(l) for l in lines[index + 1: cursor]):
            continue
        severity = BAIL_SEVERITY_RE.match(lines[cursor])
        title = " ".join([heading.group(2), *lines[index + 1: cursor]])
        local_id = f"Issue_{heading.group(1)}" if heading.group(1) else None
        starts.append((index, cursor + 1, local_id, title, severity.group(1)))
    findings = []
    for number, (_index, body, local_id, title, severity) in enumerate(starts):
        stop = starts[number + 1][0] if number + 1 < len(starts) else len(lines)
        in_resolution = False
        block = []
        for line in lines[body: stop]:
            if BAIL_END_RE.match(line):
                break
            label = BAIL_LABEL_RE.match(line)
            if label and label.group(1).startswith(("Comments", "Resolution")):
                in_resolution = True
            if BAIL_FOOTER_RE.match(line):
                if in_resolution:
                    break
                continue
            inline = BAIL_INLINE_FOOTER_RE.search(line)  # `... fixed. Bailsec.io - 95 - Minter The Minter ...`
            if inline:
                if in_resolution:
                    block.append(line[: inline.start()].strip())
                    break
                line = (line[: inline.start()] + " " + line[inline.end():]).strip()
            block.append(line)
        sections = split_sections(block, BAIL_LABEL_RE, {"recommendations": "recommendation",
                                                         "comments / resolution": "status", "comments /": "status",
                                                         "comments": "status", "resolution": "status"})
        if not sections.get("description"):
            continue
        severity = BAIL_SCALE.get(severity.lower(), severity.capitalize())
        findings.append(finding(local_id or f"Issue_{number + 1:02d}", severity, title, block, sections, url,
                                {"severity": severity}))
    return findings


# Dedaub -------------------------------------------------------------------------------------------
#
# HTML pages (converted to text). Each finding is a heading line marked with zero-width spaces, then
# one line repeating the id and title, with the severity in capitals and the status in lower case
# drawn straight after it:
#     LOW SEVERITY​
#     L1​The Harvester contract creates frontrunning opportunities​
#     L1The Harvester contract creates frontrunning opportunitiesLOWacknowledgedThe `Harvester::autoCompound` ...
#     <more description; the team's answer often starts `Resolved:` / `Partially Resolved:`>
#     CENTRALIZATION ISSUES​  /  OTHER / ADVISORY ISSUES​  /  DISCLAIMER​           (section headings)
# Severities: Critical / High / Medium / Low, plus Centralization, Advisory and Protocol-level considerations
# (kept as informational with the original word).

ZWSP = "\u200b"
DEDAUB_HEADING_RE = re.compile(rf"^([A-Z]{{1,2}}\d{{1,3}}){ZWSP}(.+?){ZWSP}$")
DEDAUB_SECTION_RE = re.compile(rf"^[A-Z][A-Z0-9 &/,()-]+{ZWSP}$|^Proof of Concept\b.*{ZWSP}$")
DEDAUB_SEVERITY = r"CRITICAL|HIGH|MEDIUM|LOW|ADVISORY|CENTRALIZATION|PROTOCOL-LEVEL-CONSIDERATION|INFO"
DEDAUB_STATUS = r"(?:partly |partially |largely )?(?:resolved|acknowledged|open|info|dismissed|fixed)"
DEDAUB_SCALE = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low",
                "advisory": "Informational (Advisory)", "centralization": "Informational (Centralization)",
                "protocol-level-consideration": "Informational (Protocol-level consideration)", "info": "Informational"}
DEDAUB_RESPONSE_RE = re.compile(r"^(?:\*{0,3})((?:Partially |Partly |Largely )?(?:Resolved|Acknowledged|Dismissed|Fixed)"
                                r"(?: by the client| in [^:]{1,60})?)\s*:\s*(.*)$")


def _dedaub_section_severity(line: str) -> str | None:
    word = line.split()[0].lower() if line.split() else ""
    if word in ("critical", "high", "medium", "low"):
        return word
    if "CENTRALIZATION" in line:
        return "centralization"
    if "ADVISORY" in line:
        return "advisory"
    if "PROTOCOL" in line:
        return "protocol-level-consideration"
    return None


def parse_dedaub(text: str, url: str | None) -> list[ParsedFinding]:
    lines = clean_lines(text)
    starts = []
    section = None
    for index, line in enumerate(lines):
        if DEDAUB_SECTION_RE.match(line) and not DEDAUB_HEADING_RE.match(line):
            section = _dedaub_section_severity(line)
            starts.append((index, None, None, None, None, None))  # a section heading ends the previous finding
            continue
        heading = DEDAUB_HEADING_RE.match(line)
        if not heading:
            continue
        local_id, title = heading.group(1), heading.group(2).strip()
        severity, status, body, first, response = section, "", index + 1, None, None
        if body + 1 < len(lines) and re.fullmatch(r"\d{1,3}", lines[body]):
            body += 1  # a list number drawn on its own line
        at = lines[body].find(local_id + title) if body < len(lines) else -1
        if 0 <= at <= 6:  # the repeated line, sometimes after a list number (`3 A6Rebase tokens ...`)
            rest = re.match(rf"^({DEDAUB_SEVERITY})?\s*((?i:{DEDAUB_STATUS}))?(.*)$",
                            lines[body][at + len(local_id + title):], re.DOTALL)
            severity = (rest.group(1) or "").lower() or severity
            status, first = (rest.group(2) or "").strip(), rest.group(3).strip()
            # 2023+ pages repeat the status with the team's note (`acknowledgedAcknowledged*Accepted as ...*`)
            # or the fixing commit (`resolvedResolvedcommit ccbf56cBid::fill ...`).
            note = re.match(rf"^((?i:{DEDAUB_STATUS}))\s*(?:\*([^*]+)\*|((?:in )?commits? [0-9a-f]{{7,40}}"
                            r"(?:(?:,\s*| and )[0-9a-f]{7,40})*))", first)
            if note:
                response = f"{note.group(1)}: {(note.group(2) or note.group(3)).strip()}"
                first = first[note.end():].strip()
            body += 1
        if severity not in DEDAUB_SCALE:
            continue
        starts.append((index, body, local_id, title, (DEDAUB_SCALE[severity], status, response), first))
    findings = []
    for number, (_index, body, local_id, title, meta, first) in enumerate(starts):
        if body is None:
            continue
        stop = starts[number + 1][0] if number + 1 < len(starts) else len(lines)
        block = ([first] if first else []) + lines[body: stop]
        sections = split_sections(block, DEDAUB_RESPONSE_RE, {}, first="description")
        description = sections.pop("description", None)
        if not description:
            continue
        severity, status, note = meta
        response = "\n".join([*([note] if note else []),
                              *(f"{label[:1].upper()}{label[1:]}: {value}" for label, value in sections.items())])
        response = response or None
        findings.append(finding(local_id, severity, title, block, {"description": description, "status": response},
                                url, {"severity": severity, "status": status}))
    return findings


# OpenZeppelin -------------------------------------------------------------------------------------
#
# HTML pages (converted to text). Findings sit under `Critical Severity` / `High Severity` /
# `Medium Severity` / `Low Severity` / `Notes & Additional Information`.
# 2019-23:  [H01] Owner can bypass time checks in markets
#           <paragraphs> / Consider ... / **Update:** Fixed in pull request #12.
# 2023+:    no ids; each finding is a Title Case line after a blank line (2025+ pages also end each
#           finding with a uuid line), then the paragraphs, the recommendation and `***Update:** ...`.
# The recommendation is the last paragraph before the update that starts with "Consider", "We recommend"...

OZ_ZONE_RE = re.compile(r"^(Critical|High|Medium|Low)\s+Severity$|^(Notes?)(?:\s*(?:&|and)\s*Additional Information)?$",
                        re.IGNORECASE)
OZ_ZONE_END_RE = re.compile(r"^(?:Recommendations|Monitoring Recommendations|Conclusions?|Appendix.*|Client[- ]Reported|"
                            r"Security Model and Trust Assumptions|Summary|Scope|System Overview|Privileged Roles)$",
                            re.IGNORECASE)
OZ_ID_RE = re.compile(r"^\[([CHMLN])(\d{2,3})\]\s*(\S.*)$")
OZ_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
OZ_UPDATE_RE = re.compile(r"^\*{0,3}\s*Update\s*:?\*{0,3}\s*:?")
OZ_REC_RE = re.compile(r"^(?:Consider|We (?:recommend|suggest)|It is recommended|To (?:address|mitigate|fix|avoid|prevent|"
                       r"improve|reduce|resolve)|In order to)\b")
OZ_LETTER = {"C": "Critical", "H": "High", "M": "Medium", "L": "Low", "N": "Note"}
OZ_SMALL = {"a", "an", "the", "of", "and", "or", "to", "in", "on", "for", "is", "are", "be", "by", "with", "as", "at",
            "can", "may", "not", "from", "when", "into", "via", "vs", "its", "it", "if", "per"}


def _oz_titleish(line: str) -> bool:
    if not (8 <= len(line) <= 160) or line[-1] in ".:;,!" or line[0] in "*•-–|>#[(" or OZ_UUID_RE.match(line):
        return False
    words = [w for w in re.findall(r"[A-Za-z][\w'-]*", re.sub(r"`[^`]*`", "", line)) if w.lower() not in OZ_SMALL]
    return len(line.split()) >= 2 and bool(words) and sum(w[0].isupper() for w in words) / len(words) >= 0.6


def _oz_finding(local_id: str, severity: str, title: str, body: list[str], url: str | None) -> ParsedFinding | None:
    paragraphs = [line for line in body if line and not OZ_UUID_RE.match(line)]
    update = next((i for i, line in enumerate(paragraphs) if OZ_UPDATE_RE.match(line)), len(paragraphs))
    before, after = paragraphs[:update], paragraphs[update:]
    rec_at = next((i for i in range(len(before) - 1, 0, -1) if OZ_REC_RE.match(before[i])), None)
    description = "\n".join(before[:rec_at] if rec_at else before).strip()
    if len(description) < 60 or not re.search(r"[.)`:]\s*$|\.\s", description):
        return None
    status = "\n".join(after).strip()
    status = re.sub(r"^\*{0,3}\s*Update\s*:?\*{0,3}\s*:?\s*", "", status).replace("*", "").strip() or None
    sections = {"description": description, "recommendation": "\n".join(before[rec_at:]) if rec_at else None,
                "status": status}
    return finding(local_id, severity, title, paragraphs, sections, url, {"severity": severity})


def parse_openzeppelin(text: str, url: str | None) -> list[ParsedFinding]:
    raw = [line.strip() for line in text.splitlines()]
    findings: list[ParsedFinding] = []
    ids = [i for i, line in enumerate(raw) if OZ_ID_RE.match(line)]
    if ids:  # 2019-23: [H01] Title
        for number, index in enumerate(ids):
            stop = ids[number + 1] if number + 1 < len(ids) else len(raw)
            stop = next((i for i in range(index + 1, stop) if OZ_ZONE_END_RE.match(raw[i]) or OZ_ZONE_RE.match(raw[i])),
                        stop)
            letter, digits, title = OZ_ID_RE.match(raw[index]).groups()
            parsed = _oz_finding(f"{letter}{digits}", OZ_LETTER[letter], title, raw[index + 1: stop], url)
            if parsed:
                findings.append(parsed)
        return findings
    starts: list[tuple[int, str | None]] = []  # (title line, severity); severity None ends the previous finding
    severity, after_update = None, False
    for index, line in enumerate(raw):
        zone = OZ_ZONE_RE.match(line)
        if zone:
            severity, after_update = (zone.group(1) or "Note").capitalize(), False
            starts.append((index, None))
            continue
        if OZ_ZONE_END_RE.match(line):
            severity = None
            starts.append((index, None))
            continue
        previous = raw[index - 1] if index else ""
        # 2023-24 pages put a sentence-case title straight after the previous finding's update.
        plain_title = (8 <= len(line) <= 120 and line[-1] not in ".:;,!*" and line[0].isupper()
                       and not OZ_UPDATE_RE.match(line) and len(line.split()) >= 2)
        if severity and ((_oz_titleish(line) and (not previous or OZ_UUID_RE.match(previous)))
                         or (plain_title and (OZ_ZONE_RE.match(previous) or (after_update and previous)))):
            starts.append((index, severity))
            after_update = False
            continue
        if OZ_UPDATE_RE.match(line):
            after_update = True
    counts: dict[str, int] = {}
    for number, (index, level) in enumerate(starts):
        if level is None:
            continue
        stop = starts[number + 1][0] if number + 1 < len(starts) else len(raw)
        parsed = _oz_finding(f"{level[0]}{counts.get(level, 0) + 1:02d}", level, raw[index], raw[index + 1: stop], url)
        if parsed:  # table-of-contents entries have no body and are dropped without using a number
            counts[level] = counts.get(level, 0) + 1
            findings.append(parsed)
    return findings


# Certora ------------------------------------------------------------------------------------------
#
# Manual reviews and formal verification reports, three layouts:
# 2024+:    H-02 Incorrect Asset Unstaking Logic Leads to Over-Unstaking      (or `I-01. Title`, `L-01: Title`)
#           Severity: High Impact: High Likelihood: Medium                    (optional; else the id letter)
#           Description: ... / Recommendation(s): ... / Customer's response: ... / Fix Review: ...
# 2023:     Issue-03: Owner of contract can DoS send()
#           Severity: Medium / Bug description : ... / Exploit scenario : ... / LayerZero's response : ...
# 2021-23:  Severity: High                                                    (FV reports: "List of Main Issues")
#           Issue: Loss of assets
#           Description: ... / Mitigation/Fix: ... / Property Violated: ... / AAVE Response: ...
# Property sections (`P-01. ...`) are verified rules, not findings.

CERT_NOISE_RE = re.compile(r"^(?:Draft|\d{1,3}|Discover)$")
CERT_ID_RE = re.compile(r"^([CHMLI])-(\d{1,3})(?:[.:]\s*|\s+)(\S.*)$")
CERT_ISSUE_RE = re.compile(r"^Issue[- ]?(\d{1,3})\s*:\s*(\S.*)$")
CERT_PLAIN_ISSUE_RE = re.compile(r"^Issue\s*:\s*(\S.*)$")
CERT_SEVERITY_RE = re.compile(r"^Severity\s*:\s*(Critical|High|Medium|Low|Informational|Info|Recommendation|Note)\b",
                              re.IGNORECASE)
CERT_LABEL_RE = re.compile(r"^(Description|Bug description|Recommendations?|Mitigation/Fix|Mitigation|Fix Review|"
                           r"Customer[’']s response|Exploit scenario|Impact|Property\s+Violated|Rules? Broken|"
                           r"[A-Z][\w.]*(?: [A-Z][\w.]*)?[’']s response|[A-Z][\w.]* Response)\s*:\s*(.*)$", re.IGNORECASE)
CERT_END_RE = re.compile(r"^(?:Disclaimer|About Certora|Formal Verification.*|Verification (?:Overview|Methodology|"
                         r"Results|Notations).*|Formal Specification.*|Appendix.*|Notations|Assumptions.*|"
                         r"List of (?:Main )?Issues.*|(?:Critical|High|Medium|Low|Informational)\s+Severity\s+Issues|"
                         r"Informational Issues|Detailed Findings|Properties)$", re.IGNORECASE)
CERT_LETTER = {"C": "Critical", "H": "High", "M": "Medium", "L": "Low", "I": "Informational"}
CERT_SCALE = {"recommendation": "Informational (Recommendation)", "info": "Informational", "note": "Informational"}
CERT_ALIASES = {"bug description": "description", "recommendations": "recommendation", "mitigation/fix": "recommendation",
                "mitigation": "recommendation", "fix review": "status", "exploit scenario": "poc",
                "property violated": "property", "property  violated": "property", "rules broken": "property",
                "rule broken": "property"}


def _cert_severity(word: str) -> str:
    return CERT_SCALE.get(word.lower(), word.capitalize())


def parse_certora(text: str, url: str | None) -> list[ParsedFinding]:
    lines = clean_lines(text, CERT_NOISE_RE)
    starts = []  # (first line of the finding, body start, id, title, severity)
    for index, line in enumerate(lines):
        if re.search(r"(?:\.\s?){4,}", line):
            continue  # table of contents
        window = lines[index + 1: index + 7]
        severity_line = next((CERT_SEVERITY_RE.match(l) for l in window[:3] if CERT_SEVERITY_RE.match(l)), None)
        match = CERT_ID_RE.match(line)
        if match and any(CERT_LABEL_RE.match(l) or CERT_SEVERITY_RE.match(l) or l.startswith("Files:") for l in window):
            severity = _cert_severity(severity_line.group(1)) if severity_line else CERT_LETTER[match.group(1)]
            starts.append((index, index + 1, f"{match.group(1)}-{match.group(2)}", match.group(3), severity))
            continue
        match = CERT_ISSUE_RE.match(line)
        if match and severity_line:
            starts.append((index, index + 1, f"Issue-{match.group(1)}", match.group(2), _cert_severity(severity_line.group(1))))
            continue
        match = CERT_PLAIN_ISSUE_RE.match(line)
        if match:
            back = next((i for i in range(index - 1, max(index - 7, -1), -1) if CERT_SEVERITY_RE.match(lines[i])), None)
            if back is not None and not any(s[0] > back for s in starts):
                severity = _cert_severity(CERT_SEVERITY_RE.match(lines[back]).group(1))
                starts.append((back, index + 1, None, match.group(1), severity))
    findings = []
    for number, (_first, body, local_id, title, severity) in enumerate(starts):
        stop = starts[number + 1][0] if number + 1 < len(starts) else len(lines)
        if local_id:  # the title wraps onto at most two lines before the Severity / Files / label line
            wrap = next((i for i in range(body, min(body + 3, stop)) if CERT_SEVERITY_RE.match(lines[i])
                         or CERT_LABEL_RE.match(lines[i]) or lines[i].startswith("Files:")), body)
            title, body = " ".join([title, *lines[body: wrap]]), wrap
        stop = next((i for i in range(body, stop) if CERT_END_RE.match(lines[i])), stop)
        block = [l for l in lines[body: stop] if not CERT_SEVERITY_RE.match(l)]
        sections = split_sections(block, CERT_LABEL_RE, CERT_ALIASES, first="header")
        responses = [sections.pop(key) for key in list(sections) if key.endswith("response") or key == "status"]
        if responses:  # the customer's answer, then Certora's fix review
            sections["status"] = "\n".join(responses)
        if not sections.get("description"):
            continue
        findings.append(finding(local_id or f"Issue-{number + 1:02d}", severity, title, block, sections, url,
                                {"severity": severity}))
    return findings


# Registry -----------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Firm:
    key: str  # folder in the archive
    name: str
    parse: Callable[[str, str | None], list[ParsedFinding]]
    language: str | None = None  # default language when the report does not show one


# Enabled firms, in sync order (largest gaps in the bank first). Firms that failed the quality gate
# (>= 80% of a 15-report sample yield findings; 10 spot-checked findings have correct boundaries)
# are listed below the dict and stay disabled.
FIRMS: dict[str, Firm] = {firm.key: firm for firm in (
    Firm("peckshield", "PeckShield", parse_peckshield),
    Firm("chainsecurity", "ChainSecurity", parse_chainsecurity),
    Firm("ottersec", "OtterSec", parse_ottersec, language="rust"),
    Firm("halborn", "Halborn", parse_halborn),
    Firm("mixbytes", "MixBytes", parse_mixbytes),
    Firm("abdk", "ABDK", parse_abdk),
    Firm("nethermind", "Nethermind", parse_nethermind),
    Firm("bailsec", "Bailsec", parse_bailsec),
    Firm("certora", "Certora", parse_certora),
    Firm("dedaub", "Dedaub", parse_dedaub),
    Firm("cantina", "Cantina", parse_cantina),
    Firm("openzeppelin", "OpenZeppelin", parse_openzeppelin),
)}

# Gate results on the held-out 15 (reports yielding findings): abdk 13/15, nethermind 14/15, bailsec 15/15,
# certora 14/15, dedaub 14/15, cantina 13/15, openzeppelin 14/15. The misses are reports without findings
# (summaries, studies, deployment checks, "no issues found") and pre-2021 prose layouts.
#
# Disabled:
# - omniscia: the archive holds only each report's introduction page (HTML); the findings are on per-file
#   sub-pages (manual-review/..., code-style/...) that are not mirrored, so no report yields findings.
# - quantstamp: 244 of the 391 mirrored files are HTML pages of certificate.quantstamp.com, which is a
#   JavaScript app: the saved page is a ~1.4 KB shell with no report text. 8 of the 15 held-out reports are
#   such shells, so the gate (>= 80%) cannot be met whatever the parser. Most PDFs are also in x23.
# - runtimeverification: 6 of the 15 held-out reports are formal verification, design or research reports
#   with no findings list (bihu, cbc-casper, cork, zkevm, lean tooling, tinyman review), so at most 9/15 could
#   pass; the rest mix four layouts (`A1.`, `[A3]`, `A03:`, `B01:`) and P1/P2 severities.

PROTOCOL_NOISE_RE = re.compile(
    r"\b(?:PeckShield|Halborn|ChainSecurity|MixBytes|OtterSec|ABDK|Nethermind|Bailsec|Certora|Dedaub|Cantina|"
    r"Spearbit|OpenZeppelin|Smart Contracts?|Security|Audit|Assessment|Report|"
    r"Final|Draft|Review|en|v?[01][ ._]\d(?:[ ._]\d+)?|20\d\d(?: \d\d)?)(?=\s|$)", re.IGNORECASE)


def protocol_name(project: str | None, text: str) -> str | None:
    """The audited project from the catalog, without firm names and report words ("PeckShield  Stone v1.0")."""
    name = re.sub(r"\s+", " ", PROTOCOL_NOISE_RE.sub(" ", project or "")).strip(" -_|")
    if name and name.lower() not in ("view pdf", "pdf", "report"):
        return name
    # OtterSec's catalog only says "View PDF": the cover page starts with the project name.
    for line in text.splitlines()[:6]:
        line = line.strip()
        if line and not re.search(r"Security Assessment|Prepared by|@", line):
            return re.sub(r"\s+Audit$", "", line)[:120]
    return project


# Provenance: documents other sources already hold ----------------------------------------------------


def url_key(url: str) -> str:
    """GitHub blob/raw URLs reduce to repo + path (any branch or commit); others to host + path."""
    parts = urlsplit(unquote(url.strip()))
    host = (parts.hostname or "").lower().removeprefix("www.")
    path = parts.path.rstrip("/")
    if host == "github.com":
        match = re.match(r"^/([^/]+/[^/]+)/(?:blob|raw|tree)/[^/]+/(.+)$", path)
        if match:
            return f"gh:{match.group(1).lower()}/{match.group(2).lower()}"
    if host == "raw.githubusercontent.com":
        match = re.match(r"^/([^/]+/[^/]+)/[^/]+/(.+)$", path)
        if match:
            return f"gh:{match.group(1).lower()}/{match.group(2).lower()}"
    return f"{host}{path.lower()}"


def known_document_urls(source: str) -> set[str]:
    """URL keys of documents other sources already hold (read-only; empty when there is no bank yet)."""
    try:
        from scsi.config import kb_path

        path = kb_path()
        if not path.exists():
            return set()
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            rows = conn.execute("SELECT url FROM documents WHERE source != ?", (source,)).fetchall()
        finally:
            conn.close()
    except Exception:
        return set()
    return {url_key(url) for (url,) in rows if url}


REPORT_STOPWORDS = {"audit", "security", "review", "report", "smart", "contract", "contracts", "the", "and", "for",
                    "protocol", "final", "update", "fix", "finance", "labs", "spearbit", "cantina", "openzeppelin",
                    "quantstamp", "nethermind", "certora", "dedaub", "bailsec", "abdk"}


def report_tokens(text: str | None) -> set[str]:
    text = re.sub(r"^\d{4}-\d\d-\d\d-", "", text or "")  # x23 slugs: `2025-05-12-across-audit`
    return {t for t in re.findall(r"[a-z0-9]+", text.lower())
            if len(t) >= 3 and not t.isdigit() and t not in REPORT_STOPWORDS}


def known_reports(source: str) -> list[tuple[str, str, set[str]]]:
    """(firm, date, protocol tokens) of reports other sources hold. Aggregated datasets such as x23 keep
    one document URL for thousands of reports, so URL matching alone cannot see their overlap."""
    try:
        from scsi.config import kb_path

        path = kb_path()
        if not path.exists():
            return []
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            rows = conn.execute("SELECT r.firm, r.report_date, r.protocol FROM reports r JOIN documents d "
                                "ON d.id = r.document_id WHERE d.source != ?", (source,)).fetchall()
        finally:
            conn.close()
    except Exception:
        return []
    return [(re.sub(r"\W", "", firm.lower()), date[:10], report_tokens(protocol))
            for firm, date, protocol in rows if firm and date and len(date) >= 10]


def already_reported(firm: str, entry: dict, reports: list[tuple[str, str, set[str]]]) -> bool:
    """Same firm, same day and a shared project word: the report is already in the bank from another source."""
    date = (entry.get("date") or "")[:10]
    if len(date) < 10:
        return False
    key = re.sub(r"\W", "", firm.lower())
    tokens = report_tokens(f"{entry.get('project') or ''} {entry.get('title') or ''}")
    return any(key in other and day == date and tokens & words for other, day, words in reports)


# Source ---------------------------------------------------------------------------------------------


class AuditArchiveSource:
    name = "audit-archive"
    licence = "original-publishers (redistributed for research; provenance URL kept)"
    version = "1"
    workers = 2

    def __init__(self, firms: list[str] | None = None):
        self.firms = [FIRMS[key] for key in (firms or FIRMS)]

    def _tree(self, http: Http, firm: str) -> dict[str, str | None]:
        """File name -> sha256 for the firm's files in the mirror."""
        files: dict[str, str | None] = {}
        url: str | None = f"{TREE}reports/{firm}"
        while url:
            response = http.request("GET", url)
            if response is None:
                break
            for item in response.json():
                if item.get("type") == "file":
                    files[item["path"].rsplit("/", 1)[-1]] = (item.get("lfs") or {}).get("oid") or item.get("oid")
            url = response.links.get("next", {}).get("url")
            time.sleep(PAUSE)
        return files

    def discover(self, http: Http):
        known = known_document_urls(self.name)
        reports = known_reports(self.name)
        for firm in self.firms:
            response = http.request("GET", f"{FILES}catalog/{firm.key}.json")
            if response is None:
                print(f"  [{self.name}] {firm.key}: no catalog")
                continue
            catalog = response.json()
            tree = self._tree(http, firm.key)
            counts = {"catalog": len(catalog), "not mirrored": 0, "held-out": 0, "already in bank": 0}
            for entry in catalog:
                file = (entry.get("local_path") or "").rsplit("/", 1)[-1]
                if not file or file not in tree:
                    counts["not mirrored"] += 1
                    continue
                project = entry.get("project") or entry.get("title") or PurePosixPath(file).stem
                if held_out(project) or held_out(entry.get("title")) or held_out(file):
                    counts["held-out"] += 1
                    continue
                report_url = entry.get("report_url") or f"{FILES}reports/{firm.key}/{file}"
                if url_key(report_url) in known or already_reported(firm.name, entry, reports):
                    counts["already in bank"] += 1
                    continue
                path = f"reports/{firm.key}/{file}"
                yield DocRef(
                    external_id=path,
                    fetch_url=FILES + path,
                    url=report_url,
                    title=entry.get("title") or project,
                    version=tree[file] or entry.get("sha256"),
                    extra={"firm": firm.key, "project": project, "date": entry.get("date"),
                           "file_type": entry.get("file_type") or PurePosixPath(file).suffix.lstrip(".")},
                )
            print(f"  [{self.name}] {firm.key}: " + ", ".join(f"{k} {v}" for k, v in counts.items()))

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        time.sleep(PAUSE)
        response = http.request("GET", ref.fetch_url)
        if response is None:
            return None
        if ref.fetch_url.lower().endswith(".pdf") or response.content[:5] == b"%PDF-":
            text = pdf_text(response.content)
        else:
            from scsi.knowledge.sources.c4_reports import html_to_markdown

            text = html_to_markdown(response.content.decode("utf-8", "replace"))
        if held_out_text(text):
            return None  # cites an evaluation contest: never let it into the knowledge bank
        return text

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        firm = FIRMS.get(ref.extra.get("firm") or ref.external_id.split("/")[1])
        if firm is None:
            return ParsedDocument()  # a firm disabled since the fetch
        findings = firm.parse(content, ref.url)
        project = protocol_name(ref.extra.get("project") or ref.title, content)
        date, date_method = ref.extra.get("date") or "", "catalog"
        if len(date) < 10:  # the catalog only knows the year or month: the report's own date is better
            found = find_date(content[:6000])
            if found and found.startswith(date):
                date, date_method = found, "text"
            elif re.fullmatch(r"\d{4}(-\d\d)?", date):
                date, date_method = (f"{date}-01" if len(date) == 7 else f"{date}-01-01"), "catalog-partial"
            else:
                date, date_method = found, "text" if found else None
        categories = infer_categories(f"{project}\n{content[:6000]}")
        return ParsedDocument(reports=[ParsedReport(
            firm=firm.name,
            protocol=project,
            findings=findings,
            categories=categories,
            category_method="keyword-v1" if categories else None,
            chains=report_chains(content),
            language=report_language(content, firm.language),
            audit_type="private",
            report_date=date,
            date_method=date_method,
            validity="valid",
        )])
