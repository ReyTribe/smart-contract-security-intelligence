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

import json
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
from scsi.knowledge.taxonomy import infer_categories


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
    for number, (heading, body_start, severity, title) in enumerate(starts):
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
    for number, (index, label, local_id, title, severity) in enumerate(starts):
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
    for number, (index, body, local_id, title, severity, fields) in enumerate(starts):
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
)}

# Disabled:
# - omniscia: the archive holds only each report's introduction page (HTML); the findings are on per-file
#   sub-pages (manual-review/..., code-style/...) that are not mirrored, so no report yields findings.
# - abdk, nethermind, dedaub, certora, runtimeverification, bailsec, openzeppelin, quantstamp, cantina: no
#   parser yet (samples are downloaded but not evaluated). ABDK findings have no titles (`CVF-12. FIXED`
#   followed by Category / Source / Description); its letter-spaced PDFs now extract cleanly via pdftext.


LANGUAGE_RES = [("solidity", re.compile(r"\b[\w/.-]+\.sol\b|\bpragma solidity\b|\bSolidity\b")),
                ("rust", re.compile(r"\b[\w/.-]+\.rs\b|\bfn\s+\w+\s*\(|\bpub fn\b")),
                ("move", re.compile(r"\b[\w/.-]+\.move\b|\bmodule\s+0x")),
                ("cairo", re.compile(r"\b[\w/.-]+\.cairo\b|\bCairo\b")),
                ("go", re.compile(r"\b[\w/.-]+\.go\b|\bfunc\s+\(")),
                ("vyper", re.compile(r"\b[\w/.-]+\.vy\b|\bVyper\b"))]
SOLANA_RE = re.compile(r"\b(?:Solana|anchor_lang|solana_program|Anchor)\b")
CHAIN_RES = [("solana", SOLANA_RE), ("aptos", re.compile(r"\bAptos\b")), ("sui", re.compile(r"\bSui\b")),
             ("starknet", re.compile(r"\bStarknet\b|\bStarkNet\b")), ("cosmos", re.compile(r"\bCosmos SDK\b|\bCosmWasm\b")),
             ("near", re.compile(r"\bNEAR\b")), ("ton", re.compile(r"\bTON\b|\bFunC\b"))]


def report_language(text: str, default: str | None = None) -> str | None:
    counts = sorted(((len(pattern.findall(text)), language) for language, pattern in LANGUAGE_RES), reverse=True)
    hits, language = counts[0]
    if hits < 3:
        return default
    if language == "rust" and len(SOLANA_RE.findall(text)) >= 3:
        return "solana"  # the bank's other sources label Solana programs this way
    return language


def report_chains(text: str) -> list[str]:
    head = text[:30000]
    return [chain for chain, pattern in CHAIN_RES if len(pattern.findall(head)) >= 3]


PROTOCOL_NOISE_RE = re.compile(
    r"\b(?:PeckShield|Halborn|ChainSecurity|MixBytes|OtterSec|Smart Contracts?|Security|Audit|Assessment|Report|"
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
                if url_key(report_url) in known:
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
