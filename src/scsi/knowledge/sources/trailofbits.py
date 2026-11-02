"""
Trail of Bits security reviews (github.com/trailofbits/publications, reviews/*.pdf).

Licence: CC-BY-SA-4.0 (the repository's LICENSE file; GitHub reports cc-by-sa-4.0).
Attribution is kept through each finding's report URL. Reports from 2022 on also
print "may not be reproduced or distributed ... without the express written
permission of Trail of Bits": the extracted text stays in the local knowledge bank
for search and is not redistributed.

Only blockchain reviews are ingested: README "Security Reviews" rows under
"Blockchain Reviews" and the blockchain "Major Clients" (not Western Digital, nor
the AI/ML, cryptography, product, cloud-native or invariant-development tables).
The README row gives the product name, review month and chain; fix reviews and
letters of attestation are skipped, as are reports about held-out evaluation projects.

Findings look the same from 2017 to today:
    1. Missing validation of _owner argument could ...
    Severity: Medium Difficulty: High
    Type: Data Validation Finding ID: TOB-UNI-001
    Target: UniswapV3Factory.sol
    Description / Exploit Scenario / Recommendation(s)
"""

import re
from pathlib import PurePosixPath

from scsi.knowledge.http import Http, blob_url, raw_url
from scsi.knowledge.markdown import find_date, parse_bracket_findings, parse_report_meta
from scsi.knowledge.pdftext import pdf_text
from scsi.knowledge.sources.base import DocRef, ParsedDocument, ParsedReport, held_out, held_out_text
from scsi.knowledge.taxonomy import infer_categories


REPO = "trailofbits/publications"
BRANCH = "master"
FIRM = "Trail of Bits"

# README sections (### / ####) whose rows are smart-contract or blockchain reviews.
BLOCKCHAIN_SECTIONS = {
    "frax finance", "mobilecoin", "offchain labs", "reserve protocol", "scroll", "uniswap",
    "wallet reviews", "algorand", "avalanche", "bitcoin & derivatives", "ethereum/evm", "nervos",
    "starknet", "solana", "substrate", "tendermint/cosmos", "tezos", "ton", "other/multi-chain",
}
SKIP_PDF_RE = re.compile(r"letterofattestation|letter-of-attestation|fix-?review", re.IGNORECASE)
README_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
README_PDF_RE = re.compile(r"\((reviews/[^)\s]+?\.pdf)\)")
README_MONTH_RE = re.compile(r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?\s+(20\d\d)\b")
MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]

TOB_HEADING_RE = re.compile(r"^(\d{1,3})\.\s+(\S.*)$")
TOB_SEVERITY_RE = re.compile(r"^Severity:\s*(\w+)(?:\s+Difficulty:\s*([\w/]+))?", re.IGNORECASE)
TOB_DIFFICULTY_RE = re.compile(r"Difficulty:\s*([\w/]+)", re.IGNORECASE)
TOB_TYPE_RE = re.compile(r"^Type:\s*(.+?)(?:\s+Finding\s*ID:\s*(\S+))?\s*$", re.IGNORECASE)
TOB_FINDING_ID_RE = re.compile(r"Finding\s*ID:\s*(\S+)", re.IGNORECASE)
TOB_LABEL_ONLY_RE = re.compile(r"^(?:Severity|Difficulty|Type|Finding\s*ID|Targets?):$", re.IGNORECASE)
TOB_TARGET_RE = re.compile(r"^Targets?:\s*(.*)$", re.IGNORECASE)
TOB_LABELS = {"description", "exploit scenario", "exploit scenarios", "recommendation", "recommendations",
              "references", "fix status", "fix analysis"}
TOB_NOISE_RE = re.compile(
    r"^(?:PUBLIC|CONFIDENTIAL|"
    r"(?:©\s*\d{4}\s+)?Trail\s*of\s*Bits\b.*\|\s*\d+|"  # © 2021 Trail of Bits Uniswap V3 Core Assessment | 21
    r"Trail\s*of\s*Bits\s+\d+\s+.*)$"                   # Trail of Bits 29 Uniswap v4 Core Security Assessment
)
# After the last finding: appendices and summaries.
TOB_END_RE = re.compile(r"^(?:Summary of Recommendations|Appendix\b.*|Fix Log|[A-H]\.\s*[A-Z][\w,&/'() -]{3,70})$")
SEVERITY_LETTERS = {"critical": "C", "high": "H", "medium": "M", "low": "L", "informational": "I",
                    "info": "I", "undetermined": "U", "undefined": "U"}
# Difficulty is how hard a finding is to exploit, so its inverse is the likelihood.
LIKELIHOOD_FROM_DIFFICULTY = {"low": "High", "medium": "Medium", "high": "Low"}
LANGUAGE_BY_EXTENSION = [("solidity", ".sol"), ("vyper", ".vy"), ("rust", ".rs"), ("go", ".go"),
                         ("move", ".move"), ("cairo", ".cairo"), ("func", ".fc")]


def parse_readme(readme: str) -> list[dict]:
    """Blockchain review rows of the README: one entry per report PDF, in README order."""
    rows: list[dict] = []
    in_reviews = False
    section = None
    for line in readme.splitlines():
        if line.startswith("## "):
            in_reviews = line.strip() == "## Security Reviews"
            continue
        if not in_reviews:
            continue
        heading = re.match(r"^#{3,4}\s+(.+?)\s*$", line)
        if heading:
            section = heading.group(1).strip()
            continue
        if not line.startswith("|") or (section or "").lower() not in BLOCKCHAIN_SECTIONS:
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        product_link = README_LINK_RE.search(cells[0]) if cells else None
        product = product_link.group(1).strip() if product_link else (cells[0] if cells else "")
        month = README_MONTH_RE.search(cells[1]) if len(cells) > 1 else None
        for path in README_PDF_RE.findall(line):
            if SKIP_PDF_RE.search(path):
                continue
            rows.append({
                "path": path,
                "product": product,
                "chain": section,
                "month": f"{month.group(2)}-{MONTHS.index(month.group(1).lower()[:3]) + 1:02d}" if month else None,
            })
    return rows


def _header_fields(lines: list[str]) -> dict[str, str]:
    fields: dict[str, str] = {}
    target: list[str] | None = None
    for line in lines:
        severity = TOB_SEVERITY_RE.match(line)
        if severity:
            fields["severity"] = severity.group(1)
        difficulty = TOB_DIFFICULTY_RE.search(line)
        if difficulty:
            fields["difficulty"] = difficulty.group(1)
        kind = TOB_TYPE_RE.match(line)
        if kind:
            fields["type"] = TOB_FINDING_ID_RE.sub("", kind.group(1)).strip()
        finding_id = TOB_FINDING_ID_RE.search(line)
        if finding_id:
            fields["finding_id"] = finding_id.group(1)
        if TOB_TARGET_RE.match(line):
            target = [TOB_TARGET_RE.match(line).group(1)]
        elif target is not None and not (severity or difficulty or kind or finding_id):
            target.append(line)  # wrapped list of targets
    if target:
        fields["target"] = " ".join(part for part in target if part).strip()
    return fields


def tob_pdf_to_markdown(text: str, name: str) -> str:
    """
    Findings become `# [M-01] Title` blocks: a header (Severity / Difficulty / Type /
    Finding ID / Target, one per line) then `## Description`, `## Exploit Scenario`,
    `## Recommendations`. A finding heading is `N. Title` followed within a few lines
    by `Severity:`, so the summary table and numbered prose are not mistaken for one.
    """
    lines = [line.strip() for line in text.splitlines()]
    lines = [line for line in lines if line and not TOB_NOISE_RE.match(line)]
    # Some exports put each header value on the line after its label (`Severity:` / `High`).
    joined: list[str] = []
    for line in lines:
        if joined and TOB_LABEL_ONLY_RE.match(joined[-1]):
            joined[-1] = f"{joined[-1]} {line}"
        else:
            joined.append(line)
    lines = joined

    starts: list[tuple[int, int]] = []  # (heading line, severity line)
    for index, line in enumerate(lines):
        if not TOB_HEADING_RE.match(line):
            continue
        for offset in range(1, 5):
            if index + offset >= len(lines):
                break
            if TOB_SEVERITY_RE.match(lines[index + offset]):
                starts.append((index, index + offset))
                break
            if TOB_HEADING_RE.match(lines[index + offset]):
                break
    if not starts:
        return ""

    summary_at = max((i for i, line in enumerate(lines[:starts[0][0]]) if line.lower() == "executive summary"),
                     default=None)
    summary = lines[summary_at + 1: summary_at + 40] if summary_at is not None else []
    out = [*lines[:12], "", f"# About {name}", *summary, ""]

    counters: dict[str, int] = {}
    for number, (heading, severity_line) in enumerate(starts):
        end = starts[number + 1][0] if number + 1 < len(starts) else len(lines)
        title = " ".join([TOB_HEADING_RE.match(lines[heading]).group(2), *lines[heading + 1: severity_line]])
        body_start = next((i for i in range(severity_line, end) if lines[i].lower() in TOB_LABELS), end)
        fields = _header_fields(lines[severity_line: body_start])

        letter = SEVERITY_LETTERS.get(fields.get("severity", "").lower(), "I")
        counters[letter] = counters.get(letter, 0) + 1
        out.append(f"# [{letter}-{counters[letter]:02d}] {title.strip()}")
        for label, key in (("Severity", "severity"), ("Difficulty", "difficulty"), ("Type", "type"),
                           ("Finding ID", "finding_id"), ("Target", "target")):
            if fields.get(key):
                out.append(f"{label}: {fields[key]}")
        for line in lines[body_start: end]:
            if number + 1 == len(starts) and TOB_END_RE.match(line):
                break  # appendices after the last finding
            out.append(f"## {line}" if line.lower() in TOB_LABELS else line)
        out.append("")
    return "\n".join(out)


def _language(content: str, chain: str | None) -> str | None:
    targets = " ".join(re.findall(r"^Target: (.*)$", content, re.MULTILINE))
    counts = [(targets.count(ext), language) for language, ext in LANGUAGE_BY_EXTENSION]
    best = max(counts)
    if not best[0]:
        return "solana" if chain == "Solana" else None
    return "solana" if chain == "Solana" and best[1] == "rust" else best[1]


class TrailOfBitsSource:
    name = "trailofbits"
    licence = "CC-BY-SA-4.0"
    version = "2"

    def discover(self, http: Http):
        tree = {item["path"]: item.get("sha") for item in http.github_tree(REPO, BRANCH)}
        readme = http.raw(REPO, BRANCH, "README.md") or ""
        seen = set()
        for row in parse_readme(readme):
            path = row["path"]
            if path in seen or path not in tree:
                continue
            seen.add(path)
            stem = PurePosixPath(path).stem
            if held_out(row["product"]) or held_out(stem):
                continue
            yield DocRef(external_id=path, fetch_url=raw_url(REPO, BRANCH, path), url=blob_url(REPO, BRANCH, path),
                         title=stem, version=tree[path],
                         extra={"product": row["product"], "chain": row["chain"], "month": row["month"]})

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        response = http.request("GET", ref.fetch_url)
        if response is None:
            return None
        text = pdf_text(response.content)
        if held_out_text(text):
            return None  # cites an evaluation contest: never let it into the knowledge bank
        return tob_pdf_to_markdown(text, ref.extra.get("product") or ref.title) or None

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        findings = parse_bracket_findings(content)
        for finding in findings:
            header, _, _ = finding.body.partition("\n## ")
            fields = dict(re.findall(r"^(Severity|Difficulty|Type|Finding ID|Target): (.+)$", header, re.MULTILINE))
            finding.severity_original = fields.get("Severity") or finding.severity_original
            finding.location = fields.get("Target")
            finding.likelihood = LIKELIHOOD_FROM_DIFFICULTY.get((fields.get("Difficulty") or "").lower())
            if finding.description:
                # The header lines are labels, not prose.
                finding.description = re.sub(r"^(Difficulty|Type|Finding ID|Target): .*\n?", "",
                                             finding.description, flags=re.MULTILINE).strip() or None

        meta = parse_report_meta(content)
        product = ref.extra.get("product") or meta.protocol or ref.title
        chain = ref.extra.get("chain")
        categories = infer_categories(f"{product}\n{meta.summary or ''}")

        date, date_method = find_date(content[:3000]), "text"
        if not date and ref.extra.get("month"):
            date, date_method = f"{ref.extra['month']}-01", "readme-month"
        if not date:
            month = re.match(r"(20\d\d)-(\d\d)", ref.title)
            date, date_method = (f"{month.group(1)}-{month.group(2)}-01", "filename-month") if month else (None, None)

        return ParsedDocument(reports=[ParsedReport(
            firm=FIRM,
            protocol=product,
            findings=findings,
            categories=categories,
            category_method="keyword-v1" if categories else None,
            chains=[chain] if chain else [],
            language=_language(content, chain),
            audit_type="private",
            report_date=date,
            date_method=date_method,
            audited_commit=meta.audited_commit,
            scope_repo=meta.scope_repo,
            summary=meta.summary,
            validity="valid",
        )])
