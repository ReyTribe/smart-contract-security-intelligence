"""
Firms that publish one markdown file per audit in a GitHub repo, using
`# [M-01] Title` finding headings: Pashov Audit Group and Shieldify.
"""

import json
import re
from pathlib import PurePosixPath

from scsi.knowledge.http import Http, blob_url, raw_url
from scsi.knowledge.markdown import (find_date, parse_bracket_findings, parse_report_meta,
                                     parse_severity_section_findings, parse_sherlock_findings)
from scsi.knowledge.pdftext import pdf_text
from scsi.knowledge.sources.base import DocRef, ParsedDocument, ParsedReport, held_out, held_out_text
from scsi.knowledge.taxonomy import infer_categories


class MarkdownReportRepo:
    name: str
    licence = "none-declared"
    version = "2"
    repo: str
    branch: str
    firm: str
    prefixes: tuple[str, ...]

    def discover(self, http: Http):
        hints = self.category_hints(http)
        for item in http.github_tree(self.repo, self.branch):
            path = item["path"]
            if not path.endswith(".md") or not path.startswith(self.prefixes):
                continue
            if PurePosixPath(path).name.lower() == "readme.md":
                continue
            stem = PurePosixPath(path).stem
            yield DocRef(
                external_id=path,
                fetch_url=raw_url(self.repo, self.branch, path),
                url=blob_url(self.repo, self.branch, path),
                title=stem,
                version=item.get("sha"),
                extra=hints.get(stem.lower(), {}),
            )

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        if not find_date(ref.title):
            # Upper bound on the audit date for reports that state none.
            commits = http.github(f"repos/{self.repo}/commits", {"path": ref.external_id, "per_page": 100})
            if commits:
                ref.extra["first_commit_date"] = commits[-1]["commit"]["committer"]["date"][:10]
        return http.text(ref.fetch_url)

    def category_hints(self, http: Http) -> dict[str, dict]:
        return {}

    def parse_findings(self, content: str):
        return parse_bracket_findings(content)

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        meta = parse_report_meta(content)
        findings = self.parse_findings(content)

        categories = ref.extra.get("categories") or []
        method = "publisher" if categories else None
        if not categories:
            categories = infer_categories(f"{meta.protocol or ''}\n{meta.summary or ''}")
            method = "keyword-v1" if categories else None

        date = find_date(ref.title)
        date_method = "filename" if date else None
        if not date:
            date = find_date(content[:6000])
            date_method = "text" if date else None
        if not date and ref.extra.get("first_commit_date"):
            date, date_method = ref.extra["first_commit_date"], "repo-first-commit"

        protocol = meta.protocol or re.split(r"[-_](?:security|audit)", ref.title, flags=re.I)[0]

        return ParsedDocument(reports=[ParsedReport(
            firm=self.firm,
            protocol=protocol,
            findings=findings,
            categories=categories,
            category_method=method,
            chains=ref.extra.get("chains") or [],
            language=_language(ref.extra.get("chains") or []),
            audit_type="private",
            report_date=date,
            date_method=date_method,
            audited_commit=meta.audited_commit,
            scope_repo=meta.scope_repo,
            summary=meta.summary,
            validity="valid",
        )])


def _language(labels: list[str]) -> str | None:
    lowered = {label.lower() for label in labels}
    for language in ("solidity", "vyper", "rust", "move", "cairo", "go", "func", "tolk"):
        if language in lowered:
            return language
    return None


# Pashov README section headings -> our protocol categories.
PASHOV_SECTIONS = {
    "dex": "dex",
    "lending": "lending",
    "stablecoin": "stablecoin",
    "asset management": "vault-yield",
    "yield": "vault-yield",
    "fundraising & tokensales": "launchpad",
    "launchpads": "launchpad",
    "game": "nft-gaming",
    "rwas": "rwa",
}
README_PDF_RE = re.compile(r"\((?:team|solo|agentic)/pdf/([^)]+?)\.pdf\)")
BADGE_RE = re.compile(r"badge/-\s+(.+?)\s+-[0-9a-fA-F]{6}")


class PashovSource(MarkdownReportRepo):
    name = "pashov"
    repo = "pashov/audits"
    branch = "master"
    firm = "Pashov Audit Group"
    prefixes = ("team/md/", "solo/md/", "agentic/md/")

    def category_hints(self, http: Http) -> dict[str, dict]:
        readme = http.raw(self.repo, self.branch, "README.md") or ""
        hints: dict[str, dict] = {}
        section = None

        for line in readme.splitlines():
            heading = re.match(r"^#{2,4}\s+(.+?)\s*$", line)
            if heading:
                section = heading.group(1).strip().lower()
                continue
            if not line.startswith("|"):
                continue

            project_cell = line.split("|")[1].strip() if line.count("|") > 2 else ""
            category = PASHOV_SECTIONS.get(section or "")
            categories = [category] if category else infer_categories(project_cell * 2)
            chains = [label.strip() for label in BADGE_RE.findall(line)]

            for stem in README_PDF_RE.findall(line):
                hints[stem.lower()] = {
                    "categories": categories,
                    "chains": chains,
                    "readme_project": project_cell,
                }
        return hints


class ShieldifySource(MarkdownReportRepo):
    name = "shieldify"
    repo = "shieldify-security/audits-portfolio-md"
    branch = "main"
    firm = "Shieldify"
    prefixes = ("",)


class CyfrinSource(MarkdownReportRepo):
    """Cyfrin's private audit reports, published as markdown next to the PDFs."""

    name = "cyfrin"
    repo = "Cyfrin/cyfrin-audit-reports"
    branch = "main"
    firm = "Cyfrin"
    prefixes = ("reports_md/",)

    def parse_findings(self, content: str):
        return parse_severity_section_findings(content)


# PDF reports ---------------------------------------------------------------

PDF_SECTION_LINES = {
    "severity", "description", "impact", "likelihood", "recommendation", "recommendations",
    "team response", "proof of concept", "location of affected code", "location of the code",
    "reported by", "root cause", "attack path", "fix", "status",
}
PDF_FINDING_RE = re.compile(r"^\[([CHMLIG])-(\d+)\]\s*(.*)$")
PDF_ABOUT_RE = re.compile(r"^\d+\s*\.\s*(About .+)$")
PDF_FINDINGS_HEADING_RE = re.compile(r"^\d+\s*\.\s*Findings\s*$", re.IGNORECASE)


def pdf_text_to_markdown(text: str) -> str:
    """
    Turn extracted audit-PDF text into the markdown shape the bracket
    parser understands: findings after the "N. Findings" heading become
    `# [M-01] Title` (wrapped title lines joined) and known section labels
    become `## Label`. The summary table before that heading is dropped.
    """
    lines = [line.rstrip() for line in text.splitlines()]
    findings_at = next((i for i, line in enumerate(lines) if PDF_FINDINGS_HEADING_RE.match(line.strip())), None)
    head = lines[:findings_at] if findings_at is not None else []
    body = lines[findings_at + 1:] if findings_at is not None else lines

    out = []
    for line in head:
        about = PDF_ABOUT_RE.match(line.strip())
        out.append(f"# {about.group(1)}" if about else line)

    title_parts: list[str] | None = None
    for line in body:
        stripped = line.strip()
        if stripped.isdigit():
            continue  # page numbers
        finding = PDF_FINDING_RE.match(stripped)
        if finding:
            title_parts = [f"[{finding.group(1)}-{finding.group(2)}]", finding.group(3)]
            continue
        if title_parts is not None:
            if stripped.lower() in PDF_SECTION_LINES:
                out.append("# " + " ".join(p for p in title_parts if p).strip())
                title_parts = None
                out.append(f"## {stripped}")
            else:
                title_parts.append(stripped)
            continue
        out.append(f"## {stripped}" if stripped.lower() in PDF_SECTION_LINES else line)
    return "\n".join(out)


class ShieldifyPdfSource(MarkdownReportRepo):
    """Shieldify reports published only as PDF (not in audits-portfolio-md)."""

    name = "shieldify-pdf"
    repo = "shieldify-security/audits-portfolio"
    branch = "main"
    firm = "Shieldify"
    prefixes = ("reports/",)
    version = "1"
    markdown_repo = "shieldify-security/audits-portfolio-md"

    def discover(self, http: Http):
        markdown = {_norm(PurePosixPath(i["path"]).stem) for i in http.github_tree(self.markdown_repo, "main")}
        for item in http.github_tree(self.repo, self.branch):
            path = item["path"]
            if not (path.startswith(self.prefixes) and path.endswith(".pdf")):
                continue
            stem = PurePosixPath(path).stem
            if _norm(stem) in markdown:
                continue
            yield DocRef(external_id=path, fetch_url=raw_url(self.repo, self.branch, path),
                         url=blob_url(self.repo, self.branch, path), title=stem, version=item.get("sha"))

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        import io
        from pypdf import PdfReader

        if not find_date(ref.title):
            commits = http.github(f"repos/{self.repo}/commits", {"path": ref.external_id, "per_page": 100})
            if commits:
                ref.extra["first_commit_date"] = commits[-1]["commit"]["committer"]["date"][:10]
        response = http.request("GET", ref.fetch_url)
        if response is None:
            return None
        reader = PdfReader(io.BytesIO(response.content))
        text = "\n".join(page.extract_text() or "" for page in reader.pages)
        return pdf_text_to_markdown(text)


def _norm(stem: str) -> str:
    return re.sub(r"[^a-z0-9]", "", stem.lower().replace("security-review", ""))


# Zellic ---------------------------------------------------------------------

# Layouts: current reports number findings `3.1. Title` with a `Target / Category / Severity` table;
# older LaTeX ones (2022-23) use `3 Detailed Findings`, `3.1 Title` and `• Severity: High` bullets;
# some Google-Docs exports put every number and label on a line of its own (`3.` / `Detailed Findings`,
# `●` / `Target:` / `Pool`); multi-component reports have several sections (`3. Stdlib Findings`,
# `4. Initia Findings`).
_ZELLIC_SECTION = r"\d+\.?\s*(?:Detailed|[A-Z][\w/&' -]{0,40}?)\s*Findings"
ZELLIC_FINDING_RE = re.compile(rf"^(?:{_ZELLIC_SECTION}\s*)?(\d+)\.(\d+)\.?\s+(.+)$")
ZELLIC_DOTTED_RE = re.compile(rf"^(?:{_ZELLIC_SECTION}\s*)?\d+\.\d+\.\s")
ZELLIC_SECTION_RE = re.compile(r"^(\d+)\.?\s*(?:Detailed|[A-Z][\w/&' -]{0,40}?)\s*Findings(?:\d|\s|$)")
ZELLIC_FIELD_RE = re.compile(r"^(?:[•●]\s*)?(?:T\s?arget|Category)\b")
ZELLIC_SEVERITY_RE = re.compile(r"Severity\s*:?\s+(Critical|High|Medium|Low|Informational)\b", re.IGNORECASE)
ZELLIC_LABELS = {"description", "impact", "recommendations", "recommendation", "remediation", "proof of concept"}
ZELLIC_NOISE_RE = re.compile(r"^(Zellic © \d{4}.*Page \d+ of \d+|.* Assessment (January|February|March|April|May|June|"
                             r"July|August|September|October|November|December) \d{1,2}, \d{4}|Zellic \d+ .+|Zellic|\d+)$")
ZELLIC_SPLIT_RE = re.compile(r"^(?:\d+\.(?:\d+\.)?|[•●]|(?:[•●]\s*)?(?:Target|Severity|Impact|Category|Likelihood):)$")
ZELLIC_LANGUAGE = [("solana", ("Solana", "anchor_lang", "solana_program")), ("move", (".move", "Sui ", "Aptos")),
                   ("cairo", (".cairo", "Starknet")), ("rust", (".rs ", ".rs\n")), ("solidity", (".sol ", ".sol\n", "Solidity"))]


def _join_split_labels(lines: list[str]) -> list[str]:
    """`3.` + `Detailed Findings` -> `3. Detailed Findings`; `●` + `Target:` + `Pool` -> `● Target: Pool`."""
    out: list[str] = []
    pending = ""
    for line in lines:
        if not line:
            continue
        line = f"{pending} {line}".strip() if pending else line
        if ZELLIC_SPLIT_RE.match(line):
            pending = line
            continue
        pending = ""
        out.append(line)
    if pending:
        out.append(pending)
    return out


def zellic_pdf_to_markdown(text: str, name: str) -> str:
    """Zellic reports: findings are `3.N. Title` under "Detailed Findings", each with a
    Target/Category/Severity block and Description / Impact / Recommendations / Remediation."""
    lines = _join_split_labels([line.strip() for line in text.splitlines()])
    # The table of contents lists each findings heading first; a section starts at its last occurrence.
    starts: dict[str, int] = {}
    for i, line in enumerate(lines):
        section = ZELLIC_SECTION_RE.match(line)
        if section:
            starts[section.group(1)] = i
    if not starts:
        return ""
    out = [f"# About {name}", *lines[:40], ""]
    counters: dict[str, int] = {}

    for section, start in sorted(starts.items(), key=lambda item: item[1]):
        next_section = re.compile(rf"^{int(section) + 1}\.?\s+[A-Z][\w ,&'/-]{{2,60}}")
        current: list[str] | None = None
        title: list[str] = []

        def flush():
            if current is None:  # noqa: B023 (called within this iteration)
                return
            block = "\n".join(current)  # noqa: B023 (called within this iteration)
            severity = ZELLIC_SEVERITY_RE.search(block)
            letter = (severity.group(1)[0].upper() if severity else "I")
            counters[letter] = counters.get(letter, 0) + 1
            out.extend([f"# [{letter}-{counters[letter]:02d}] {' '.join(title).strip()}", block, ""])  # noqa: B023 (called within this iteration)

        def is_heading(index: int) -> bool:
            finding = ZELLIC_FINDING_RE.match(lines[index])
            if not finding or finding.group(1) != section:  # noqa: B023 (called within this iteration)
                return False
            if ZELLIC_DOTTED_RE.match(lines[index]):  # `3.1.` numbering is unambiguous
                return True
            # `3.1 Title` could be prose ("3.5 ETH was sent"): require the field block right after it.
            following = [line for line in lines[index + 1:index + 8] if not ZELLIC_NOISE_RE.match(line)]
            return any(ZELLIC_FIELD_RE.match(line) for line in following[:4])

        for index in range(start, len(lines)):
            line = lines[index]
            finding = ZELLIC_FINDING_RE.match(line)
            if index > start and next_section.match(line) and (not finding or finding.group(1) != section):
                break  # next top-level section (Discussion, Threat Model, another component's findings)
            if ZELLIC_NOISE_RE.match(line):
                continue
            if finding and is_heading(index):
                flush()
                current, title = [], [finding.group(3)]
                continue
            if current is None:
                continue
            if not current and not ZELLIC_FIELD_RE.match(line):
                title.append(line)  # wrapped title
                continue
            current.append(f"## {line}" if line.lower() in ZELLIC_LABELS else line)
        flush()
    return "\n".join(out)


class ZellicSource(MarkdownReportRepo):
    """Zellic's published reports (PDF only): strong on Solana, Move, Cairo and Rust."""

    name = "zellic"
    repo = "Zellic/publications"
    branch = "master"
    firm = "Zellic"
    prefixes = ("",)

    def discover(self, http: Http):
        for item in http.github_tree(self.repo, self.branch):
            path = item["path"]
            if path.endswith(".pdf") and "Zellic Audit Report" in path:
                stem = PurePosixPath(path).stem
                if held_out(stem.split(" - Zellic")[0]):
                    continue
                yield DocRef(external_id=path, fetch_url=raw_url(self.repo, self.branch, path),
                             url=blob_url(self.repo, self.branch, path), title=stem, version=item.get("sha"))

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        response = http.request("GET", ref.fetch_url)
        if response is None:
            return None
        text = pdf_text(response.content)
        if held_out_text(text):
            return None  # about an evaluation contest: never let it into the knowledge bank
        return zellic_pdf_to_markdown(text, ref.title.split(" - Zellic")[0].strip()) or None

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        document = super().parse(ref, content)
        for report in document.reports:
            report.protocol = ref.title.split(" - Zellic")[0].strip()
            report.language = next((lang for lang, needles in ZELLIC_LANGUAGE if any(n in content for n in needles)), None)
        return document


# Sherlock audit reports (PDF) --------------------------------------------------

# `Issue M-1: Title`; 2022 reports also write `Issue H 01 Title`, `Issue M-1 Title`, `Issue I-01: Title`
# or plain `Issue 01` with the severity given further down (`Severity` / `High`).
SHERLOCK_PDF_ISSUE_RE = re.compile(r"^Issue\s+(?:([CHMLI])[\s\x00-]?)?(\d{1,3})\b\s*:?\s*(.*)$")
SHERLOCK_PDF_SEVERITY_RE = re.compile(r"^(Critical|High|Medium|Low|Informational|Info)\b", re.IGNORECASE)
SHERLOCK_PDF_SECTIONS = {"Summary", "Impact", "Mitigation", "Root Cause", "Vulnerability Detail", "Recommendation",
                         "Discussion", "PoC", "Internal Pre-conditions", "External Pre-conditions", "Attack Path"}


def _sherlock_issue_letter(lines: list[str], index: int) -> str | None:
    """Severity of an `Issue 01` heading: the line after the first `Severity` label below it."""
    for offset in range(1, 30):
        if index + offset + 1 >= len(lines) or SHERLOCK_PDF_ISSUE_RE.match(lines[index + offset].strip()):
            return None
        if lines[index + offset].strip() == "Severity":
            level = SHERLOCK_PDF_SEVERITY_RE.match(lines[index + offset + 1].strip())
            return level.group(1)[0].upper() if level else None
    return None


def sherlock_pdf_to_markdown(text: str) -> str:
    """`Issue M-1: Title` (title may wrap) followed by `Source: <judging issue>` -> `# Issue M-1: Title`."""
    out: list[str] = []
    title: list[str] | None = None
    lines = text.splitlines()
    for index, raw in enumerate(lines):
        line = raw.strip()
        if line.startswith("## ") and line[3:] in SHERLOCK_PDF_SECTIONS | {"Vulnerability Detail"}:
            line = line[3:]  # already converted (re-parse of the raw cache): stays idempotent
        issue = SHERLOCK_PDF_ISSUE_RE.match(line)
        if issue:
            letter = issue.group(1) or _sherlock_issue_letter(lines, index)
            if letter:
                title = [f"Issue {letter}-{issue.group(2)}:", issue.group(3)]
                continue
        if title is not None:
            if line.startswith("Source:") or line in {"Summary", "Vulnerability Detail", "Root Cause", "Severity"}:
                out.append("# " + " ".join(part for part in title if part).replace("- ", "-").strip())
                title = None
                if line != "Severity":
                    out.append(line if line.startswith("Source:") else f"## {line}")
            else:
                title.append(line)
            continue
        out.append(f"## {line}" if line in SHERLOCK_PDF_SECTIONS else line)
    return "\n".join(out)


class SherlockReportsSource(MarkdownReportRepo):
    """Sherlock's final audit reports (contests and collaborative audits), published as PDFs.
    Contest reports overlap the judging repos (dedup handles that); collaborative audits and
    contests after the judging repos stopped (2025-07) are new."""

    name = "sherlock-reports"
    repo = "sherlock-protocol/sherlock-reports"
    branch = "main"
    firm = "Sherlock"
    prefixes = ("audits/",)
    version = "4"

    def discover(self, http: Http):
        for item in http.github_tree(self.repo, self.branch):
            path = item["path"]
            if path.startswith(self.prefixes) and path.endswith(".pdf"):
                yield DocRef(external_id=path, fetch_url=raw_url(self.repo, self.branch, path),
                             url=blob_url(self.repo, self.branch, path), title=PurePosixPath(path).stem,
                             version=item.get("sha"))

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        import io
        from pypdf import PdfReader
        from scsi.knowledge.dossier import HOLDOUT

        response = http.request("GET", ref.fetch_url)
        if response is None:
            return None
        reader = PdfReader(io.BytesIO(response.content))
        text = "\n".join(page.extract_text() or "" for page in reader.pages)
        held = [d["repo"].split("/")[-1] for d in json.loads(HOLDOUT.read_text())["documents"]] if HOLDOUT.exists() else []
        if any(slug in text for slug in held):
            return None  # an evaluation contest: never let it into the knowledge bank
        return sherlock_pdf_to_markdown(text) or None

    def parse_findings(self, content: str):
        # The raw cache holds converted text; converting again picks up heading variants added later.
        return parse_sherlock_findings(sherlock_pdf_to_markdown(content))

