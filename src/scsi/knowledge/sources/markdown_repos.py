"""
Firms that publish one markdown file per audit in a GitHub repo, using
`# [M-01] Title` finding headings: Pashov Audit Group and Shieldify.
"""

import re
from pathlib import PurePosixPath

from scsi.knowledge.http import Http, blob_url, raw_url
from scsi.knowledge.markdown import find_date, parse_bracket_findings, parse_report_meta
from scsi.knowledge.sources.base import DocRef, ParsedDocument, ParsedReport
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

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        meta = parse_report_meta(content)
        findings = parse_bracket_findings(content)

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
