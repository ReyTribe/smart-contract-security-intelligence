"""
Public audit contests: Sherlock judging repos and Code4rena findings repos.

Contest repos are named YYYY-MM-<protocol>-judging / -findings. The contest
month is used as the report date because it is when the code was frozen,
which is what time-held-out evaluation needs.
"""

import re

from scsi.knowledge.http import Http, blob_url, raw_url
from scsi.knowledge.markdown import parse_c4_findings, parse_front_matter, parse_sherlock_findings
from scsi.knowledge.sources.base import DocRef, ParsedDocument, ParsedReport
from scsi.knowledge.taxonomy import infer_categories


SLUG_RE = re.compile(r"^(20\d\d)-(\d\d)-(.+?)-(?:judging|findings)$")


def _slug_parts(repo_name: str) -> tuple[str | None, str]:
    match = SLUG_RE.match(repo_name)
    if not match:
        return None, repo_name
    year, month, slug = match.groups()
    return f"{year}-{month}-01", slug


def _contest_repos(http: Http, org: str, suffix: str) -> list[dict]:
    repos = http.github_paginated(f"orgs/{org}/repos", {"type": "public"})
    return [repo for repo in repos if repo["name"].endswith(suffix) and not repo.get("private")]


class SherlockSource:
    name = "sherlock"
    licence = "none-declared"
    version = "1"
    org = "sherlock-audit"

    def discover(self, http: Http):
        for repo in _contest_repos(http, self.org, "-judging"):
            name, branch = repo["name"], repo["default_branch"]
            contest_repo = f"{self.org}/{name.removesuffix('-judging')}"
            yield DocRef(
                external_id=name,
                fetch_url=raw_url(f"{self.org}/{name}", branch, "README.md"),
                url=f"https://github.com/{self.org}/{name}",
                title=name,
                version=repo.get("pushed_at"),
                extra={"contest_repo": contest_repo, "created_at": repo.get("created_at")},
            )

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        judging = http.text(ref.fetch_url)
        if not judging or "# Issue " not in judging:
            return None
        # The contest repo README describes the protocol; keep its head so
        # the category can be inferred. It is stored inside the document.
        contest = None
        for branch in ("main", "master"):
            contest = http.raw(ref.extra["contest_repo"], branch, "README.md")
            if contest:
                break
        if contest:
            judging += "\n\n<!-- scsi:contest-readme -->\n" + contest[:8000]
        return judging

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        judging, _, contest = content.partition("<!-- scsi:contest-readme -->")
        date, slug = _slug_parts(ref.external_id)
        findings = parse_sherlock_findings(judging)
        categories = infer_categories(contest or judging[:20000])

        return ParsedDocument(reports=[ParsedReport(
            firm="Sherlock",
            protocol=slug,
            findings=findings,
            categories=categories,
            category_method="keyword-v1" if categories else None,
            audit_type="contest",
            report_date=date,
            date_method="contest-month" if date else None,
            scope_repo=ref.extra.get("contest_repo"),
            summary=contest.strip()[:3000] or None,
            validity="valid",
        )])


class Code4renaSource:
    name = "code4rena"
    licence = "none-declared"
    version = "1"
    org = "code-423n4"

    def discover(self, http: Http):
        for repo in _contest_repos(http, self.org, "-findings"):
            name, branch = repo["name"], repo["default_branch"]
            yield DocRef(
                external_id=name,
                fetch_url=raw_url(f"{self.org}/{name}", branch, "report.md"),
                url=blob_url(f"{self.org}/{name}", branch, "report.md"),
                title=name,
                version=repo.get("pushed_at"),
                extra={"created_at": repo.get("created_at")},
            )

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        return http.text(ref.fetch_url)

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        front = parse_front_matter(content)
        date, slug = _slug_parts(ref.external_id)
        scope = re.search(r"^# Scope\s*$(.*?)^# ", content, re.MULTILINE | re.DOTALL)
        overview = scope.group(1) if scope else ""
        findings = parse_c4_findings(content)
        categories = infer_categories(f"{front.get('title', '')}\n{overview}\n{content[:30000]}")

        return ParsedDocument(reports=[ParsedReport(
            firm="Code4rena",
            protocol=front.get("sponsor") or front.get("title") or slug,
            findings=findings,
            categories=categories,
            category_method="keyword-v1" if categories else None,
            audit_type="contest",
            report_date=date or front.get("date"),
            date_method="contest-month" if date else "report-front-matter",
            scope_repo=f"{self.org}/{slug}" if date else None,
            summary=overview.strip()[:3000] or None,
            validity="valid",
        )])
