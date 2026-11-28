"""
Sherlock contest reports from Sherlock's public contest API.

Newer Sherlock contests keep submissions as GitHub issues and no longer publish
the report in the judging repository's README, which the `sherlock` source
reads. The contest API (mainnet-contest.sherlock.xyz) serves each finished
contest's report markdown in the same "# Issue M-1: ..." layout, so the same
parser applies.

Discovery pages through the contest list (finished, public contests only).
A contest whose judging repository the `sherlock` source already ingested is
cached with a skip marker and parses to nothing, so nothing is counted twice.
Held-out evaluation contests are skipped. Fetching is sequential, about one
request per second, with a descriptive User-Agent.
"""

import json
import re
import threading
import time
from datetime import datetime, timezone

from scsi.knowledge.http import Http
from scsi.knowledge.markdown import parse_sherlock_findings
from scsi.knowledge.sources.base import DocRef, ParsedDocument, ParsedReport, held_out, held_out_text
from scsi.knowledge.taxonomy import infer_categories, report_chains, report_language

API = "https://mainnet-contest.sherlock.xyz"
SITE = "https://audits.sherlock.xyz/contests"
USER_AGENT = "scsi-knowledge-bank/1.0 (smart-contract security research; sequential, rate-limited)"
MIN_INTERVAL = 1.0
MAX_PAGES = 200
SKIP_MARK = "<!-- scsi:skip "
REPO_RE = re.compile(r"github\.com/sherlock-audit/([\w.-]+?-judging)\b")
SLUG_RE = re.compile(r"^(20\d\d)-(\d\d)-(.+?)-judging$")


class SherlockContestsSource:
    name = "sherlock-contests"
    licence = "none-declared"
    version = "1"
    workers = 1

    _lock = threading.Lock()
    _last = 0.0

    def _get(self, http: Http, url: str) -> str | None:
        with self._lock:
            wait = MIN_INTERVAL - (time.monotonic() - SherlockContestsSource._last)
            if wait > 0:
                time.sleep(wait)
            try:
                return http.text(url, headers={"User-Agent": USER_AGENT})
            finally:
                SherlockContestsSource._last = time.monotonic()

    def discover(self, http: Http):
        for page in range(1, MAX_PAGES + 1):
            text = self._get(http, f"{API}/contests?page={page}")
            data = json.loads(text) if text else {}
            for item in data.get("items") or []:
                if item.get("private") or item.get("status") != "FINISHED" or held_out(item.get("title")):
                    continue
                yield DocRef(external_id=str(item["id"]), fetch_url=f"{API}/contests/{item['id']}",
                             url=f"{SITE}/{item['id']}", title=item.get("title") or str(item["id"]),
                             version=str(item.get("ends_at") or "1"))
            if not data.get("next_page"):
                break

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        text = self._get(http, ref.fetch_url)
        if not text:
            return None
        data = json.loads(text)
        report = data.get("report") or ""
        if "# Issue " not in report:
            return None  # no published report (best-efforts without findings, or not judged yet)
        repo = (REPO_RE.search(report) or [None, None])[1]
        if repo and _already_ingested(repo):
            return f"{SKIP_MARK}already in the sherlock source as {repo} -->\n"
        if held_out_text(report):
            return f"{SKIP_MARK}held-out evaluation contest -->\n"
        meta = {"title": data.get("title"), "ends_at": data.get("ends_at"), "repo": repo,
                "scope": [s.get("repo") for s in data.get("scope") or [] if isinstance(s, dict)]}
        return f"<!-- scsi:meta {json.dumps(meta)} -->\n{report}"

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        if content.startswith(SKIP_MARK):
            return ParsedDocument()
        meta = {}
        if content.startswith("<!-- scsi:meta "):
            head, _, content = content.partition(" -->\n")
            meta = json.loads(head[len("<!-- scsi:meta "):])
        slug = SLUG_RE.match(meta.get("repo") or "")
        if slug:
            date, protocol = f"{slug.group(1)}-{slug.group(2)}-01", slug.group(3)
            date_method = "contest-month"
        else:
            ends = meta.get("ends_at")
            date = datetime.fromtimestamp(ends, timezone.utc).strftime("%Y-%m-%d") if ends else None
            protocol, date_method = meta.get("title") or ref.title, "contest-end" if ends else None
        categories = infer_categories(f"{meta.get('title') or ''}\n{content[:20000]}")
        scope = meta.get("scope") or []
        return ParsedDocument(reports=[ParsedReport(
            firm="Sherlock",
            protocol=meta.get("title") or protocol,
            findings=parse_sherlock_findings(content),
            categories=categories,
            category_method="keyword-v1" if categories else None,
            chains=report_chains(content),
            language=report_language(content),
            audit_type="contest",
            report_date=date,
            date_method=date_method,
            scope_repo=scope[0] if scope else None,
            validity="valid",
        )])


def _already_ingested(repo: str) -> bool:
    """True when the `sherlock` source already holds findings for this judging repository."""
    import sqlite3

    from scsi.config import kb_path

    try:
        conn = sqlite3.connect(f"file:{kb_path()}?mode=ro", uri=True)
    except sqlite3.Error:
        return False
    try:
        row = conn.execute(
            "SELECT 1 FROM documents d JOIN reports r ON r.document_id = d.id JOIN findings f ON f.report_id = r.id "
            "WHERE d.source = 'sherlock' AND d.external_id = ? LIMIT 1", (repo,)).fetchone()
    except sqlite3.Error:
        return False
    finally:
        conn.close()
    return row is not None
