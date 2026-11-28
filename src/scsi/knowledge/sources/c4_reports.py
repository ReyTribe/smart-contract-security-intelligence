"""
Code4rena reports published only on code4rena.com (contests from 2024-12 on).

Until 2024-11 the reports were markdown in public `code-423n4/<slug>-findings`
repositories (the `code4rena` source). Later reports exist only as rendered
pages at code4rena.com/reports/<slug>; the slugs are listed in the site's
sitemap. Code4rena granted the user permission to ingest them.

Fetching is polite: one request at a time, at least 2 s apart, a descriptive
User-Agent, and the run stops at the first 429. The cache keeps the report's
article HTML (`div.report-contents`); parsing converts it back to the C4
report markdown and reuses the GitHub source's finding parser, so both
sources produce the same shape.
"""

import re
import threading
import time

from bs4 import BeautifulSoup, NavigableString, Tag

from scsi.knowledge.http import Http
from scsi.knowledge.markdown import parse_c4_findings
from scsi.knowledge.sources.base import DocRef, ParsedDocument, ParsedReport, held_out
from scsi.knowledge.taxonomy import infer_categories, report_chains, report_language


SITE = "https://code4rena.com"
USER_AGENT = "scsi-knowledge-bank/1.0 (smart-contract security research; sequential, rate-limited)"
FIRST_MONTH = "2024-12"  # earlier reports are in the public GitHub findings repos
MIN_INTERVAL = 2.0
SLUG_RE = re.compile(r"^(20\d\d)-(\d\d)-([a-z0-9-]+)$")
TITLE_MARK = "<!-- scsi:title "


class RateLimited(RuntimeError):
    pass


class Code4renaReportsSource:
    name = "code4rena-reports"
    licence = "code4rena-permission"
    version = "1"

    _lock = threading.Lock()
    _last = 0.0
    _blocked = False

    def discover(self, http: Http):
        sitemap = self._get(http, f"{SITE}/sitemap.xml") or ""
        slugs = sorted(set(re.findall(r"<loc>https://code4rena\.com/reports/([^<]+)</loc>", sitemap)))
        for slug in slugs:
            if not SLUG_RE.match(slug) or slug[:7] < FIRST_MONTH or _held_out(slug):
                continue
            yield DocRef(external_id=slug, fetch_url=f"{SITE}/reports/{slug}", url=f"{SITE}/reports/{slug}",
                         title=slug, version="1")

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        page = self._get(http, ref.fetch_url)
        if page is None:
            return None
        return extract_article(page)

    def _get(self, http: Http, url: str) -> str | None:
        # Sync fetches with a thread pool; the lock makes this source sequential.
        with self._lock:
            if Code4renaReportsSource._blocked:
                raise RateLimited("stopped after an earlier 429")
            wait = MIN_INTERVAL - (time.monotonic() - Code4renaReportsSource._last)
            if wait > 0:
                time.sleep(wait)
            try:
                response = http.client.get(url, headers={"User-Agent": USER_AGENT})
            finally:
                Code4renaReportsSource._last = time.monotonic()
            if response.status_code == 429:
                Code4renaReportsSource._blocked = True
                raise RateLimited(f"429 from {url}; stopping")
            if response.status_code == 404:
                return None
            response.raise_for_status()
            return response.text

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        title = content[len(TITLE_MARK):content.index(" -->")] if content.startswith(TITLE_MARK) else ""
        markdown = html_to_markdown(content)
        year, month, slug = SLUG_RE.match(ref.external_id).groups()
        scope = re.search(r"^# Scope\s*$(.*?)^# ", markdown, re.MULTILINE | re.DOTALL)
        overview = scope.group(1) if scope else ""
        categories = infer_categories(f"{title}\n{overview}\n{markdown[:30000]}")
        return ParsedDocument(reports=[ParsedReport(
            firm="Code4rena",
            protocol=title or slug,
            findings=parse_c4_findings(markdown),
            categories=categories,
            category_method="keyword-v1" if categories else None,
            chains=report_chains(markdown),
            language=report_language(markdown),
            audit_type="contest",
            report_date=f"{year}-{month}-01",
            date_method="contest-month",
            scope_repo=f"code-423n4/{ref.external_id}",
            summary=overview.strip()[:3000] or None,
            validity="valid",
        )])


def _held_out(slug: str) -> bool:
    import json
    from scsi.knowledge.dossier import HOLDOUT

    documents = json.loads(HOLDOUT.read_text())["documents"] if HOLDOUT.exists() else []
    ids = {d["external_id"].removesuffix("-findings") for d in documents if d["source"].startswith("code4rena")}
    return slug in ids or held_out(re.sub(r"^\d{4}-\d{2}-", "", slug).replace("-", " "))


def extract_article(page: str) -> str | None:
    soup = BeautifulSoup(page, "html.parser")
    article = soup.select_one("div.report-contents")
    if article is None:
        return None
    titles = [m.get("content") for m in soup.find_all("meta", property="og:title")]
    title = next((t for t in reversed(titles) if t and t != "Code4rena"), "")
    for svg in article.find_all("svg"):
        svg.decompose()
    return f"{TITLE_MARK}{title.replace('-->', '')} -->\n{article}"


# HTML -> the C4 report markdown -----------------------------------------------


def html_to_markdown(html: str) -> str:
    soup = BeautifulSoup(html, "html.parser")
    root = soup.select_one("div.report-contents") or soup
    out: list[str] = []
    for child in root.children:
        _block(child, out)
    text = "\n".join(out)
    return re.sub(r"\n{3,}", "\n\n", text).strip() + "\n"


def _inline(node) -> str:
    if isinstance(node, NavigableString):
        return str(node)
    if not isinstance(node, Tag):
        return ""
    inner = "".join(_inline(c) for c in node.children)
    if node.name == "a":
        href = node.get("href", "")
        if href.startswith("#") or not inner.strip():
            return inner
        return f"[{inner}]({href})"
    if node.name == "code":
        return f"`{inner}`"
    if node.name in {"em", "i"}:
        return f"*{inner}*" if inner.strip() else inner
    if node.name in {"strong", "b"}:
        return f"**{inner}**" if inner.strip() else inner
    if node.name == "br":
        return "\n"
    return inner


def _block(node, out: list[str], indent: str = "") -> None:
    if isinstance(node, NavigableString):
        if node.strip():
            out.append(indent + node.strip())
        return
    if not isinstance(node, Tag):
        return
    name = node.name
    if name in {"h1", "h2", "h3", "h4", "h5", "h6"}:
        out += ["", "#" * int(name[1]) + " " + _inline(node).strip(), ""]
    elif name == "p":
        out += [indent + _inline(node).strip(), ""]
    elif name == "pre":
        language = node.get("data-language") or ""
        lines = node.select("span.grvsc-line")
        code = "\n".join(line.get_text() for line in lines) if lines else node.get_text()
        out += ["", f"```{language}", code.rstrip("\n"), "```", ""]
    elif name in {"ul", "ol"}:
        for number, item in enumerate(node.find_all("li", recursive=False), start=1):
            marker = f"{number}." if name == "ol" else "-"
            nested = [c for c in item.children if isinstance(c, Tag) and c.name in {"ul", "ol", "pre"}]
            text = "".join(_inline(c) for c in item.children if c not in nested).strip()
            out.append(f"{indent}{marker} {text}")
            for child in nested:
                _block(child, out, indent + "  ")
        out.append("")
    elif name == "blockquote":
        inner: list[str] = []
        for child in node.children:
            _block(child, inner)
        out += [f"> {line}" if line else ">" for line in inner] + [""]
    elif name == "hr":
        out += ["", "***", ""]
    elif name == "table":
        for row in node.find_all("tr"):
            cells = [_inline(c).strip().replace("|", "\\|") for c in row.find_all(["th", "td"])]
            out.append("| " + " | ".join(cells) + " |")
            if row.find("th"):
                out.append("|" + " --- |" * len(cells))
        out.append("")
    elif name in {"div", "section", "details", "summary", "span"}:
        for child in node.children:
            _block(child, out, indent)
    else:
        text = _inline(node).strip()
        if text:
            out += [indent + text, ""]
