"""
Public bug-bounty writeups listed in github.com/sayan011/Immunefi-bug-bounty-writeups-list.

The README holds a table, newest rows at the bottom:

    | bounty amount | severity | protocol name + write-up link | whitehat |
    | 50k           | Critical | [Fluidity](https://...)       | [Trust](https://twitter.com/trust__90) |

Each row becomes one report (firm = the whitehat, protocol = the protocol) with one finding whose
text is the writeup itself. The list declares no licence and every writeup belongs to its author:
attribution is kept through the writeup URL and the whitehat.

Never fetched: links on immunefi.com or medium.com/immunefi (Immunefi's terms forbid automated
access) and x.com/twitter.com posts. The link sections above the table are not ingested.
"""

import html
import re
import threading
import time
from urllib.parse import unquote, urlsplit

import httpx

from scsi.knowledge.http import Http, raw_url
from scsi.knowledge.markdown import ParsedFinding, find_date
from scsi.knowledge.sources.base import DocRef, ParsedDocument, ParsedReport, held_out, held_out_text
from scsi.knowledge.taxonomy import infer_categories
from scsi.protocol_scan import _lines


REPO = "sayan011/Immunefi-bug-bounty-writeups-list"
BRANCH = "main"
MAX_TEXT = 20000
LINK_RE = re.compile(r"\[([^\]]*)\]\((\S+?)\)")
SEVERITY_RANK = ("critical", "high", "medium", "low", "informational")
GITHUB_BLOB_RE = re.compile(r"^https://github\.com/([^/]+/[^/]+)/blob/([^/]+)/(.+)$")
GIST_RE = re.compile(r"^https://gist\.github\.com/[^/]+/[0-9a-f]+/?$")
BOILERPLATE_RE = re.compile(r"<(script|style|noscript|svg|nav|header|footer|aside|form|template)\b[^>]*>.*?</\1\s*>",
                            re.S | re.I)
TITLE_RES = (re.compile(r"""<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']+)""", re.I),
             re.compile(r"""<meta[^>]+content=["']([^"']+)["'][^>]+property=["']og:title""", re.I),
             re.compile(r"<title[^>]*>(.*?)</title>", re.S | re.I))


def skip_reason(url: str) -> str | None:
    """Why a writeup link must not be fetched, or None when it may be."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if "immunefi" in host or (host.endswith("medium.com") and parts.path.lower().startswith("/immunefi")):
        return "immunefi"
    if host in ("x.com", "twitter.com") or host.endswith((".x.com", ".twitter.com")):
        return "x/twitter"
    if parts.scheme not in ("http", "https"):
        return "no link"
    return None


def normalise_severity(raw: str) -> str:
    """"2 x Medium" -> Medium, "High + Critical" -> Critical, "-"/"None"/"Misc." -> Unknown."""
    lowered = raw.lower()
    found = [name for name in SEVERITY_RANK if re.search(rf"\b{name[:4]}", lowered)]
    return found[0].capitalize() if found else "Unknown"


def _whitehats(cell: str) -> list[str]:
    names = [label for label, _ in LINK_RE.findall(cell)]
    if not names:
        names = re.split(r"\s*(?:,|&|\band\b)\s*", cell)
    return [n.strip() for n in names if n.strip() and n.strip() != "-"]


def parse_table(readme: str) -> list[dict]:
    """The writeup rows of the README table, in README order."""
    rows = []
    for line in readme.splitlines():
        if not line.lstrip().startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) < 3:
            continue
        link = LINK_RE.search(cells[2])
        if not link:
            continue  # header, separator or empty row
        protocol = link.group(1).replace("`", "").strip()
        rows.append({
            "amount": cells[0] or "-",
            "severity_raw": cells[1].strip("* ") or "-",
            "severity": normalise_severity(cells[1]),
            "protocol": None if protocol in ("", "-") else protocol,
            "url": link.group(2),
            "whitehats": _whitehats(cells[3]) if len(cells) > 3 else [],
        })
    return rows


def fetch_url(url: str) -> str:
    """GitHub files and gists are read raw; everything else as the page itself (without its #fragment)."""
    page = url.split("#", 1)[0]
    blob = GITHUB_BLOB_RE.match(page)
    if blob:
        repo, branch, path = blob.groups()
        return raw_url(repo, branch, unquote(path.split("?", 1)[0]))
    if GIST_RE.match(page):
        return page.rstrip("/") + "/raw"
    return page


def _is_html(content: str) -> bool:
    head = content.lstrip()[:2000].lower()
    return head.startswith(("<!doctype", "<html")) or "<body" in head or "<head" in head


def page_title(content: str) -> str | None:
    if _is_html(content):
        for pattern in TITLE_RES:
            found = pattern.search(content)
            if found:
                title = html.unescape(re.sub(r"\s+", " ", found.group(1))).strip()
                # "Post title | Medium", "Post title – Site name"
                title = re.split(r"\s+[|–—]\s+", title)[0].strip()
                if title and not title.startswith("GitHub - "):  # a repo page: its name is no title
                    return title
        return None
    heading = re.search(r"^#{1,2}\s+(.+?)\s*#*$", content, re.M)
    return heading.group(1).strip() if heading else None


def _html_section(page: str, fragment: str) -> str:
    """From the element whose id is `fragment` to the next heading of the same or higher level."""
    anchor = re.search(rf"""<(\w+)[^>]*\bid=["']{re.escape(fragment)}["']""", page)
    if not anchor:
        return page
    start = anchor.start()
    level = re.fullmatch(r"h([1-6])", anchor.group(1), re.I)
    if not level:  # an anchor inside a heading: <h2><a id="...">
        enclosing = list(re.finditer(r"<h([1-6])\b", page[max(0, start - 300): start], re.I))
        if enclosing:
            level = enclosing[-1]
            start = max(0, start - 300) + enclosing[-1].start()
    stop = re.compile(rf"<h[1-{level.group(1)}]\b" if level else r"<h[1-3]\b", re.I)
    end = stop.search(page, anchor.end())
    return page[start: end.start() if end else len(page)]


def _slug(heading: str) -> str:
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def _markdown_section(text: str, fragment: str) -> str:
    """The markdown section whose GitHub heading slug is `fragment`."""
    headings = list(re.finditer(r"^(#{1,6})\s+(.+?)\s*$", text, re.M))
    for index, heading in enumerate(headings):
        if _slug(heading.group(2)) == fragment:
            level = len(heading.group(1))
            end = next((h.start() for h in headings[index + 1:] if len(h.group(1)) <= level), len(text))
            return text[heading.start(): end]
    return text


def readable_text(content: str, url: str) -> str:
    """The writeup's text: the page's article (or main) without navigation, scripts and footers."""
    fragment = unquote(urlsplit(url).fragment)
    if not _is_html(content):
        return (_markdown_section(content, fragment) if fragment else content).strip()
    page = BOILERPLATE_RE.sub(" ", content)
    if fragment:
        page = _html_section(page, fragment)
    articles = re.findall(r"<article\b[^>]*>(.*?)</article>", page, re.S | re.I)
    if articles:
        page = max(articles, key=len)
    else:
        main = re.search(r"<main\b[^>]*>(.*?)</main>", page, re.S | re.I)
        if main:
            page = main.group(1)
        else:
            body = re.search(r"<body\b[^>]*>(.*)</body>", page, re.S | re.I)
            page = body.group(1) if body else page
    page = re.sub(r"<(h[1-6]|p|li|pre|blockquote)\b", lambda m: f"\n<{m.group(1)}", page, flags=re.I)
    return html.unescape(_lines(page)).strip()


class BountyWriteupsSource:
    name = "bounty-writeups"
    licence = "none-declared"
    version = "3"
    workers = 2  # many rows share a host (trust-security.xyz, mirror.xyz): stay polite

    def __init__(self):
        self._pages: dict[str, str | None] = {}
        self._lock = threading.Lock()

    def discover(self, http: Http):
        readme = http.text(raw_url(REPO, BRANCH, "README.md")) or ""
        rows = parse_table(readme)
        refs: dict[str, DocRef] = {}
        skipped: dict[str, int] = {}
        for row in rows:
            reason = skip_reason(row["url"])
            if not reason and held_out(row["protocol"]):
                reason = "held-out"
            if not reason and row["url"] in refs:
                reason = "duplicate link"
                # Same writeup credited on two rows (e.g. Story): one document, every whitehat.
                extra = refs[row["url"]].extra
                extra["whitehats"] += [w for w in row["whitehats"] if w not in extra["whitehats"]]
                if extra["amount"] in ("-", "") and row["amount"] not in ("-", ""):
                    extra["amount"] = row["amount"]
            if reason:
                skipped[reason] = skipped.get(reason, 0) + 1
                continue
            refs[row["url"]] = DocRef(
                external_id=row["url"],
                fetch_url=fetch_url(row["url"]),
                url=row["url"],
                title=f"{row['protocol'] or 'Unnamed'} {row['severity'].lower()} bounty",
                version="1",  # writeups do not change; a dead link is not retried
                extra=row,
            )
        detail = ", ".join(f"{reason} {count}" for reason, count in sorted(skipped.items())) or "none"
        print(f"  [{self.name}] {len(rows)} table rows: {len(refs)} to fetch, skipped {sum(skipped.values())} ({detail})")
        yield from refs.values()

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        with self._lock:
            if ref.fetch_url in self._pages:  # one request per page, even when rows point at its anchors
                return self._pages[ref.fetch_url]
        time.sleep(1)
        try:
            content = http.text(ref.fetch_url)
        except httpx.HTTPStatusError:
            content = None  # gone, paywalled or behind a bot wall: skip the writeup
        if content and held_out_text(content):
            content = None  # cites an evaluation contest: never let it into the knowledge bank
        with self._lock:
            self._pages[ref.fetch_url] = content
        return content

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        row = ref.extra
        text = readable_text(content, ref.url)
        if not text:
            return ParsedDocument()
        protocol = row.get("protocol")
        whitehats = row.get("whitehats") or []
        title = None
        if urlsplit(ref.url).fragment:  # one section of a shared page: its heading is the title
            first = text.splitlines()[0].lstrip("# ")
            title = re.sub(r"\s+(?:#\S*|https?://\S+)$", "", first).strip()[:200] or None
        title = title or page_title(content) or f"{protocol or 'Unnamed protocol'} {row['severity'].lower()} bounty"
        header = "\n".join([
            f"Bug bounty writeup: {protocol or 'unnamed protocol'}",
            f"Bounty: {row.get('amount') or '-'}",
            f"Severity (as listed): {row.get('severity_raw') or '-'}",
            f"Whitehat: {', '.join(whitehats) or '-'}",
            f"Writeup: {ref.url}",
        ])
        body = f"{header}\n\n{text}"[:MAX_TEXT]

        date = find_date(ref.url)
        date_method = "url" if date else None
        if not date:
            date = find_date(text[:6000])
            date_method = "text" if date else None
        categories = infer_categories(f"{protocol or ''}\n{text[:30000]}")

        finding = ParsedFinding(
            local_id="BB-1",
            severity_original=row["severity"],
            title=title,
            body=body,
            url=ref.url,
            description=body,
            finders=whitehats,
        )
        return ParsedDocument(reports=[ParsedReport(
            firm=" & ".join(whitehats) or None,
            protocol=protocol,
            findings=[finding],
            categories=categories,
            category_method="keyword-v1" if categories else None,
            audit_type="bug-bounty",
            report_date=date,
            date_method=date_method,
            validity="valid",
        )])
