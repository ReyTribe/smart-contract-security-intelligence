"""
Immunefi audit-competition reports (Boosts, Attackathons, IOPs, mitigation audits) from Immunefi's
GitHub mirror of reports.immunefi.com: github.com/immunefi-team/Past-Audit-Competitions (no licence
declared), used with Immunefi's permission (obtained by the user, 2026-11-28).

GitHub only: this source reads the mirror through api.github.com (one recursive tree request) and
raw.githubusercontent.com (file contents). The mirror is complete (the same competitions and reports
as reports.immunefi.com, plus one index README per folder), so the site itself is not scraped. That
keeps the "never fetch immunefi.com" rule in bounty_writeups.py and discover.py intact: nothing here
requests immunefi.com or reports.immunefi.com. Each finding's `url` is its reports.immunefi.com page
(built from the file path, stored as text, never requested); the fetch URL stays on GitHub.
(MIRROR.json in the repository is the manifest of that export: page URL, file path, sha256 and
GitBook edit time. It carries no competition date or protocol, so it is not used.)

Layout: one folder per competition, one markdown file per accepted report, plus a README.md per folder
that lists the reports by severity (skipped). Each competition folder is one document and one report
(protocol counted once); its version hashes the folder's blob shas, so a re-sync refetches only
folders that changed. Files are fetched sequentially, at most two requests per second.

Report files come in several layouts across the years:

- 2023-24 Boosts: `# 31495 - \\[SC - Critical] Title...` (title truncated by the exporter), then
  plain `Submitted on May 20th 2024 at ... by @x for [Boost | Alchemix](...)` and `Report type: ...`.
- 2024 exports: `# Boost \\_ Folks Finance 33645 - \\[Smart Contract - Medium] Title`, dated
  `Thu Jul 25 2024 13:23:40 GMT-0400`.
- 2024-26 audit comps: `# #34712 \\[SC-Medium] Title`, bold `**Submitted on ...**` and
  `* **Report ID:**` bullets; some headings are the file's slug (`# 56730 sc insight title words`).
- Some files have no submission block: `# #id \\[SC-Critical] short...` then `## #id \\[SC-Critical] Full
  title`; they keep the title and severity but no whitehat or date.

One finding per report file. Websites and Applications reports are skipped; Smart Contract and
Blockchain/DLT reports are kept. The repository publishes only accepted reports (no judged status
appears in the files), so every report is `validity = "valid"`; duplicate submissions are kept for
the bank's dedup and noise filter.
"""

import hashlib
import html
import re
import threading
import time
from collections import Counter
from datetime import date
from urllib.parse import quote

import httpx

from scsi.knowledge.http import Http, raw_url
from scsi.knowledge.markdown import ParsedFinding
from scsi.knowledge.sources.base import DocRef, ParsedDocument, ParsedReport, held_out, held_out_text
from scsi.knowledge.taxonomy import infer_categories, report_chains, report_language


REPO = "immunefi-team/Past-Audit-Competitions"
SITE = "https://reports.immunefi.com"  # stored as finding/document URLs only, never requested
BRANCH = "main"
MIN_INTERVAL = 0.5  # at most two requests per second
FILE_MARK = "<!-- scsi:file "
SKIP_MARK = "<!-- scsi:skip "
MAX_BODY = 50000
MAX_SECTION = 30000

SMART_CONTRACT, BLOCKCHAIN, WEBSITES = "Smart Contract", "Blockchain/DLT", "Websites and Applications"
KEPT_TYPES = (SMART_CONTRACT, BLOCKCHAIN)
SEVERITIES = ("critical", "high", "medium", "low", "insight")
MONTHS = {m: n for n, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov",
                                      "dec"), start=1)}

ESCAPE_RE = re.compile(r"\\([\\`*_{}\[\]()#+\-.!&|<>~])")
TAG_HEADING_RE = re.compile(r"#?(\d{4,6})\s*(?:-\s*)?\[([^\]]+)\]\s*(.*)$")
SLUG_HEADING_RE = re.compile(r"^#?(\d{4,6})\s+(sc|bc|w\s*(?:and\s*)?a)\s+(critical|high|medium|low|insight)\b\s*(.*)$",
                             re.I)
FIELD_RE = re.compile(r"^\s*(?:[*-]\s+)?\**(report id|report type|report severity|target|impacts|status)\s*:\**\s*(.*)$",
                      re.I)
# `Submitted on <date> by @x for [Audit Comp | X](url)`, also `on:`, `by [@x](url)`, `by \\[redacted]`, `for Audit Comp | X`.
SUBMITTED_RE = re.compile(r"Submitted on:?\s*(.+?)\s+by\s+(\S+?)(?:\(\S*?\))?(?:\s+for\s+\[?(.+?)\]?(?:\(\S+?\))?)?\s*$")
WHITEHAT_RE = re.compile(r"^\[?@([\w.\-]+)")
DATE_RE = re.compile(r"\b([A-Z][a-z]{2})[a-z]*\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})\b")
HEADING_RE = re.compile(r"^(#{2,4})\s+(.+?)\s*#*\s*$")
LIST_ITEM_RE = re.compile(r"^\s*[*-]\s+(.+?)\s*$")
GITBOOK_RE = re.compile(r"^\s*\{%.*?%\}\s*$", re.M)
GITHUB_REPO_RE = re.compile(r"github\.com/([\w.-]+/[\w.-]+)")
FILE_TYPE_RE = re.compile(r"(?:^|[-_])(sc|bc|w-a|w-and-a|smart-contract|blockchain_dlt|websites-and-applications)-"
                          r"(critical|high|medium|low|insight)-")

SECTION_NAMES = [
    ("poc", ("proof of concept", "proof-of-concept", "poc", "link to proof of concept", "steps to reproduce",
             "exploit")),
    ("recommendation", ("recommend", "mitigation", "remediation", "fix", "suggested fix", "proposed fix", "solution",
                        "possible solution", "notes / recommendation", "how to fix")),
    ("impact", ("impact", "risk breakdown")),
    ("references", ("reference",)),
    ("description", ("description", "brief", "bug description", "vulnerability", "issue description", "summary",
                     "short summary", "overview", "root cause", "deep dive", "background", "details", "the vulnerability",
                     "attack scenario")),
]


def clean(text: str) -> str:
    """Markdown escapes and HTML entities out: `\\[SC-Low] \\`x\\`&#x20;` -> `[SC-Low] `x``."""
    return html.unescape(ESCAPE_RE.sub(r"\1", text)).replace(" ", " ").strip()


def report_type(raw: str | None) -> str | None:
    """`SC`, `Smart Contract` -> Smart Contract; `BC`, `Blockchain_DLT` -> Blockchain/DLT; `W&A` -> Websites."""
    text = re.sub(r"[^a-z&]+", " ", (raw or "").lower()).strip()
    if not text:
        return None
    if text in ("sc",) or text.startswith("smart"):
        return SMART_CONTRACT
    if text in ("bc",) or text.startswith("blockchain"):
        return BLOCKCHAIN
    if text.startswith(("w&a", "w a", "wa", "w and a", "web")):
        return WEBSITES
    return raw.strip() if raw else None


def normalise_severity(raw: str | None) -> str | None:
    """The Immunefi severity word, capitalised: `Critical`, `High`, `Medium`, `Low` or `Insight`."""
    words = re.findall(r"[a-z]+", (raw or "").lower())
    found = next((word for word in words if word in SEVERITIES), None)
    return found.capitalize() if found else None


def parse_date(text: str | None) -> date | None:
    """`Aug 21st 2024 at 18:18:25 UTC` or `Thu Jul 25 2024 13:23:40 GMT-0400`."""
    match = DATE_RE.search(text or "")
    if not match or match.group(1).lower() not in MONTHS:
        return None
    try:
        return date(int(match.group(3)), MONTHS[match.group(1).lower()], int(match.group(2)))
    except ValueError:
        return None


def protocol_name(link_text: str) -> str:
    """`Audit Comp | Flare | FAssets` -> `Flare FAssets`; `Boost | Lido: Mellow Vault` -> `Lido: Mellow Vault`."""
    parts = [part.strip() for part in clean(link_text).replace("*", "").split("|")]
    return " ".join(part for part in (parts[1:] or parts) if part)


def folder_title(folder: str) -> str:
    """`flare-fassets-or-mainnet-audit-comp` -> `Flare Fassets / Mainnet Audit Comp`."""
    words = re.sub(r"[-_]+", " ", folder).replace(" or ", " / ")
    return " ".join(word if word == "/" else word[:1].upper() + word[1:] for word in words.split())


def _headings(lines: list[str]) -> list[tuple[int, str]]:
    """(line index, heading text) for `##`-`####` headings outside fenced code."""
    found, fence = [], None
    for index, line in enumerate(lines):
        stripped = line.lstrip()
        if stripped.startswith(("```", "~~~")):
            marker = stripped[:3]
            fence = None if fence == marker else (fence or marker)
            continue
        if fence:
            continue
        match = HEADING_RE.match(line)
        if match:
            found.append((index, match.group(2)))
    return found


def _section(heading: str) -> str | None:
    name = re.sub(r"^[\d.)\s]+", "", re.sub(r"[*_`:#]", "", clean(heading)).strip().lower())
    for section, prefixes in SECTION_NAMES:
        if any(name.startswith(prefix) for prefix in prefixes):
            return section
    return None


def split_sections(body: str) -> dict[str, str]:
    """{description, impact, recommendation, poc}: an unrecognised subheading continues the current section."""
    lines = body.splitlines()
    heads = _headings(lines)
    parts: dict[str, list[str]] = {}
    current = "description"  # text before the first heading (a GitBook hint, a preamble) describes the bug
    starts = [0] + [index for index, _ in heads]
    names: list[str | None] = [None] + [heading for _, heading in heads]
    for number, start in enumerate(starts):
        end = starts[number + 1] if number + 1 < len(starts) else len(lines)
        heading = names[number]
        chunk_lines = lines[start + 1: end] if heading is not None else lines[start: end]
        if heading is not None:
            section = _section(heading)
            if section:
                current = section
            elif TAG_HEADING_RE.search(clean(heading)):
                continue  # `## #36807 [SC-Critical] Full title`: the title, not a section
            else:
                chunk_lines = [f"{heading.strip()}"] + chunk_lines  # keep the subheading inside its section
        text = GITBOOK_RE.sub("", "\n".join(chunk_lines)).strip()
        if text:
            parts.setdefault(current, []).append(text)
    return {name: "\n\n".join(chunk)[:MAX_SECTION] for name, chunk in parts.items() if name != "references"}


def parse_report(text: str, path: str) -> dict | None:
    """One report file -> its fields (title, severity, type, whitehat, sections ...); None when it is not one."""
    lines = text.splitlines()
    heading_index = next((i for i, line in enumerate(lines) if line.startswith("# ")), None)
    if heading_index is None:
        return None
    heading = clean(lines[heading_index][2:])
    report_id = tag = title = slug_type = slug_severity = None

    # A `## #id [SC-High] Full title` line near the top beats a truncated or slug heading.
    meta_start = heading_index + 1
    for offset, line in enumerate(lines[heading_index + 1: heading_index + 12], start=heading_index + 1):
        if line.startswith("## "):
            full = TAG_HEADING_RE.match(clean(line[3:]))
            if full:
                report_id, tag, title = full.group(1), full.group(2), full.group(3).strip()
                meta_start = offset + 1  # the submission block, when present, follows this line
            break
    if not title:
        tagged = TAG_HEADING_RE.search(heading)
        slug = SLUG_HEADING_RE.match(heading)
        if tagged:
            report_id, tag, title = tagged.group(1), tagged.group(2), tagged.group(3).strip()
        elif slug:
            report_id, slug_type, slug_severity, title = slug.groups()
            title = title.strip()
            title = title[:1].upper() + title[1:]
        else:
            title = heading

    fields: dict[str, str] = {}
    impacts: list[str] = []
    submitted = None
    submitted_at = next((i for i in range(heading_index + 1, min(len(lines), heading_index + 16))
                         if re.sub(r"^[>*\s-]+", "", lines[i].replace("*", "")).startswith("Submitted on")), None)
    if submitted_at is not None and submitted_at > meta_start:
        meta_start = submitted_at  # `## Short title` repeated above the submission block
    meta_end = index = meta_start
    while index < len(lines):
        line = lines[index]
        if HEADING_RE.match(line) or line.startswith("# ") or line.lstrip().startswith("{%"):
            break
        plain = re.sub(r"^[>*\s-]+", "", line.replace("*", "")).strip()
        if plain.startswith("Submitted on"):
            submitted = SUBMITTED_RE.search(plain) or submitted
            meta_end = index + 1
        field = FIELD_RE.match(line)
        if field:
            key, value = field.group(1).lower(), field.group(2).replace("*", "").strip()
            fields[key] = value
            meta_end = index + 1
            if key == "impacts":
                if value:
                    impacts.append(clean(value))
                else:  # the list follows, after optional blank lines, until the next blank line
                    index += 1
                    while index < len(lines) and not lines[index].strip():
                        index += 1
                    while index < len(lines) and LIST_ITEM_RE.match(lines[index]):
                        impacts.append(clean(LIST_ITEM_RE.match(lines[index]).group(1)))
                        index += 1
                    meta_end = index
                    continue
        index += 1

    tag_parts = [part for part in re.split(r"\s*-\s*", tag) if part] if tag else []  # `SC-Low`, `SC - Low`
    file_type = FILE_TYPE_RE.search(path.rsplit("/", 1)[-1].lower())

    rtype = (report_type(fields.get("report type")) or report_type(tag_parts[0] if tag_parts else slug_type)
             or report_type(file_type.group(1).replace("-", " ").replace("_", " ") if file_type else None))
    severity = (normalise_severity(fields.get("report severity"))
                or normalise_severity(tag_parts[-1] if tag_parts else slug_severity)
                or normalise_severity(file_type.group(2) if file_type else None))
    report_id = (re.sub(r"\D", "", fields.get("report id", "")) or report_id
                 or (re.match(r"(\d{4,6})-", path.rsplit("/", 1)[-1]) or [None, None])[1])
    title = re.sub(r"\s+", " ", title).strip() or heading

    sections = split_sections("\n".join(lines[meta_end:]))
    return {
        "id": report_id,
        "title": title,
        "severity": severity,
        "severity_raw": fields.get("report severity") or (tag_parts[-1] if tag_parts else slug_severity),
        "type": rtype,
        "whitehat": _whitehat(submitted.group(2)) if submitted else None,
        "submitted": parse_date(submitted.group(1)) if submitted else None,
        "protocol": protocol_name(submitted.group(3)) if submitted and submitted.group(3) else None,
        "target": clean(fields.get("target", "")).strip("<>") or None,
        "status": fields.get("status") or None,
        "impacts": impacts,
        "sections": sections,
    }


def site_url(path: str) -> str:
    """`acre/34712-sc-medium-x.md` -> https://reports.immunefi.com/acre/34712-sc-medium-x (never fetched)."""
    return f"{SITE}/{quote(path.removesuffix('.md'))}"


def _whitehat(raw: str) -> str | None:
    """`@brivan`, `[@aboudjem]`, `@rionnaldi\\` -> the handle; `\\[redacted]` -> None."""
    match = WHITEHAT_RE.match(clean(raw).rstrip("\\"))
    return match.group(1) if match else None


def split_files(content: str) -> list[tuple[str, str]]:
    """The cached folder document -> [(path, file text)]."""
    files = []
    for chunk in content.split(FILE_MARK)[1:]:
        path, _, text = chunk.partition(" -->\n")
        files.append((path, text))
    return files


def group_folders(tree: list[dict]) -> dict[str, list[dict]]:
    """Competition folder -> its report blobs (markdown files below it, folder READMEs excluded)."""
    folders: dict[str, list[dict]] = {}
    for item in tree:
        path = item.get("path", "")
        if "/" not in path or not path.lower().endswith(".md") or path.rsplit("/", 1)[-1].lower() == "readme.md":
            continue
        folders.setdefault(path.split("/", 1)[0], []).append(item)
    return folders


def folder_version(blobs: list[dict]) -> str:
    joined = "\n".join(f"{b['path']}:{b['sha']}" for b in sorted(blobs, key=lambda b: b["path"]))
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:20]


class ImmunefiBoostsSource:
    name = "immunefi-boosts"
    licence = "none-declared"
    version = "1"
    workers = 1  # sequential: one folder at a time, its files one by one

    _lock = threading.Lock()
    _last = 0.0

    def _call(self, func, *args):
        """Paced call; a GitHub rate-limit 403 (which Http does not retry) waits for the reset, then retries."""
        for attempt in range(4):
            with self._lock:
                wait = MIN_INTERVAL - (time.monotonic() - ImmunefiBoostsSource._last)
                if wait > 0:
                    time.sleep(wait)
                try:
                    return func(*args)
                except httpx.HTTPStatusError as exc:
                    headers = exc.response.headers
                    limited = exc.response.status_code == 403 and (
                        headers.get("x-ratelimit-remaining") == "0" or "retry-after" in headers)
                    if not limited or attempt == 3:
                        raise
                    reset = float(headers.get("x-ratelimit-reset") or 0) - time.time()
                    time.sleep(min(max(float(headers.get("retry-after") or 0), reset, 60.0), 900.0))
                finally:
                    ImmunefiBoostsSource._last = time.monotonic()
        return None

    def discover(self, http: Http):
        tree = self._call(http.github_tree, REPO, BRANCH) or []
        folders = group_folders(tree)
        skipped = [folder for folder in folders if held_out(folder)]
        print(f"  [{self.name}] {sum(len(v) for v in folders.values())} report files in {len(folders)} competitions"
              + (f", held out {len(skipped)}" if skipped else ""))
        for folder, blobs in sorted(folders.items()):
            if folder in skipped:
                continue
            yield DocRef(
                external_id=folder,
                fetch_url=f"https://github.com/{REPO}/tree/{BRANCH}/{folder}",
                url=f"{SITE}/{quote(folder)}",
                title=folder_title(folder),
                version=folder_version(blobs),
                extra={"files": sorted(b["path"] for b in blobs)},
            )

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        parts = []
        for path in ref.extra.get("files") or []:
            text = self._call(http.text, raw_url(REPO, BRANCH, path))
            if text is None:
                continue
            if held_out_text(text):
                return f"{SKIP_MARK}held-out evaluation contest cited in {path} -->\n"
            parts.append(f"{FILE_MARK}{path} -->\n{text}\n")
        return "".join(parts) or None

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        if content.startswith(SKIP_MARK):
            return ParsedDocument()
        findings, kept_text, protocols, dates, repos = [], [], Counter(), [], Counter()
        for path, text in split_files(content):
            report = parse_report(text, path)
            if report is None or not (report["id"] or report["severity"]):
                continue  # an index page (`alchemix-v3/<subfolder>.md` lists the subfolder's reports)
            if report["type"] and report["type"] not in KEPT_TYPES:
                continue  # Websites and Applications reports
            if report["protocol"]:
                protocols[report["protocol"]] += 1
            if report["submitted"]:
                dates.append(report["submitted"])
            repo = GITHUB_REPO_RE.search(report["target"] or "")
            if repo:
                repos[repo.group(1).removesuffix(".git")] += 1
            sections = report["sections"]
            tags = [f"report-type:{(report['type'] or 'unknown').lower().replace('/', '-').replace(' ', '-')}"]
            tags += [f"immunefi-impact:{impact[:150]}" for impact in report["impacts"]]
            findings.append(ParsedFinding(
                local_id=f"#{report['id']}" if report["id"] else path.rsplit("/", 1)[-1],
                severity_original=report["severity"] or report["severity_raw"] or "Unknown",
                title=report["title"][:300],
                body=text.strip()[:MAX_BODY],
                url=site_url(path),
                description=sections.get("description"),
                impact=sections.get("impact") or ("\n".join(report["impacts"]) or None),
                recommendation=sections.get("recommendation"),
                poc=sections.get("poc"),
                location=report["target"],
                finders=[report["whitehat"]] if report["whitehat"] else [],
                status=report["status"],
                source_tags=tags,
            ))
            kept_text.append(text)
        if not findings:
            return ParsedDocument()

        protocol = protocols.most_common(1)[0][0] if protocols else folder_title(ref.external_id)
        text = "\n".join(kept_text)
        first = min(dates) if dates else None
        categories = infer_categories(f"{protocol}\n{text[:30000]}")
        return ParsedDocument(reports=[ParsedReport(
            firm="Immunefi",
            protocol=protocol,
            findings=findings,
            categories=categories,
            category_method="keyword-v1" if categories else None,
            chains=report_chains(text),
            language=report_language(text),
            audit_type="contest",
            report_date=f"{first.year}-{first.month:02d}-01" if first else None,
            date_method="contest-month" if first else None,
            scope_repo=repos.most_common(1)[0][0] if repos else None,
            validity="valid",
        )])
