"""
Non-destructive deduplication of findings.

A duplicate is the same issue in the same codebase reported more than once:
extraction repeats inside one report (common in x23), an audit and its
fix-review, or the same contest seen through two sources. Findings of the
same *kind* in different protocols are not duplicates; grouping those is
the job of pattern distillation.

Every row is kept. Duplicates point at a canonical finding through
`duplicate_of`, and only canonical findings go into the search index.
Finding ids change on re-parse, so this runs after every sync.
"""

import re
import sqlite3
from collections import defaultdict
from dataclasses import dataclass


DEDUP_VERSION = "dedup-v2"

# Title similarity (character trigram Jaccard) at or above which two
# findings in the same protocol are the same issue on title alone.
TITLE_SAME = 0.82
# Looser title match that also needs overlapping descriptions.
TITLE_SIMILAR = 0.55
DESCRIPTION_SIMILAR = 0.35

# Richer, more direct sources win when choosing the canonical copy.
SOURCE_PRIORITY = {"code4rena": 5, "sherlock": 5, "pashov": 5, "shieldify": 5, "solodit": 3, "x23": 1}

# Leading finding ids: "[M-01]", "M-01:", "L-16.", "QA-03", "F-2023-0413 -".
# Unbracketed ids need an uppercase 1-2 letter prefix and a hyphen so that
# "ERC20 ..." / "ERC-20 ..." / "EIP-712 ..." titles are not read as ids.
ID_PREFIX_RE = re.compile(
    r"^\s*(?:\[\s*([A-Za-z]{1,3}-?\d{1,4})\s*\]|(F-\d{4}-\d{2,5})|([A-Z]{1,2}-\d{1,4}))"
    r"(?=[\s:.)\u2013-]|$)\s*[:.)\u2013-]?\s*"
)
# Trailing severity some publishers append: "Data Consistency - High".
SEVERITY_SUFFIX_RE = re.compile(r"\s*[-\u2013]\s*(critical|high|medium|low|info(?:rmational)?)\s*$", re.IGNORECASE)
TITLE_FUNCTION_RE = re.compile(r"\b([a-zA-Z_]\w*)\s*\(")
NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
DATE_RE = re.compile(r"(?<!\d)20\d\d(?:[-_.]\d\d){0,2}(?!\d)")
PROTOCOL_NOISE = {
    "audit", "audits", "security", "review", "reviews", "smart", "contract", "contracts", "sca",
    "report", "final", "protocol", "the", "competition", "assessment", "code", "main", "core",
    "update", "updates", "fix", "fixes", "pdf", "md", "and", "of", "for", "v", "pty", "ltd",
}


def title_id(title: str) -> str | None:
    match = ID_PREFIX_RE.match(title)
    if not match:
        return None
    return re.sub(r"[\s-]", "", next(group for group in match.groups() if group)).upper()


def title_functions(title: str) -> frozenset[str]:
    return frozenset(name.lower() for name in TITLE_FUNCTION_RE.findall(title))


def normalize_title(title: str) -> str:
    title = SEVERITY_SUFFIX_RE.sub("", ID_PREFIX_RE.sub("", title.replace("`", "")))
    return NON_ALNUM_RE.sub(" ", title.lower()).strip()


def protocol_key(protocol: str | None, fallback: str) -> str:
    text = DATE_RE.sub(" ", (protocol or "").lower())
    words = [w for w in NON_ALNUM_RE.split(text) if w and w not in PROTOCOL_NOISE and not w.isdigit()]
    # Version suffixes (v1, v2) separate genuinely different codebases.
    return " ".join(words[:4]) or fallback


def trigrams(text: str) -> frozenset[str]:
    padded = f"  {text} "
    return frozenset(padded[i: i + 3] for i in range(len(padded) - 2))


def words(text: str | None, limit: int = 120) -> frozenset[str]:
    return frozenset(w for w in NON_ALNUM_RE.split((text or "").lower())[:limit] if len(w) > 3)


def jaccard(a: frozenset, b: frozenset) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


@dataclass
class Item:
    id: int
    report_id: int
    source: str
    title_grams: frozenset[str]
    description_words: frozenset[str]
    finding_id: str | None
    functions: frozenset[str]
    preference: tuple
    issue_url: str | None = None


# A link to one judged issue (Sherlock/Code4rena GitHub issue, Cantina finding) names a single finding,
# so two sources linking to the same one republished it (e.g. the Sherlock judging repo and the
# report PDF) even when their protocol names differ and they fall in different blocks.
ISSUE_URL = re.compile(r"https?://(?:www\.)?github\.com/[^/\s]+/[^/\s]+/issues/\d+|"
                       r"https?://cantina\.xyz/code/[^/\s]+/findings/\d+", re.I)


def issue_url(url: str | None) -> str | None:
    match = ISSUE_URL.match(url or "")
    return match.group(0).lower() if match else None


class UnionFind:
    def __init__(self):
        self.parent: dict[int, int] = {}

    def find(self, x: int) -> int:
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        self.parent[self.find(a)] = self.find(b)


def same_issue(a: Item, b: Item) -> str | None:
    # Distinct explicit ids or distinct named functions mean distinct issues,
    # however similar the wording ("Data Consistency", "rounding in previewMint()").
    if a.finding_id and b.finding_id and a.finding_id != b.finding_id:
        return None
    if a.functions and b.functions and not (a.functions & b.functions):
        return None
    title = jaccard(a.title_grams, b.title_grams)
    if title >= TITLE_SAME:
        return "title"
    if title >= TITLE_SIMILAR and jaccard(a.description_words, b.description_words) >= DESCRIPTION_SIMILAR:
        return "title+description"
    return None


def _load_blocks(conn: sqlite3.Connection) -> dict[str, list[Item]]:
    blocks: dict[str, list[Item]] = defaultdict(list)
    rows = conn.execute(
        """
        SELECT f.id, f.report_id, f.title, f.url, f.description, f.recommendation, f.poc, length(f.body) AS body_len,
               r.protocol, r.report_date, d.source
        FROM findings f JOIN reports r ON r.id = f.report_id JOIN documents d ON d.id = r.document_id
        """
    )
    for row in rows:
        key = protocol_key(row["protocol"], f"report-{row['report_id']}")
        blocks[key].append(Item(
            id=row["id"],
            report_id=row["report_id"],
            source=row["source"],
            title_grams=trigrams(normalize_title(row["title"])),
            description_words=words(row["description"]),
            finding_id=title_id(row["title"]),
            functions=title_functions(row["title"]),
            issue_url=issue_url(row["url"]),
            # Canonical copy: most direct source, then the earliest report (so a
            # `before=` search still finds the original), then the richest text.
            preference=(-SOURCE_PRIORITY.get(row["source"], 2), row["report_date"] or "9999",
                        row["poc"] is None, row["recommendation"] is None, -(row["body_len"] or 0), row["id"]),
        ))
    return blocks


def deduplicate(conn: sqlite3.Connection) -> dict[str, int]:
    blocks = _load_blocks(conn)
    union = UnionFind()
    reasons: dict[int, str] = {}

    for items in blocks.values():
        # Bucket by shared trigrams so large protocols don't cost n^2 compares.
        index: dict[str, list[int]] = defaultdict(list)
        for position, item in enumerate(items):
            seen: set[int] = set()
            for gram in item.title_grams:
                for other_position in index[gram]:
                    if other_position in seen:
                        continue
                    seen.add(other_position)
                    other = items[other_position]
                    reason = same_issue(item, other)
                    if reason:
                        scope = "same-report" if item.report_id == other.report_id else "cross-report"
                        union.union(item.id, other.id)
                        reasons.setdefault(item.id, f"{scope}:{reason}")
                        reasons.setdefault(other.id, f"{scope}:{reason}")
                index[gram].append(position)

    by_issue: dict[str, list[Item]] = defaultdict(list)
    for items in blocks.values():
        for item in items:
            if item.issue_url:
                by_issue[item.issue_url].append(item)
    for linked in by_issue.values():
        first = linked[0]
        for other in linked[1:]:
            # Distinct explicit ids (H-01 vs M-03) linking one issue are an upstream mislink; keep both.
            if first.finding_id and other.finding_id and first.finding_id != other.finding_id:
                continue
            scope = "same-report" if first.report_id == other.report_id else "cross-report"
            union.union(first.id, other.id)
            reasons.setdefault(first.id, f"{scope}:issue-url")
            reasons.setdefault(other.id, f"{scope}:issue-url")

    clusters: dict[int, list[Item]] = defaultdict(list)
    for items in blocks.values():
        for item in items:
            if item.id in union.parent:
                clusters[union.find(item.id)].append(item)

    updates = []
    for members in clusters.values():
        canonical = min(members, key=lambda item: item.preference)
        for item in members:
            if item.id != canonical.id:
                updates.append((canonical.id, f"{DEDUP_VERSION}:{reasons[item.id]}", item.id))

    conn.execute("UPDATE findings SET duplicate_of = NULL, dedup_reason = NULL")
    conn.executemany("UPDATE findings SET duplicate_of = ?, dedup_reason = ? WHERE id = ?", updates)
    conn.commit()

    return {
        "findings": sum(len(items) for items in blocks.values()),
        "clusters": len(clusters),
        "duplicates": len(updates),
        "same_report": sum(1 for _, reason, _ in updates if ":same-report:" in reason),
        "cross_report": sum(1 for _, reason, _ in updates if ":cross-report:" in reason),
    }
