"""Read side of the knowledge bank: statistics and ranked retrieval."""

import json
import os
import re
import sqlite3

from scsi.knowledge.dossier import holdout_documents
from dataclasses import dataclass


@dataclass
class Hit:
    kind: str
    ref_id: int
    title: str
    score: float
    uid: str | None = None
    document: str | None = None
    severity: str | None = None
    firm: str | None = None
    protocol: str | None = None
    categories: list[str] | None = None
    report_date: str | None = None
    tags: list[str] | None = None
    url: str | None = None
    snippet: str | None = None
    payout: float | None = None  # largest contest payout on this finding (rarity signal)
    language: str | None = None
    chains: list[str] | None = None


def _fts_query(text: str) -> str:
    # OR the terms and let bm25 rank: a long natural-language query should
    # still return the closest findings rather than nothing.
    words = [w for w in re.findall(r"[A-Za-z0-9_]{3,}", text)]
    return " OR ".join(f'"{w}"' for w in dict.fromkeys(words)) or '""'


def search(
    conn: sqlite3.Connection,
    text: str,
    kinds: tuple[str, ...] = ("finding", "exploit", "checklist"),
    severities: tuple[str, ...] | None = None,
    category: str | None = None,
    before: str | None = None,
    limit: int = 10,
    include_holdout: bool = False,
    min_payout: float | None = None,
    sort: str = "relevance",
    language: str | None = None,
    chain: str | None = None,
    firm: str | None = None,
    protocol: str | None = None,
    tag: str | None = None,
) -> list[Hit]:
    """
    `sort="payout"` orders the matches by contest payout (largest first, unpaid
    last); `min_payout` keeps only findings paid at least that much.

    `language` (go, rust, solidity, ...) and `chain` (ethereum, cosmos, solana, ...) keep only
    findings of reports with that language / chain, e.g. node-client advisories.

    `firm`, `protocol` and `tag` are case-insensitive partial matches (as in claudit's Solodit filters).

    `before` (YYYY-MM-DD) excludes findings from reports dated on or after
    it, and undated ones, so evaluation on a held-out contest can't
    retrieve its own answers.
    """
    rows = conn.execute(
        f"""
        SELECT kind, ref_id, title, bm25(knowledge_fts, 0, 0, 4.0, 1.0, 2.0) AS score,
               snippet(knowledge_fts, 3, '[', ']', ' … ', 24) AS snippet
        FROM knowledge_fts
        WHERE knowledge_fts MATCH ? AND kind IN ({",".join("?" * len(kinds))})
        ORDER BY score
        LIMIT ?
        """,
        (_fts_query(text), *kinds, limit * (100 if sort == "payout" or min_payout or language or chain or firm or protocol or tag else 20)),
    ).fetchall()
    by_payout = sort == "payout" or min_payout is not None

    held_out = set() if include_holdout else set(holdout_documents())
    before = min(filter(None, [before, replay_cutoff()]), default=None)
    hits: list[Hit] = []
    for row in rows:
        hit = _hydrate(conn, row)
        if hit is None:
            continue
        # Evaluation contests never leak into retrieval.
        if hit.document in held_out:
            continue
        if severities and hit.kind == "finding" and hit.severity not in severities:
            continue
        if category and hit.kind == "finding" and category not in (hit.categories or []):
            continue
        if language and (hit.kind != "finding" or (hit.language or "").lower() != language.lower()):
            continue
        if chain and (hit.kind != "finding" or chain.lower() not in [c.lower() for c in hit.chains or []]):
            continue
        if firm and firm.lower() not in (hit.firm or "").lower():
            continue
        if protocol and protocol.lower() not in (hit.protocol or "").lower():
            continue
        if tag and not any(tag.lower() in t.lower() for t in hit.tags or []):
            continue
        # Fail closed: an undated hit could be the held-out answer itself.
        if before and (not hit.report_date or hit.report_date >= before):
            continue
        hits.append(hit)
        if len(hits) == limit and not by_payout:
            break
    from scsi.knowledge.results import max_payouts
    paid = max_payouts(conn, [h.uid for h in hits if h.kind == "finding" and h.uid])
    for hit in hits:
        hit.payout = paid.get(hit.uid)
    if min_payout is not None:
        hits = [h for h in hits if h.payout is not None and h.payout >= min_payout]
    if sort == "payout":
        hits.sort(key=lambda h: -(h.payout or 0))  # stable: relevance order among equal payouts
    return hits[:limit]


def _hydrate(conn: sqlite3.Connection, row: sqlite3.Row) -> Hit | None:
    kind, ref_id = row["kind"], row["ref_id"]
    base = dict(kind=kind, ref_id=ref_id, title=row["title"], score=row["score"], snippet=row["snippet"])

    if kind == "finding":
        f = conn.execute(
            """
            SELECT f.uid, f.severity, f.tags, f.url, r.firm, r.protocol, r.categories, r.report_date,
                   r.language, r.chains, d.source || ':' || d.external_id AS document
            FROM findings f JOIN reports r ON r.id = f.report_id JOIN documents d ON d.id = r.document_id
            WHERE f.id = ?
            """,
            (ref_id,),
        ).fetchone()
        if f is None:
            return None
        return Hit(**base, uid=f["uid"], document=f["document"], severity=f["severity"], firm=f["firm"],
                   protocol=f["protocol"],
                   categories=_load(f["categories"]), report_date=f["report_date"],
                   tags=_load(f["tags"]), url=f["url"], language=f["language"], chains=_load(f["chains"]))

    if kind == "exploit":
        e = conn.execute("SELECT uid, incident_date, poc_url, tags FROM exploits WHERE id = ?", (ref_id,)).fetchone()
        if e is None:
            return None
        return Hit(**base, uid=e["uid"], report_date=e["incident_date"], url=e["poc_url"], tags=_load(e["tags"]))

    c = conn.execute("SELECT uid, category_path FROM checklist WHERE id = ?", (ref_id,)).fetchone()
    if c is None:
        return None
    return Hit(**base, firm="Cyfrin checklist", protocol=c["uid"].split(":", 1)[-1],
               categories=[c["category_path"]])


def _load(value: str | None) -> list[str]:
    return json.loads(value) if value else []


def stats(conn: sqlite3.Connection) -> dict:
    one = lambda sql, *a: conn.execute(sql, a).fetchone()[0]  # noqa: E731
    by_source = conn.execute(
        """
        SELECT d.source, count(DISTINCT r.id) AS reports, count(f.id) AS findings,
               sum(f.duplicate_of IS NULL) AS canonical,
               sum(f.severity IN ('critical', 'high')) AS high_plus,
               sum(f.severity = 'medium') AS medium,
               sum(f.description IS NOT NULL) AS with_description,
               sum(f.recommendation IS NOT NULL) AS with_recommendation,
               sum(f.poc IS NOT NULL) AS with_poc
        FROM documents d JOIN reports r ON r.document_id = d.id
        LEFT JOIN findings f ON f.report_id = r.id
        GROUP BY d.source ORDER BY findings DESC
        """
    ).fetchall()
    categories = conn.execute(
        """
        SELECT value AS category, count(*) AS reports FROM reports, json_each(reports.categories)
        GROUP BY value ORDER BY reports DESC
        """
    ).fetchall()
    tags = conn.execute(
        """
        SELECT value AS tag, count(*) AS findings FROM findings, json_each(findings.tags)
        WHERE duplicate_of IS NULL
        GROUP BY value ORDER BY findings DESC
        """
    ).fetchall()
    return {
        "documents": one("SELECT count(*) FROM documents WHERE parsed_with IS NOT 'child'"),
        "reports": one("SELECT count(*) FROM reports"),
        "findings": one("SELECT count(*) FROM findings"),
        "duplicates": one("SELECT count(*) FROM findings WHERE duplicate_of IS NOT NULL"),
        "reports_with_category": one("SELECT count(*) FROM reports WHERE categories IS NOT NULL"),
        "reports_with_date": one("SELECT count(*) FROM reports WHERE report_date IS NOT NULL"),
        "untagged_findings": one("SELECT count(*) FROM findings WHERE tags IS NULL"),
        "exploits": one("SELECT count(*) FROM exploits"),
        "exploits_with_poc": one("SELECT count(*) FROM exploits WHERE poc_path IS NOT NULL"),
        "checklist": one("SELECT count(*) FROM checklist"),
        "by_source": [dict(row) for row in by_source],
        "categories": [dict(row) for row in categories],
        "tags": [dict(row) for row in tags],
    }


def replay_cutoff() -> str | None:
    """SCSI_KB_BEFORE (YYYY-MM-DD), set for an exploit-replay audit: nothing dated on or after the incident
    (its own PoC, later findings) is visible, whatever the caller asks for."""
    value = os.environ.get("SCSI_KB_BEFORE", "").strip()
    return value if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value) else None


def show_exploit(conn: sqlite3.Connection, uid: str) -> dict | None:
    row = conn.execute(
        "SELECT uid, name, incident_date, loss, root_cause, poc_url, body, poc_code FROM exploits WHERE uid = ?",
        (uid,),
    ).fetchone()
    cutoff = replay_cutoff()
    if row is None or (cutoff and (not row["incident_date"] or row["incident_date"] >= cutoff)):
        return None
    return dict(row)


def show(conn: sqlite3.Connection, uid: str, include_holdout: bool = False) -> dict | None:
    row = conn.execute(
        """
        SELECT f.uid, f.title, f.severity, f.body, f.url, r.firm, r.protocol, r.report_date,
               d.source || ':' || d.external_id AS document
        FROM findings f JOIN reports r ON r.id = f.report_id JOIN documents d ON d.id = r.document_id
        WHERE f.uid = ?
        """,
        (uid,),
    ).fetchone()
    if row is None or (not include_holdout and row["document"] in set(holdout_documents())):
        return None
    cutoff = replay_cutoff()
    if cutoff and (not row["report_date"] or row["report_date"] >= cutoff):
        return None
    from scsi.knowledge.results import payouts
    results = payouts(conn, uid)
    return dict(row) | {"contest_results": results,
                        "payout": max((r["payout"] for r in results if r["payout"] is not None), default=None)}
