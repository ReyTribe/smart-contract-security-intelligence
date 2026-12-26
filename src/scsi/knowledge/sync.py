"""
discover -> fetch (only what changed upstream) -> cache raw -> parse -> store.

Parsing always runs from the raw cache, so a parser fix is applied to the
whole bank with `kb sync --reparse` and no network traffic.
"""

import hashlib
import json
import re
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from scsi.config import kb_raw_root
from scsi.knowledge.dedup import deduplicate
from scsi.knowledge.http import Http
from scsi.knowledge.markdown import PARSER_VERSION
from scsi.knowledge.sources import SOURCES
from scsi.knowledge.sources.base import DocRef, ParsedDocument, Source
from scsi.knowledge.store import as_json
from scsi.knowledge.taxonomy import extract_code_refs, extract_functions, normalize_severity, tag_text


MISSING = "missing"


@dataclass
class SyncStats:
    source: str
    discovered: int = 0
    fetched: int = 0
    unchanged: int = 0
    missing: int = 0
    failed: list[str] = field(default_factory=list)
    parsed: int = 0
    findings: int = 0
    exploits: int = 0
    checklist: int = 0


def parse_tag(source: Source) -> str:
    return f"{PARSER_VERSION}/{source.name}-{source.version}"


def _raw_path(source: str, external_id: str) -> Path:
    safe = re.sub(r"[^\w.-]+", "__", external_id).strip("_")
    return kb_raw_root() / source / safe


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _needs_fetch(ref: DocRef, row: sqlite3.Row | None) -> bool:
    if row is None or ref.version is None or row["upstream_sha"] != ref.version:
        return True
    if row["content_hash"] == MISSING:
        return False
    return not Path(row["raw_path"]).exists()


def _store_document(conn, source: Source, ref: DocRef, content: str | None) -> None:
    now = datetime.now(timezone.utc).isoformat()
    if content is None:
        content_hash, raw_path = MISSING, ""
    else:
        path = _raw_path(source.name, ref.external_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        content_hash, raw_path = _sha(content), str(path)

    previous = conn.execute(
        "SELECT content_hash FROM documents WHERE source = ? AND external_id = ?",
        (source.name, ref.external_id),
    ).fetchone()
    changed = previous is None or previous["content_hash"] != content_hash

    conn.execute(
        """
        INSERT INTO documents (source, external_id, url, title, licence, upstream_sha,
                               content_hash, raw_path, extra, fetched_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(source, external_id) DO UPDATE SET
            url = excluded.url, title = excluded.title, licence = excluded.licence,
            upstream_sha = excluded.upstream_sha, content_hash = excluded.content_hash,
            raw_path = excluded.raw_path, extra = excluded.extra, fetched_at = excluded.fetched_at,
            parsed_with = CASE WHEN ? THEN NULL ELSE documents.parsed_with END
        """,
        (source.name, ref.external_id, ref.url, ref.title, source.licence, ref.version,
         content_hash, raw_path, as_json(ref.extra), now, changed),
    )


def fetch_source(conn, http: Http, source: Source, stats: SyncStats, limit: int | None, workers: int,
                 refetch: bool = False) -> None:
    refs = list(source.discover(http))
    if limit:
        refs = refs[:limit]
    stats.discovered = len(refs)

    existing = {
        row["external_id"]: row
        for row in conn.execute("SELECT * FROM documents WHERE source = ?", (source.name,))
    }
    pending = [ref for ref in refs if refetch or _needs_fetch(ref, existing.get(ref.external_id))]
    stats.unchanged = len(refs) - len(pending)

    def fetch(ref: DocRef):
        try:
            return ref, source.fetch(http, ref), None
        except Exception as exc:  # recorded per document; one bad file must not stop a sync
            return ref, None, exc

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for number, (ref, content, error) in enumerate(pool.map(fetch, pending), start=1):
            if error is not None:
                stats.failed.append(f"{ref.external_id}: {error}")
                continue
            _store_document(conn, source, ref, content)
            if content is None:
                stats.missing += 1
            else:
                stats.fetched += 1
            if number % 25 == 0:
                conn.commit()
                print(f"  [{source.name}] fetched {number}/{len(pending)}")
    conn.commit()


def _insert_report(conn, document_id: int, report) -> int:
    return conn.execute(
        """
        INSERT INTO reports (document_id, firm, protocol, categories, category_method, chains, language,
                             audit_type, report_date, date_method, audited_commit, scope_repo, summary)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (document_id, report.firm, report.protocol, as_json(report.categories), report.category_method,
         as_json(report.chains), report.language, report.audit_type, report.report_date, report.date_method,
         report.audited_commit, report.scope_repo, report.summary),
    ).lastrowid


def _child_document(conn, document: sqlite3.Row, index: int, report) -> int:
    """
    reports.document_id is unique, so documents that hold several reports
    (paged dataset dumps) get one child document row per extra report.
    """
    return conn.execute(
        """
        INSERT INTO documents (source, external_id, url, title, licence, content_hash, raw_path,
                               fetched_at, parsed_with)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'child')
        """,
        (document["source"], f"{document['external_id']}#report-{index}", document["url"],
         f"{report.firm} / {report.protocol}", document["licence"], f"child-of:{document['id']}",
         document["raw_path"], document["fetched_at"]),
    ).lastrowid


def _insert_parsed(conn, source: Source, document: sqlite3.Row, parsed: ParsedDocument, stats: SyncStats) -> None:
    doc_id = document["id"]
    for table in ("reports", "exploits", "checklist"):
        conn.execute(f"DELETE FROM {table} WHERE document_id = ?", (doc_id,))
    conn.execute(
        "DELETE FROM documents WHERE source = ? AND content_hash = ?",
        (document["source"], f"child-of:{doc_id}"),
    )

    for report_index, report in enumerate(parsed.reports):
        owner = doc_id if report_index == 0 else _child_document(conn, document, report_index, report)
        report_id = _insert_report(conn, owner, report)

        for index, finding in enumerate(report.findings):
            text_for_tags = f"{finding.title}\n{finding.description or ''}\n{finding.impact or ''}"
            uid = f"{source.name}:{document['external_id']}:{report_index}:{index}:{finding.local_id}"
            conn.execute(
                """
                INSERT INTO findings (uid, report_id, local_id, title, severity_original, severity,
                                      likelihood, impact, validity, status, url, description,
                                      recommendation, poc, team_response, body, code_refs,
                                      functions, tags, tag_method)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (uid, report_id, finding.local_id, finding.title, finding.severity_original,
                 normalize_severity(finding.severity_original), finding.likelihood, finding.impact,
                 report.validity, finding.status or _status(finding.team_response), finding.url or document["url"],
                 finding.description, finding.recommendation, finding.poc, finding.team_response,
                 finding.body, as_json(extract_code_refs(finding.body)),
                 as_json(extract_functions(f"{finding.title}\n{finding.description or ''}")),
                 as_json(list(dict.fromkeys(tag_text(text_for_tags) + finding.source_tags))),
                 "keyword-v1+source" if finding.source_tags else "keyword-v1"),
            )
            stats.findings += 1

    for exploit in parsed.exploits:
        conn.execute(
            """
            INSERT OR REPLACE INTO exploits (uid, document_id, incident_date, name, root_cause, loss,
                                             poc_path, poc_url, body, tags)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (exploit["uid"], doc_id, exploit["incident_date"], exploit["name"], exploit["root_cause"],
             exploit["loss"], exploit["poc_path"], exploit["poc_url"], exploit["body"], as_json(exploit["tags"])),
        )
        stats.exploits += 1

    for item in parsed.checklist:
        conn.execute(
            """
            INSERT OR REPLACE INTO checklist (uid, document_id, category_path, question, description,
                                              remediation, refs, tags)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (item["uid"], doc_id, item["category_path"], item["question"], item["description"],
             item["remediation"], as_json(item["refs"]), as_json(item["tags"])),
        )
        stats.checklist += 1


def _status(team_response: str | None) -> str | None:
    if not team_response:
        return None
    text = team_response.lower()
    if "acknowledg" in text:
        return "acknowledged"
    if "won't fix" in text or "wont fix" in text:
        return "wont_fix"
    if "fixed" in text or "resolved" in text:
        return "fixed"
    return None


def parse_source(conn, source: Source, stats: SyncStats, reparse: bool) -> None:
    tag = parse_tag(source)
    query = "SELECT * FROM documents WHERE source = ? AND content_hash != ? AND parsed_with IS NOT 'child'"
    for document in conn.execute(query, (source.name, MISSING)).fetchall():
        if not reparse and document["parsed_with"] == tag:
            continue
        path = Path(document["raw_path"])
        if not path.exists():
            stats.failed.append(f"{document['external_id']}: raw file missing")
            continue
        ref = DocRef(
            external_id=document["external_id"],
            fetch_url="",
            url=document["url"],
            title=document["title"] or "",
            version=document["upstream_sha"],
            extra=json.loads(document["extra"]) if document["extra"] else {},
        )
        try:
            parsed = source.parse(ref, path.read_text(encoding="utf-8"))
            conn.execute("SAVEPOINT doc")
            _insert_parsed(conn, source, document, parsed, stats)
            conn.execute("UPDATE documents SET parsed_with = ? WHERE id = ?", (tag, document["id"]))
            conn.execute("RELEASE doc")
            stats.parsed += 1
        except Exception as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK TO doc")
            stats.failed.append(f"{document['external_id']}: parse error {exc!r}")
    conn.commit()


def rebuild_search_index(conn) -> int:
    conn.execute("DELETE FROM knowledge_fts")
    conn.execute(
        """
        INSERT INTO knowledge_fts (kind, ref_id, title, body, tags)
        SELECT 'finding', id, title, substr(body, 1, 20000), coalesce(tags, '') FROM findings
        WHERE duplicate_of IS NULL
        """
    )
    conn.execute(
        """
        INSERT INTO knowledge_fts (kind, ref_id, title, body, tags)
        SELECT 'exploit', id, name || ' ' || coalesce(root_cause, ''),
               body || ' ' || substr(coalesce(poc_code, ''), 1, 20000), coalesce(tags, '') FROM exploits
        """
    )
    conn.execute(
        """
        INSERT INTO knowledge_fts (kind, ref_id, title, body, tags)
        SELECT 'checklist', id, question,
               coalesce(description, '') || ' ' || coalesce(remediation, ''),
               coalesce(category_path, '') || ' ' || coalesce(tags, '')
        FROM checklist
        """
    )
    conn.commit()
    return conn.execute("SELECT count(*) FROM knowledge_fts").fetchone()[0]


def sync(conn, names: list[str] | None = None, limit: int | None = None, reparse: bool = False,
         offline: bool = False, workers: int = 8, refetch: bool = False) -> list[SyncStats]:
    selected = [SOURCES[name]() for name in (names or SOURCES)]
    http = Http()
    results = []
    try:
        for source in selected:
            stats = SyncStats(source.name)
            print(f"== {source.name}")
            if not offline:
                try:
                    fetch_source(conn, http, source, stats, limit,
                                 getattr(source, "workers", workers), refetch)
                except Exception as exc:
                    stats.failed.append(f"discover/fetch aborted: {exc}")
            parse_source(conn, source, stats, reparse)
            results.append(stats)
    finally:
        http.close()
    dedup = deduplicate(conn)
    print(f"dedup: {dedup['duplicates']} duplicates in {dedup['clusters']} clusters")
    rebuild_search_index(conn)
    return results


def fetch_exploit_code(conn, http: Http, limit: int | None = None, workers: int = 8) -> dict[str, int]:
    """
    Download the runnable Foundry PoC for every exploit that lacks it, so
    hunters and PoC writers can study how real attacks were built.
    Only rows still missing code are fetched, so re-runs are incremental.
    """
    from scsi.knowledge.http import RAW

    rows = conn.execute(
        "SELECT id, poc_path FROM exploits WHERE poc_path IS NOT NULL AND poc_code IS NULL ORDER BY incident_date DESC"
    ).fetchall()
    if limit:
        rows = rows[:limit]
    raw_dir = kb_raw_root() / "defihacklabs-poc"
    raw_dir.mkdir(parents=True, exist_ok=True)

    def fetch(row):
        # A reparse clears poc_code; the raw cache already holds the file, so reuse it.
        cached = raw_dir / row["poc_path"].replace("/", "__")
        if cached.is_file():
            return row, cached.read_text(encoding="utf-8")
        try:
            return row, http.text(f"{RAW}/SunWeb3Sec/DeFiHackLabs/main/{row['poc_path']}")
        except Exception:  # a missing or renamed PoC must not stop the batch
            return row, None

    tree: list[str] | None = None

    def renamed(poc_path: str) -> str | None:
        """Upstream renames PoCs (bao_exp.sol -> Bao_exp.sol, LPMine.sol -> LPMine_exp.sol): same folder, same stem."""
        nonlocal tree
        if tree is None:
            try:
                tree = [item["path"] for item in http.github_tree("SunWeb3Sec/DeFiHackLabs", "main")]
            except Exception:
                tree = []
        folder, _, name = poc_path.rpartition("/")
        stem = name.lower().removesuffix(".sol").removesuffix("_exp").removesuffix(".exp").replace("_", "")
        for path in tree:
            other_folder, _, other = path.rpartition("/")
            other_stem = other.lower().removesuffix(".sol").replace("_", "")
            if other_folder == folder and other.endswith(".sol") and other_stem.startswith(stem):
                return path
        return None

    stored = missing = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for row, code in pool.map(fetch, rows):
            if not code and (new_path := renamed(row["poc_path"])):
                try:
                    code = http.text(f"{RAW}/SunWeb3Sec/DeFiHackLabs/main/{new_path}")
                except Exception:
                    code = None
            if not code:
                missing += 1
                continue
            # Keyed by full path: file names repeat across months (GDC_exp.sol in 2026-09 and 2026-11).
            (raw_dir / row["poc_path"].replace("/", "__")).write_text(code, encoding="utf-8")
            conn.execute("UPDATE exploits SET poc_code = ? WHERE id = ?", (code, row["id"]))
            stored += 1
            if stored % 50 == 0:
                conn.commit()
    conn.commit()
    rebuild_search_index(conn)
    return {"requested": len(rows), "stored": stored, "missing": missing}
