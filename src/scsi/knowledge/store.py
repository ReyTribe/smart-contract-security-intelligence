"""
Knowledge-bank storage.

Hierarchy (never collapsed into one table):

    documents   one fetched source file, with provenance
      reports   audit-level metadata (protocol, category, date, commit)
        findings  individual issues, normalized
    exploits    real-world incidents with runnable PoCs
    checklist   reviewer checklist items

Findings are rebuilt from cached raw documents whenever the parser
version changes, so parser fixes never require re-downloading.
"""

import json
import sqlite3
from pathlib import Path
from typing import Any

from scsi.config import kb_path


SCHEMA = """
CREATE TABLE IF NOT EXISTS documents (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 source TEXT NOT NULL,
 external_id TEXT NOT NULL,
 url TEXT NOT NULL,
 title TEXT,
 licence TEXT,
 upstream_sha TEXT,
 content_hash TEXT NOT NULL,
 raw_path TEXT NOT NULL,
 extra TEXT,
 fetched_at TEXT NOT NULL,
 parsed_with TEXT,
 UNIQUE(source, external_id)
);

CREATE TABLE IF NOT EXISTS reports (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 document_id INTEGER NOT NULL UNIQUE REFERENCES documents(id) ON DELETE CASCADE,
 firm TEXT,
 protocol TEXT,
 categories TEXT,
 category_method TEXT,
 chains TEXT,
 language TEXT,
 audit_type TEXT,
 report_date TEXT,
 date_method TEXT,
 audited_commit TEXT,
 scope_repo TEXT,
 summary TEXT
);

CREATE TABLE IF NOT EXISTS findings (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 uid TEXT NOT NULL UNIQUE,
 report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
 local_id TEXT,
 title TEXT NOT NULL,
 severity_original TEXT,
 severity TEXT NOT NULL,
 likelihood TEXT,
 impact TEXT,
 validity TEXT,
 status TEXT,
 url TEXT,
 description TEXT,
 recommendation TEXT,
 poc TEXT,
 team_response TEXT,
 body TEXT NOT NULL,
 code_refs TEXT,
 functions TEXT,
 tags TEXT,
 tag_method TEXT,
 duplicate_of INTEGER,
 dedup_reason TEXT
);

CREATE INDEX IF NOT EXISTS findings_report ON findings(report_id);
CREATE INDEX IF NOT EXISTS findings_severity ON findings(severity);

CREATE TABLE IF NOT EXISTS exploits (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 uid TEXT NOT NULL UNIQUE,
 document_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
 incident_date TEXT,
 name TEXT NOT NULL,
 root_cause TEXT,
 loss TEXT,
 poc_path TEXT,
 poc_url TEXT,
 body TEXT NOT NULL,
 tags TEXT
);

CREATE TABLE IF NOT EXISTS checklist (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 uid TEXT NOT NULL UNIQUE,
 document_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
 category_path TEXT,
 question TEXT NOT NULL,
 description TEXT,
 remediation TEXT,
 refs TEXT,
 tags TEXT
);

-- Final contest results pasted from a platform's web app (knowledge/results.py).
-- Keyed by finding uid (stable across re-parses); one row per result and matched finding.
CREATE TABLE IF NOT EXISTS contest_results (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 finding_uid TEXT NOT NULL,
 platform TEXT NOT NULL,
 contest TEXT NOT NULL,
 issue_number INTEGER,
 title TEXT NOT NULL,
 severity TEXT,
 severity_label TEXT,
 finder TEXT,
 payout REAL,
 currency TEXT,
 match_method TEXT,
 match_score REAL,
 imported_at TEXT NOT NULL,
 UNIQUE(finding_uid, platform, contest, issue_number, finder)
);
CREATE INDEX IF NOT EXISTS contest_results_uid ON contest_results(finding_uid);
CREATE INDEX IF NOT EXISTS contest_results_contest ON contest_results(platform, contest);

CREATE TABLE IF NOT EXISTS contests (
 platform TEXT NOT NULL,
 slug TEXT NOT NULL,
 name TEXT,
 total_rewards REAL,
 currency TEXT,
 counts TEXT,
 nsloc INTEGER,
 start_time TEXT,
 end_time TEXT,
 commit_ref TEXT,
 roles TEXT,
 raw_path TEXT,
 imported_at TEXT NOT NULL,
 PRIMARY KEY (platform, slug)
);

CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_fts USING fts5(
 kind UNINDEXED,
 ref_id UNINDEXED,
 title,
 body,
 tags,
 tokenize = 'porter unicode61'
);
"""


def connect(path: str | Path | None = None) -> sqlite3.Connection:
    p = Path(path) if path is not None else kb_path()
    p.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(p)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.executescript(SCHEMA)
    _migrate(conn)
    return conn


# Columns added after a database may already exist: (table, column, type).
ADDED_COLUMNS = [
    ("findings", "duplicate_of", "INTEGER"),
    ("findings", "dedup_reason", "TEXT"),
    ("exploits", "poc_code", "TEXT"),
]


def _migrate(conn: sqlite3.Connection) -> None:
    for table, column, kind in ADDED_COLUMNS:
        existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
        if column not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
    conn.execute("CREATE INDEX IF NOT EXISTS findings_duplicate_of ON findings(duplicate_of)")
    conn.commit()


def as_json(value: Any) -> str | None:
    if value is None or value == [] or value == {}:
        return None
    return json.dumps(value, ensure_ascii=False)
