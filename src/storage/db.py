import hashlib
import sqlite3
from pathlib import Path

from src.config import db_path

from .models import SourceItemRecord


SCHEMA = """
CREATE TABLE IF NOT EXISTS source_items (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 source TEXT NOT NULL,
 external_id TEXT NOT NULL,
 title TEXT NOT NULL,
 url TEXT NOT NULL,
 content_hash TEXT,
 raw_path TEXT,
 first_seen TEXT NOT NULL,
 last_seen TEXT NOT NULL,
 UNIQUE(source, external_id)
);

CREATE TABLE IF NOT EXISTS reports (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 source_item_id INTEGER NOT NULL REFERENCES source_items(id),
 audit_firm TEXT,
 protocol TEXT,
 title TEXT,
 url TEXT,
 publication_date TEXT,
 raw_path TEXT,
 parser_version TEXT
);

CREATE TABLE IF NOT EXISTS findings (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 report_id INTEGER NOT NULL REFERENCES reports(id),
 external_finding_id TEXT,
 title TEXT,
 severity TEXT,
 category TEXT,
 description TEXT,
 impact TEXT,
 root_cause TEXT,
 recommendation TEXT,
 code_location TEXT,
 attack_path TEXT,
 poc TEXT
);

CREATE TABLE IF NOT EXISTS patterns (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT UNIQUE NOT NULL,
 category TEXT,
 description TEXT,
 security_property TEXT,
 confidence REAL,
 status TEXT DEFAULT 'draft'
);

CREATE TABLE IF NOT EXISTS heuristics (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 pattern_id INTEGER REFERENCES patterns(id),
 name TEXT NOT NULL,
 definition TEXT NOT NULL,
 version TEXT DEFAULT '0.1.0',
 status TEXT DEFAULT 'draft'
);

CREATE TABLE IF NOT EXISTS security_findings (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 project_path TEXT NOT NULL,
 source_path TEXT NOT NULL,
 contract_name TEXT NOT NULL,
 pattern_id TEXT NOT NULL,
 pattern_name TEXT NOT NULL,
 status TEXT NOT NULL,
 severity TEXT,
 confidence REAL NOT NULL,
 static_evidence TEXT,
 verification_evidence TEXT,
 explanation TEXT,
 created_at TEXT NOT NULL
);
"""


def connect(
    path: str | Path | None = None,
):

    p = Path(path) if path is not None else db_path()

    p.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    conn = sqlite3.connect(
        p
    )

    conn.executescript(
        SCHEMA
    )

    return conn


def sha256_text(
    text: str,
) -> str:

    return hashlib.sha256(
        text.encode("utf-8")
    ).hexdigest()
