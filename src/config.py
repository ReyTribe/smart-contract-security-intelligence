import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def db_path() -> Path:
    """
    Location of the SQLite database.

    SCSI_DB_PATH overrides the default, which is resolved from the project
    root rather than the current working directory.
    """
    override = os.environ.get("SCSI_DB_PATH")
    if override:
        return Path(override).expanduser().resolve()
    return PROJECT_ROOT / "data" / "security_intelligence.db"


def kb_path() -> Path:
    """
    Location of the knowledge-bank database (past audit findings, exploits,
    checklists). SCSI_KB_PATH overrides the default.
    """
    override = os.environ.get("SCSI_KB_PATH")
    if override:
        return Path(override).expanduser().resolve()
    return PROJECT_ROOT / "data" / "knowledge.db"


def kb_raw_root() -> Path:
    """Where fetched source documents are cached, one folder per source."""
    override = os.environ.get("SCSI_KB_RAW")
    if override:
        return Path(override).expanduser().resolve()
    return PROJECT_ROOT / "data" / "raw" / "kb"
