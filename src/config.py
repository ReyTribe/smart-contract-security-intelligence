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
