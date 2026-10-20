"""
Keep the knowledge bank current: sync every source, download exploit PoC
code, and queue the exploits no distiller has read yet.

Meant to run on a schedule (cron or launchd: see README). The distillation
queue, `knowledge/heuristics/proposals/queue.json`, lists exploits that have
runnable PoC code but are not cited by any proposal batch, any card's
examples or incidents, or the curation log. The next distillation batch takes
its exploits from the top of that list.
"""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from scsi.knowledge import heuristics
from scsi.knowledge.proposals import PROPOSALS_DIR


QUEUE_PATH = PROPOSALS_DIR / "queue.json"


def distilled_text() -> str:
    """Everything a distiller has produced (proposal batches, curation log, cards). Exploit
    uids contain spaces, so membership is checked by substring rather than parsed out."""
    paths = [*PROPOSALS_DIR.glob("*.yaml"), *PROPOSALS_DIR.glob("*.md"), *heuristics.HEURISTICS_DIR.glob("*.yaml")]
    return "\n".join(path.read_text(encoding="utf-8", errors="replace") for path in paths)


def build_queue(conn: sqlite3.Connection) -> list[dict]:
    seen = distilled_text()
    rows = conn.execute("SELECT uid, incident_date, name, loss FROM exploits WHERE poc_path IS NOT NULL "
                        "ORDER BY incident_date DESC, uid").fetchall()
    return [{"uid": uid, "date": date, "name": name, "loss": loss}
            for uid, date, name, loss in rows if uid not in seen]


def write_queue(queue: list[dict], path: Path = QUEUE_PATH) -> None:
    path.write_text(json.dumps({"updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                "pending": len(queue), "exploits": queue}, indent=1) + "\n")


def refresh(conn: sqlite3.Connection, offline: bool = False) -> list[str]:
    """Sync, download PoC code, rebuild the queue. Returns one line per step."""
    from scsi.knowledge.http import Http
    from scsi.knowledge.sync import fetch_exploit_code, sync

    lines = []
    for result in sync(conn, None, offline=offline):
        lines.append(f"sync {result.source}: {result.fetched} fetched, {result.findings} findings, "
                     f"{result.exploits} exploits" + (f", {len(result.failed)} failed" if result.failed else ""))
    if not offline:
        http = Http()
        try:
            lines.append(f"exploit code: {fetch_exploit_code(conn, http)}")
        finally:
            http.close()
    queue = build_queue(conn)
    write_queue(queue)
    lines.append(f"distillation queue: {len(queue)} exploits with PoC code not yet distilled ({QUEUE_PATH.name})")
    return lines
