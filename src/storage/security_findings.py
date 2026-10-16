import json
import sqlite3
from datetime import datetime, timezone

from src.analysis.finding import FinalFinding


def save_final_finding(
    conn: sqlite3.Connection,
    project_path: str,
    source_path: str,
    contract_name: str,
    finding: FinalFinding,
) -> int:

    cursor = conn.execute(
        """
        INSERT INTO security_findings (
            project_path,
            source_path,
            contract_name,
            pattern_id,
            pattern_name,
            status,
            severity,
            confidence,
            static_evidence,
            verification_evidence,
            explanation,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            project_path,
            source_path,
            contract_name,
            finding.pattern_id,
            finding.pattern_name,
            finding.status,
            finding.severity,
            finding.confidence,
            json.dumps(finding.static_evidence),
            json.dumps(finding.verification_evidence),
            finding.explanation,
            datetime.now(timezone.utc).isoformat(),
        ),
    )

    conn.commit()

    return cursor.lastrowid
