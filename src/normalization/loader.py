from pathlib import Path

from src.normalization.parser import parse_report
from src.storage.db import connect


RAW_ROOT = Path("data/raw/pashov")


def load_pashov_into_db() -> None:
    conn = connect()

    files = sorted(RAW_ROOT.glob("*.md"))

    reports_created = 0
    findings_created = 0
    reports_skipped = 0
    findings_skipped = 0

    try:
        for number, path in enumerate(files, start=1):
            markdown = path.read_text(encoding="utf-8")

            findings = parse_report(markdown)

            if not findings:
                print(
                    f"[{number}/{len(files)}] "
                    f"NO FINDINGS: {path.name}"
                )
                continue

            raw_path = str(path)

            # Match the raw file path stored during ingestion.
            source_item = conn.execute(
                """
                SELECT id, title, url, raw_path
                FROM source_items
                WHERE source = ?
                  AND raw_path = ?
                """,
                ("pashov", raw_path),
            ).fetchone()

            if source_item is None:
                print(
                    f"[{number}/{len(files)}] "
                    f"SKIPPED - source item missing: {path.name}"
                )
                reports_skipped += 1
                continue

            source_item_id, title, url, stored_raw_path = source_item

            existing_report = conn.execute(
                """
                SELECT id
                FROM reports
                WHERE source_item_id = ?
                """,
                (source_item_id,),
            ).fetchone()

            if existing_report:
                report_id = existing_report[0]
                reports_skipped += 1
            else:
                cursor = conn.execute(
                    """
                    INSERT INTO reports (
                        source_item_id,
                        audit_firm,
                        protocol,
                        title,
                        url,
                        publication_date,
                        raw_path,
                        parser_version
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        source_item_id,
                        "Pashov",
                        None,
                        title,
                        url,
                        None,
                        stored_raw_path,
                        "parser-0.1.0",
                    ),
                )

                report_id = cursor.lastrowid
                reports_created += 1

            for finding in findings:
                existing_finding = conn.execute(
                    """
                    SELECT id
                    FROM findings
                    WHERE report_id = ?
                      AND external_finding_id = ?
                    """,
                    (
                        report_id,
                        finding.external_finding_id,
                    ),
                ).fetchone()

                if existing_finding:
                    findings_skipped += 1
                    continue

                conn.execute(
                    """
                    INSERT INTO findings (
                        report_id,
                        external_finding_id,
                        title,
                        severity,
                        category,
                        description,
                        impact,
                        root_cause,
                        recommendation,
                        code_location,
                        attack_path,
                        poc
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        report_id,
                        finding.external_finding_id,
                        finding.title,
                        finding.severity,
                        None,
                        finding.description,
                        finding.impact,
                        None,
                        finding.recommendation,
                        finding.code_location,
                        finding.attack_path,
                        finding.poc,
                    ),
                )

                findings_created += 1

            conn.commit()

            print(
                f"[{number}/{len(files)}] "
                f"{path.name}: {len(findings)} findings"
            )

    finally:
        conn.close()

    print()
    print("=== PASHOV DATABASE LOAD COMPLETE ===")
    print(f"Reports created  : {reports_created}")
    print(f"Reports skipped  : {reports_skipped}")
    print(f"Findings created : {findings_created}")
    print(f"Findings skipped : {findings_skipped}")


if __name__ == "__main__":
    load_pashov_into_db()