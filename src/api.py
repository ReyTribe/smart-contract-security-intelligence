import json

from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware

from src.storage.db import connect


app = FastAPI(
    title="Smart Contract Security Intelligence API",
    version="0.1.0",
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def root():
    return {
        "name": "Smart Contract Security Intelligence API",
        "status": "online",
        "version": "0.1.0",
    }


@app.get("/api/overview")
def overview():
    conn = connect()

    try:
        source_items = conn.execute(
            "SELECT COUNT(*) FROM source_items"
        ).fetchone()[0]

        reports = conn.execute(
            "SELECT COUNT(*) FROM reports"
        ).fetchone()[0]

        findings = conn.execute(
            "SELECT COUNT(*) FROM findings"
        ).fetchone()[0]

        severity_rows = conn.execute(
            """
            SELECT severity, COUNT(*)
            FROM findings
            GROUP BY severity
            """
        ).fetchall()

        severity = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        }

        for level, count in severity_rows:
            if level == "C":
                severity["critical"] = count
            elif level == "H":
                severity["high"] = count
            elif level == "M":
                severity["medium"] = count
            elif level == "L":
                severity["low"] = count

        return {
            "source_items": source_items,
            "reports": reports,
            "findings": findings,
            "severity": severity,
        }

    finally:
        conn.close()


@app.get("/api/findings")
def findings(
    severity: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    conn = connect()

    try:
        conditions = []
        params = []

        if severity:
            conditions.append("f.severity = ?")
            params.append(severity.upper())

        if search:
            conditions.append(
                """
                (
                    f.title LIKE ?
                    OR f.description LIKE ?
                    OR f.root_cause LIKE ?
                    OR f.impact LIKE ?
                )
                """
            )

            search_value = f"%{search}%"

            params.extend(
                [
                    search_value,
                    search_value,
                    search_value,
                    search_value,
                ]
            )

        where_clause = ""

        if conditions:
            where_clause = (
                "WHERE "
                + " AND ".join(conditions)
            )

        count_query = f"""
            SELECT COUNT(*)
            FROM findings f
            {where_clause}
        """

        total = conn.execute(
            count_query,
            params,
        ).fetchone()[0]

        query = f"""
            SELECT
                f.id,
                f.external_finding_id,
                f.title,
                f.severity,
                f.category,
                f.description,
                f.impact,
                f.root_cause,
                f.recommendation,
                f.code_location,
                f.attack_path,
                f.poc,
                r.id AS report_id,
                r.audit_firm,
                r.protocol,
                r.title AS report_title,
                r.url AS report_url
            FROM findings f
            JOIN reports r
                ON f.report_id = r.id
            {where_clause}
            ORDER BY
                CASE f.severity
                    WHEN 'C' THEN 1
                    WHEN 'H' THEN 2
                    WHEN 'M' THEN 3
                    WHEN 'L' THEN 4
                    ELSE 5
                END,
                f.id ASC
            LIMIT ?
            OFFSET ?
        """

        query_params = params + [
            limit,
            offset,
        ]

        rows = conn.execute(
            query,
            query_params,
        ).fetchall()

        findings_list = []

        for row in rows:

            findings_list.append(
                {
                    "id": row[0],
                    "external_finding_id": row[1],
                    "title": row[2],
                    "severity": row[3],
                    "category": row[4],
                    "description": row[5],
                    "impact": row[6],
                    "root_cause": row[7],
                    "recommendation": row[8],
                    "code_location": row[9],
                    "attack_path": row[10],
                    "poc": row[11],
                    "report": {
                        "id": row[12],
                        "audit_firm": row[13],
                        "protocol": row[14],
                        "title": row[15],
                        "url": row[16],
                    },
                }
            )

        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": findings_list,
        }

    finally:
        conn.close()


@app.get("/api/findings/{finding_id}")
def finding_detail(
    finding_id: int,
):
    conn = connect()

    try:
        row = conn.execute(
            """
            SELECT
                f.id,
                f.external_finding_id,
                f.title,
                f.severity,
                f.category,
                f.description,
                f.impact,
                f.root_cause,
                f.recommendation,
                f.code_location,
                f.attack_path,
                f.poc,
                r.id AS report_id,
                r.audit_firm,
                r.protocol,
                r.title AS report_title,
                r.url AS report_url,
                r.publication_date,
                r.raw_path,
                r.parser_version
            FROM findings f
            JOIN reports r
                ON f.report_id = r.id
            WHERE f.id = ?
            """,
            (finding_id,),
        ).fetchone()

        if row is None:
            return {
                "error": "Finding not found",
                "finding_id": finding_id,
            }

        return {
            "id": row[0],
            "external_finding_id": row[1],
            "title": row[2],
            "severity": row[3],
            "category": row[4],
            "description": row[5],
            "impact": row[6],
            "root_cause": row[7],
            "recommendation": row[8],
            "code_location": row[9],
            "attack_path": row[10],
            "poc": row[11],
            "report": {
                "id": row[12],
                "audit_firm": row[13],
                "protocol": row[14],
                "title": row[15],
                "url": row[16],
                "publication_date": row[17],
                "raw_path": row[18],
                "parser_version": row[19],
            },
        }

    finally:
        conn.close()


@app.get("/api/security-findings")
def security_findings(
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    contract: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    conn = connect()

    try:
        conditions = []
        params = []

        if status:
            conditions.append(
                "status = ?"
            )
            params.append(
                status.upper()
            )

        if severity:
            conditions.append(
                "severity = ?"
            )
            params.append(
                severity.upper()
            )

        if contract:
            conditions.append(
                "contract_name LIKE ?"
            )
            params.append(
                f"%{contract}%"
            )

        where_clause = ""

        if conditions:
            where_clause = (
                "WHERE "
                + " AND ".join(conditions)
            )

        count_query = f"""
            SELECT COUNT(*)
            FROM security_findings
            {where_clause}
        """

        total = conn.execute(
            count_query,
            params,
        ).fetchone()[0]

        query = f"""
            SELECT
                id,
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
            FROM security_findings
            {where_clause}
            ORDER BY id DESC
            LIMIT ?
            OFFSET ?
        """

        query_params = params + [
            limit,
            offset,
        ]

        rows = conn.execute(
            query,
            query_params,
        ).fetchall()

        items = []

        for row in rows:

            items.append(
                {
                    "id": row[0],
                    "project_path": row[1],
                    "source_path": row[2],
                    "contract_name": row[3],
                    "pattern_id": row[4],
                    "pattern_name": row[5],
                    "status": row[6],
                    "severity": row[7],
                    "confidence": row[8],
                    "static_evidence": (
                        json.loads(row[9])
                        if row[9]
                        else []
                    ),
                    "verification_evidence": (
                        json.loads(row[10])
                        if row[10]
                        else []
                    ),
                    "explanation": row[11],
                    "created_at": row[12],
                }
            )

        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": items,
        }

    finally:
        conn.close()


@app.get(
    "/api/security-findings/{finding_id}"
)
def security_finding_detail(
    finding_id: int,
):
    conn = connect()

    try:
        row = conn.execute(
            """
            SELECT
                id,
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
            FROM security_findings
            WHERE id = ?
            """,
            (finding_id,),
        ).fetchone()

        if row is None:

            return {
                "error": (
                    "Security finding not found"
                ),
                "finding_id": finding_id,
            }

        return {
            "id": row[0],
            "project_path": row[1],
            "source_path": row[2],
            "contract_name": row[3],
            "pattern_id": row[4],
            "pattern_name": row[5],
            "status": row[6],
            "severity": row[7],
            "confidence": row[8],
            "static_evidence": (
                json.loads(row[9])
                if row[9]
                else []
            ),
            "verification_evidence": (
                json.loads(row[10])
                if row[10]
                else []
            ),
            "explanation": row[11],
            "created_at": row[12],
        }

    finally:
        conn.close()
