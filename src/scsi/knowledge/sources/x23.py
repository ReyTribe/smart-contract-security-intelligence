"""
x23 (HuggingFace daveytea/x23-solidity-vulnerabilities-audit-findings,
CC BY 4.0): ~55k findings already extracted from ~4.4k PDF audit reports.

This is how PDF-only firms (Hacken, Hashlock, Cantina/Spearbit,
Quantstamp, OpenZeppelin, Trail of Bits, Sigma Prime, ConsenSys,
CodeHawks) enter the bank without a PDF pipeline. Folders we ingest
directly from the original publisher are skipped to avoid duplicates.
"""

import json
import re
from collections import defaultdict
from compression import zstd

from scsi.knowledge.http import Http
from scsi.knowledge.markdown import ParsedFinding, find_date
from scsi.knowledge.sources.base import DocRef, ParsedDocument, ParsedReport
from scsi.knowledge.taxonomy import infer_categories


DATASET = "daveytea/x23-solidity-vulnerabilities-audit-findings"
FILES = f"https://huggingface.co/datasets/{DATASET}/resolve/main/data"
SEPARATOR = "\n\x1e scsi:x23-findings \x1e\n"
YEAR_MONTH_RE = re.compile(r"(?<!\d)(20\d\d)-(0[1-9]|1[0-2])(?!\d)")
DIRECT_SOURCES = {"pashov", "sherlock", "code4rena"}
FIRMS = {
    "hacken": "Hacken", "hashlock": "Hashlock", "cantina": "Cantina / Spearbit",
    "quantstamp": "Quantstamp", "openzeppelin": "OpenZeppelin", "trailofbits": "Trail of Bits",
    "sigmaprime": "Sigma Prime", "consensys": "ConsenSys Diligence", "codehawks": "CodeHawks",
}


def _folder(report: dict) -> str | None:
    uri = report.get("source_pdf_uri") or ""
    parts = uri.split("/")
    return parts[4] if len(parts) > 4 else None


class X23Source:
    name = "x23"
    licence = "CC-BY-4.0 (compilation); original text attributable to its publisher"
    version = "4"

    def discover(self, http: Http):
        info = http.client.get(f"https://huggingface.co/api/datasets/{DATASET}").json()
        yield DocRef(
            external_id="x23",
            fetch_url=FILES,
            url=f"https://huggingface.co/datasets/{DATASET}",
            title="x23 solidity audit findings",
            version=info.get("sha"),
        )

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        parts = []
        for name in ("reports.jsonl.zst", "findings.jsonl.zst"):
            response = http.request("GET", f"{ref.fetch_url}/{name}")
            if response is None:
                return None
            parts.append(zstd.decompress(response.content).decode("utf-8"))
        return SEPARATOR.join(parts)

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        reports_text, _, findings_text = content.partition(SEPARATOR)
        reports = {
            row["report_id"]: row
            for row in map(json.loads, filter(str.strip, reports_text.splitlines()))
        }
        grouped: dict[str, list[dict]] = defaultdict(list)
        for row in map(json.loads, filter(str.strip, findings_text.splitlines())):
            grouped[row["report_id"]].append(row)

        parsed = []
        for report_id, rows in grouped.items():
            meta = reports.get(report_id, {})
            folder = _folder(meta)
            if folder in DIRECT_SOURCES:
                continue

            findings = [_finding(row) for row in rows]
            text = "\n".join(f"{f.title}\n{f.description or ''}" for f in findings)
            categories = infer_categories(f"{meta.get('protocol') or ''}\n{text}")
            date = (
                meta.get("date_published")
                or next((r.get("date_published") for r in rows if r.get("date_published")), None)
                or find_date((meta.get("source_pdf_uri") or "").rsplit("/", 1)[-1])
            )
            date_method = "x23" if date else None  # publisher metadata or PDF filename
            if not date:
                month = YEAR_MONTH_RE.search(report_id)
                if month:
                    date, date_method = f"{month.group(1)}-{month.group(2)}-01", "report-id-month"

            parsed.append(ParsedReport(
                firm=FIRMS.get(folder or "", meta.get("publisher") or rows[0].get("publisher")),
                protocol=meta.get("protocol") or meta.get("project") or report_id,
                findings=findings,
                categories=categories,
                category_method="keyword-v1" if categories else None,
                chains=[meta["platform"]] if meta.get("platform") else [],
                audit_type="private",
                report_date=date,
                date_method=date_method,
                validity="valid",
            ))
        return ParsedDocument(reports=parsed)


def _finding(row: dict) -> ParsedFinding:
    remediation = row.get("remediation") or {}
    recommendation = remediation.get("summary") if isinstance(remediation, dict) else str(remediation)
    description = "\n\n".join(filter(None, [row.get("issue_one_liner"), row.get("description")]))
    artifacts = row.get("affected_artifacts") or []
    body = "\n\n".join(filter(None, [
        description,
        f"Affected: {', '.join(artifacts)}" if artifacts else None,
        f"Functions: {', '.join(row.get('functions') or [])}" if row.get("functions") else None,
        f"Recommendation: {recommendation}" if recommendation else None,
    ]))
    status = row.get("status")
    return ParsedFinding(
        local_id=row.get("finding_id") or row["finding_uid"],
        severity_original=row.get("severity_norm") or "",
        title=row.get("title") or "(untitled)",
        body=body,
        description=description or None,
        recommendation=recommendation,
        status=status if status in {"fixed", "acknowledged", "wont_fix"} else None,
        # Same separator as our own tags, so "access_control" and "access-control" are one tag.
        source_tags=list(dict.fromkeys(
            t.strip().lower().replace("_", "-")
            for t in (row.get("tags") or []) + [row.get("category")]
            if isinstance(t, str) and t.strip() and t != "other"
        )),
    )
