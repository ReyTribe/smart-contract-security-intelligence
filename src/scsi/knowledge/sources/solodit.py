"""
Solodit (Cyfrin) findings API: the largest cross-firm aggregator.

Requires SOLODIT_API_KEY (generate it from your account menu on
solodit.cyfrin.io). Endpoint, fields and the 20 req/min limit come from
third-party clients, not official docs, so this adapter is written
defensively and every page is cached raw before parsing.

UNTESTED against the live API until a key is available.
"""

import json
import os
import time
from collections import defaultdict

from scsi.knowledge.http import Http
from scsi.knowledge.markdown import ParsedFinding
from scsi.knowledge.sources.base import DocRef, ParsedDocument, ParsedReport


ENDPOINT = "https://solodit.cyfrin.io/api/v1/solodit/findings"
PAGE_SIZE = 100
MIN_INTERVAL = 3.2  # 20 requests per 60 seconds


class SoloditSource:
    name = "solodit"
    licence = "solodit-api; content belongs to original firms"
    version = "1"

    def __init__(self):
        self._last_call = 0.0

    def _post(self, http: Http, page: int) -> dict | None:
        key = os.environ.get("SOLODIT_API_KEY")
        if not key:
            raise RuntimeError("SOLODIT_API_KEY is not set; Solodit sync skipped.")
        wait = MIN_INTERVAL - (time.monotonic() - self._last_call)
        if wait > 0:
            time.sleep(wait)
        self._last_call = time.monotonic()
        response = http.request(
            "POST",
            ENDPOINT,
            headers={"X-Cyfrin-API-Key": key, "Content-Type": "application/json"},
            json={
                "page": page,
                "pageSize": PAGE_SIZE,
                # Oldest first, so earlier pages stay stable as new findings land.
                "filters": {"sortField": "Recency", "sortDirection": "Asc"},
            },
        )
        return response.json() if response is not None else None

    def discover(self, http: Http):
        first = self._post(http, 1) or {}
        total_pages = int((first.get("metadata") or {}).get("totalPages") or 0)
        for page in range(1, total_pages + 1):
            # The last pages are still filling up; give them no version so
            # they are re-fetched on every sync.
            stable = page < total_pages - 1
            yield DocRef(
                external_id=f"findings-page-{page:05d}",
                fetch_url=ENDPOINT,
                url=f"https://solodit.cyfrin.io/?p={page}",
                title=f"Solodit findings page {page}",
                version=f"pagesize-{PAGE_SIZE}" if stable else None,
                extra={"page": page},
            )

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        data = self._post(http, ref.extra["page"])
        return json.dumps(data) if data else None

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        grouped: dict[tuple, list[dict]] = defaultdict(list)
        for item in json.loads(content).get("findings", []):
            grouped[(item.get("firm_name"), item.get("protocol_name"))].append(item)

        reports = []
        for (firm, protocol), items in grouped.items():
            findings = [
                ParsedFinding(
                    local_id=item.get("slug") or str(index),
                    severity_original=item.get("impact") or "",
                    title=item.get("title") or "(untitled)",
                    body=item.get("content") or "",
                    url=item.get("source_link") or item.get("github_link"),
                    description=item.get("content"),
                )
                for index, item in enumerate(items)
            ]
            date = next((i.get("report_date") for i in items if isinstance(i.get("report_date"), str)), None)
            category = next((i.get("category") for i in items if i.get("category")), None)
            reports.append(ParsedReport(
                firm=firm,
                protocol=protocol,
                findings=findings,
                categories=[category.lower()] if isinstance(category, str) else [],
                category_method="publisher" if category else None,
                report_date=date[:10] if date else None,
                date_method="solodit" if date else None,
                validity="valid",
            ))
        return ParsedDocument(reports=reports)
