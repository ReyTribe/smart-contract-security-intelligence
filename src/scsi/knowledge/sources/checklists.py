"""
Cyfrin audit checklist (the "Solodit checklist"): ~370 reviewer questions,
each with remediation advice and links to real Solodit findings.
"""

import json

from scsi.knowledge.http import Http, blob_url, raw_url
from scsi.knowledge.sources.base import DocRef, ParsedDocument


REPO = "Cyfrin/audit-checklist"
BRANCH = "main"
PATH = "checklist.json"


class CyfrinChecklistSource:
    name = "cyfrin-checklist"
    licence = "none-declared"
    version = "1"

    def discover(self, http: Http):
        tree = {item["path"]: item.get("sha") for item in http.github_tree(REPO, BRANCH)}
        yield DocRef(
            external_id=PATH,
            fetch_url=raw_url(REPO, BRANCH, PATH),
            url=blob_url(REPO, BRANCH, PATH),
            title="Cyfrin audit checklist",
            version=tree.get(PATH),
        )

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        return http.text(ref.fetch_url)

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        items: list[dict] = []

        def walk(node, path: list[str]) -> None:
            if isinstance(node, list):
                for child in node:
                    walk(child, path)
                return
            if not isinstance(node, dict):
                return
            if "question" in node and "id" in node:
                items.append({
                    "uid": f"cyfrin-checklist:{node['id']}",
                    "category_path": " / ".join(path),
                    "question": node["question"],
                    "description": node.get("description"),
                    "remediation": node.get("remediation"),
                    "refs": node.get("references") or [],
                    "tags": node.get("tags") or [],
                })
                return
            walk(node.get("data", []), path + [node["category"]] if "category" in node else path)

        walk(json.loads(content), [])
        return ParsedDocument(checklist=items)
