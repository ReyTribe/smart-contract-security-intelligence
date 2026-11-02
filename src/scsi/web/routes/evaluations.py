"""Evaluations: held-out contests (docs/evaluations)."""

import json

from fastapi import APIRouter, HTTPException

from scsi.config import PROJECT_ROOT

router = APIRouter()


# Evaluations (held-out contests, docs/evaluations) -------------------------

EVALUATIONS_DIR = PROJECT_ROOT / "docs" / "evaluations"


def _evaluations() -> list[dict]:
    index = EVALUATIONS_DIR / "index.json"
    return json.loads(index.read_text(encoding="utf-8")) if index.exists() else []


def _section(markdown: str, heading: str) -> str:
    """The README section that starts with `heading`, up to the next `## `."""
    start = markdown.find(heading)
    if start < 0:
        return ""
    end = markdown.find("\n## ", start + len(heading))
    return markdown[start:end if end >= 0 else None].strip()


@router.get("/api/evaluations")
def list_evaluations() -> list[dict]:
    return [{k: v for k, v in item.items() if k not in {"section", "report"}} for item in _evaluations()]


@router.get("/api/evaluations/{slug}")
def get_evaluation(slug: str) -> dict:
    item = next((e for e in _evaluations() if e["slug"] == slug), None)
    if item is None:
        raise HTTPException(404, "evaluation not found")
    readme = (EVALUATIONS_DIR / "README.md").read_text(encoding="utf-8")
    report = EVALUATIONS_DIR / item["report"]
    return {k: v for k, v in item.items() if k not in {"section", "report"}} | {
        "notes_markdown": _section(readme, item["section"]),
        "report_markdown": report.read_text(encoding="utf-8") if report.exists() else "",
    }
