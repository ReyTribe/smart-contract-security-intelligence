from dataclasses import dataclass, field
from typing import Any, Iterable, Protocol

from scsi.knowledge.http import Http
from scsi.knowledge.markdown import ParsedFinding


@dataclass
class DocRef:
    """A source document we can fetch. `version` changes when upstream does."""

    external_id: str
    fetch_url: str
    url: str
    title: str
    version: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class ParsedReport:
    firm: str | None
    protocol: str | None
    findings: list[ParsedFinding]
    categories: list[str] = field(default_factory=list)
    category_method: str | None = None
    chains: list[str] = field(default_factory=list)
    language: str | None = None
    audit_type: str | None = None
    report_date: str | None = None
    date_method: str | None = None
    audited_commit: str | None = None
    scope_repo: str | None = None
    summary: str | None = None
    validity: str | None = None


@dataclass
class ParsedDocument:
    reports: list[ParsedReport] = field(default_factory=list)
    exploits: list[dict[str, Any]] = field(default_factory=list)
    checklist: list[dict[str, Any]] = field(default_factory=list)


class Source(Protocol):
    name: str
    licence: str
    # Bump when this source's parsing changes, to force a re-parse from cache.
    version: str

    def discover(self, http: Http) -> Iterable[DocRef]: ...

    def fetch(self, http: Http, ref: DocRef) -> str | None: ...

    def parse(self, ref: DocRef, content: str) -> ParsedDocument: ...


# Held-out evaluation projects ------------------------------------------------

# Projects under evaluation that have no holdout.json entry (yet): never ingest reports about them.
HELD_OUT_PROJECTS = ("tare", "fence")
_GENERIC_WORDS = {"index", "core", "dex", "v2", "v3", "contest", "order", "book", "trade", "types", "yield"}


def held_out_names() -> list[str]:
    """
    Project names of the contests in knowledge/families/holdout.json (`2025-10-index-fun-order-book-contest`
    -> "index fun order book contest", "index fun"), plus HELD_OUT_PROJECTS. Reports by other firms about
    the same project would leak the answers of an evaluation.
    """
    import json
    import re
    from scsi.knowledge.dossier import HOLDOUT

    names = set(HELD_OUT_PROJECTS)
    documents = json.loads(HOLDOUT.read_text())["documents"] if HOLDOUT.exists() else []
    for document in documents:
        slug = document["repo"].split("/")[-1]
        words = re.sub(r"^\d{4}-\d{2}-", "", slug).replace("-judging", "").replace("-findings", "").split("-")
        names.add(" ".join(words))
        # The first word alone is the project unless it is generic ("index" in index-fun).
        names.add(" ".join(words[:2]) if words[0] in _GENERIC_WORDS else words[0])
    return sorted(names)


def held_out(name: str | None) -> bool:
    """True when a report/project name mentions a held-out project as a whole word."""
    import re

    text = re.sub(r"[^a-z0-9]+", " ", (name or "").lower())
    return any(re.search(rf"\b{re.escape(project)}\b", text) for project in held_out_names())


def held_out_text(text: str) -> bool:
    """True when report text cites a held-out contest repository (e.g. `sherlock-audit/2026-07-tare`)."""
    import json
    from scsi.knowledge.dossier import HOLDOUT

    documents = json.loads(HOLDOUT.read_text())["documents"] if HOLDOUT.exists() else []
    return any(document["repo"].split("/")[-1] in text for document in documents)
