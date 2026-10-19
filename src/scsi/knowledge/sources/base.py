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
