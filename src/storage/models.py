from dataclasses import dataclass

@dataclass(frozen=True)
class SourceItemRecord:
    source: str
    external_id: str
    title: str
    url: str
    content: str | None = None
