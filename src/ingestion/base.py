from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Protocol


@dataclass(frozen=True)
class SourceItem:
    source: str
    external_id: str
    title: str
    url: str
    content: str | None = None
    discovered_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )


class SourceAdapter(Protocol):
    name: str

    def discover(self) -> Iterable[SourceItem]:
        ...

    def fetch(self, item: SourceItem) -> SourceItem:
        ...
