from collections.abc import Iterable
from ..base import SourceItem

class StubSource:
    """Placeholder adapter. Real source-specific ingestion is added after access method validation."""
    def __init__(self, name: str):
        self.name = name
    def discover(self) -> Iterable[SourceItem]:
        return []
    def fetch(self, item: SourceItem) -> SourceItem:
        return item

def default_sources():
    return [StubSource(x) for x in [
        "solodit", "pashov", "hashlock", "code4rena", "sherlock", "defi_hacklabs"
    ]]
