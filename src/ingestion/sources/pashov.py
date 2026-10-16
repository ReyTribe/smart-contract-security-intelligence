from collections.abc import Iterable

import httpx

from ..base import SourceAdapter, SourceItem


class PashovAdapter:
    """
    Ingests public Markdown audit reports from pashov/audits.
    """

    name = "pashov"

    API_URL = "https://api.github.com"
    REPO = "pashov/audits"
    BRANCH = "master"
    REPORT_PREFIX = "team/md/"

    def __init__(self, timeout: float = 30.0):
        self.timeout = timeout

    def discover(self) -> Iterable[SourceItem]:
        url = (
            f"{self.API_URL}/repos/{self.REPO}"
            f"/git/trees/{self.BRANCH}?recursive=1"
        )

        with httpx.Client(timeout=self.timeout) as client:
            response = client.get(url)
            response.raise_for_status()
            data = response.json()

        for item in data.get("tree", []):
            path = item.get("path", "")

            if not path.startswith(self.REPORT_PREFIX):
                continue

            if not path.endswith(".md"):
                continue

            filename = path.removeprefix(self.REPORT_PREFIX)

            yield SourceItem(
                source=self.name,
                external_id=path,
                title=filename.removesuffix(".md"),
                url=(
                    "https://raw.githubusercontent.com/"
                    f"{self.REPO}/{self.BRANCH}/{path}"
                ),
            )

    def fetch(self, item: SourceItem) -> SourceItem:
        with httpx.Client(timeout=self.timeout) as client:
            response = client.get(item.url)
            response.raise_for_status()

        return SourceItem(
            source=item.source,
            external_id=item.external_id,
            title=item.title,
            url=item.url,
            content=response.text,
            discovered_at=item.discovered_at,
        )
