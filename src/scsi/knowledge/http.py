import os
import shutil
import subprocess
import time
from functools import cache
from urllib.parse import quote

import httpx


GITHUB_API = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
RETRY_STATUSES = {429, 500, 502, 503, 504}


@cache
def github_token() -> str | None:
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        return token
    if shutil.which("gh"):
        result = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True)
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    return None


class Http:
    """Small retrying HTTP client. 404 returns None instead of raising."""

    def __init__(self, timeout: float = 60.0, retries: int = 4):
        headers = {"User-Agent": "scsi-knowledge-bank"}
        self.client = httpx.Client(timeout=timeout, headers=headers, follow_redirects=True)
        self.retries = retries

    def close(self) -> None:
        self.client.close()

    def request(self, method: str, url: str, **kwargs) -> httpx.Response | None:
        for attempt in range(self.retries + 1):
            try:
                response = self.client.request(method, url, **kwargs)
            except httpx.TransportError:
                if attempt == self.retries:
                    raise
                time.sleep(2 ** attempt)
                continue

            if response.status_code == 404:
                return None
            if response.status_code in RETRY_STATUSES and attempt < self.retries:
                wait = float(response.headers.get("retry-after") or 2 ** (attempt + 1))
                time.sleep(min(wait, 120))
                continue
            response.raise_for_status()
            return response
        return None

    def text(self, url: str, **kwargs) -> str | None:
        response = self.request("GET", url, **kwargs)
        return response.text if response is not None else None

    # GitHub helpers.

    def _gh_headers(self) -> dict[str, str]:
        headers = {"Accept": "application/vnd.github+json"}
        token = github_token()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def github(self, path: str, params: dict | None = None):
        response = self.request("GET", f"{GITHUB_API}/{path.lstrip('/')}", params=params, headers=self._gh_headers())
        return response.json() if response is not None else None

    def github_paginated(self, path: str, params: dict | None = None) -> list:
        items: list = []
        page = 1
        while True:
            batch = self.github(path, {**(params or {}), "per_page": 100, "page": page})
            if not batch:
                return items
            items.extend(batch)
            if len(batch) < 100:
                return items
            page += 1

    def github_tree(self, repo: str, branch: str) -> list[dict]:
        data = self.github(f"repos/{repo}/git/trees/{branch}", {"recursive": "1"})
        return [item for item in (data or {}).get("tree", []) if item.get("type") == "blob"]

    def raw(self, repo: str, branch: str, path: str) -> str | None:
        return self.text(raw_url(repo, branch, path))


def raw_url(repo: str, branch: str, path: str) -> str:
    return f"{RAW}/{repo}/{branch}/{quote(path)}"


def blob_url(repo: str, branch: str, path: str) -> str:
    return f"https://github.com/{repo}/blob/{branch}/{quote(path)}"
