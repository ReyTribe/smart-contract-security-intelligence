"""
DeFiHackLabs (Apache-2.0): real exploits with runnable Foundry PoCs.

Entries look like:

    ### 20261015 KolanHook - <root cause narrative>
    ### Lost: 1.27 ETH ...
    forge test --contracts src/test/2026-10/KolanHook_exp.sol ...
"""

import re

from scsi.knowledge.http import Http, blob_url, raw_url
from scsi.knowledge.sources.base import DocRef, ParsedDocument
from scsi.knowledge.taxonomy import tag_text


REPO = "SunWeb3Sec/DeFiHackLabs"
BRANCH = "main"
ENTRY_RE = re.compile(r"^###\s+(20\d{6})\s+(.+?)\s*$", re.MULTILINE)
LOST_RE = re.compile(r"^#{3,4}\s+Lost:\s*(.+?)\s*$", re.MULTILINE)
POC_RE = re.compile(r"--contracts\s+\.?/?(\S+?\.sol)")
# Older entries (the past/<year> pages) give `--match-contract X` plus a relative link:
# [X_exp.sol](../../src/test/2024-10/X_exp.sol)
POC_LINK_RE = re.compile(r"\]\((?:\.{0,2}/)*(src/test/\S+?\.sol)\)")
LINK_RE = re.compile(r"https?://\S+")


class DeFiHackLabsSource:
    name = "defihacklabs"
    licence = "Apache-2.0"
    version = "1"

    def discover(self, http: Http):
        paths = ["README.md"] + [f"past/{year}/README.md" for year in range(2017, 2031)]
        tree = {item["path"]: item.get("sha") for item in http.github_tree(REPO, BRANCH)}
        for path in paths:
            if path in tree:
                yield DocRef(
                    external_id=path,
                    fetch_url=raw_url(REPO, BRANCH, path),
                    url=blob_url(REPO, BRANCH, path),
                    title=path,
                    version=tree[path],
                )

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        return http.text(ref.fetch_url)

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        matches = list(ENTRY_RE.finditer(content))
        exploits = []
        seen: set[str] = set()

        for index, match in enumerate(matches):
            end = matches[index + 1].start() if index + 1 < len(matches) else len(content)
            block = content[match.start(): end].strip()
            date, heading = match.groups()
            name, _, root_cause = heading.partition(" - ")
            lost = LOST_RE.search(block)
            poc = POC_RE.search(block) or POC_LINK_RE.search(block)
            poc_path = poc.group(1) if poc else None
            # Some 2022 entries write `./../src/test/...`; keep the repo-relative part.
            if poc_path and "src/test/" in poc_path:
                poc_path = poc_path[poc_path.index("src/test/"):]

            # Two entries can share a date and name (SKP Token 2026-05-26, SetProtocol 2026-10-06);
            # the later one keeps its own uid by adding its PoC file stem, so it is not overwritten.
            uid = f"defihacklabs:{date}:{name.strip()}"
            if uid in seen:
                stem = poc_path.rsplit("/", 1)[-1].removesuffix(".sol") if poc_path else str(index)
                uid = f"{uid}:{stem}"
            seen.add(uid)

            exploits.append({
                "uid": uid,
                "incident_date": f"{date[:4]}-{date[4:6]}-{date[6:]}",
                "name": name.strip(),
                "root_cause": root_cause.strip() or None,
                "loss": lost.group(1) if lost else None,
                "poc_path": poc_path,
                "poc_url": blob_url(REPO, BRANCH, poc_path) if poc_path else None,
                "body": block,
                "tags": tag_text(root_cause, block),
            })

        return ParsedDocument(exploits=exploits)
