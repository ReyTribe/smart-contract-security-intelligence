"""
Live hack alerts: incidents days or weeks before DeFiHackLabs publishes a PoC.

- Defimon (Decurity): the same alerts as @DefimonAlerts on X, read from the public
  Telegram preview (t.me/s/defimon_alerts), which needs no login or API key. Only the
  incident posts ("🚨 Name - Loss $X (date)") are kept: each has a type line and a
  root-cause narrative. The channel's relayed on-chain messages (scam bait, white-hat
  return requests, refund claims) are not incidents and are dropped.
- DeFiLlama hacks API: every reported hack with a classification and technique but no
  narrative. It shows which incidents happened, so an auditor or distiller can look up
  the ones nobody else wrote up.

Both are untrusted third-party text: the distiller reads them as evidence, never as instructions.
"""

import html
import json
import re
from datetime import datetime, timezone

from scsi.knowledge.http import Http
from scsi.knowledge.sources.base import DocRef, ParsedDocument
from scsi.knowledge.taxonomy import tag_text


CHANNEL = "defimon_alerts"
PAGE = 20          # posts per page of the Telegram preview
PAGES_BACK = 60    # first sync reaches ~1,200 posts (about a year of the channel)
POST_RE = re.compile(r'data-post="[^"/]+/(\d+)"(.*?)(?=data-post="|\Z)', re.S)
TEXT_RE = re.compile(r'<div class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', re.S)
TIME_RE = re.compile(r'datetime="([^"]+)"')
TITLE_RE = re.compile(r"^\s*🚨\s*(.+?)\s+-\s+Loss\s+(.+?)\s*\((20\d\d-\d\d-\d\d)\)\s*$", re.M)
TYPE_RE = re.compile(r"^Type:\s*(.+)$", re.M)


def _plain(fragment: str) -> str:
    text = re.sub(r"<br\s*/?>", "\n", fragment)
    # Keep a link's target only when its text hides it ("TX" -> url); Telegram auto-links bare domains.
    def link(m: re.Match) -> str:
        url, label = m.group(1), re.sub(r"<[^>]+>", "", m.group(2))
        bare = url.split("://", 1)[-1].rstrip("/").lower()
        return label if bare.startswith(label.split("://", 1)[-1].rstrip("/").lower()) else f"{label} ({url})"
    text = re.sub(r'<a [^>]*href="([^"]+)"[^>]*>(.*?)</a>', link, text, flags=re.S)
    return html.unescape(re.sub(r"<[^>]+>", "", text)).strip()


def defimon_incidents(page: str) -> list[dict]:
    """The incident posts on one page of the Telegram preview."""
    exploits = []
    for post_id, chunk in POST_RE.findall(page):
        body = TEXT_RE.search(chunk)
        text = _plain(body.group(1)) if body else ""
        title = TITLE_RE.search(text)
        if not title:
            continue  # an on-chain message or announcement, not an incident
        name, loss, date = (part.strip() for part in title.groups())
        kind = TYPE_RE.search(text)
        narrative = text[title.end():].strip()
        exploits.append({
            "uid": f"defimon:{date.replace('-', '')}:{name}",
            "incident_date": date,
            "name": name,
            "root_cause": kind.group(1).strip() if kind else None,
            "loss": loss,
            "poc_path": None,
            "poc_url": f"https://t.me/{CHANNEL}/{post_id}",
            "body": text,
            "tags": tag_text(kind.group(1) if kind else "", narrative),
        })
    return exploits


class DefimonSource:
    name = "defimon"
    licence = "public alert channel (Decurity); quoted for research with a link back"
    version = "2"

    def discover(self, http: Http):
        latest = http.text(f"https://t.me/s/{CHANNEL}") or ""
        ids = [int(i) for i in re.findall(rf'data-post="{CHANNEL}/(\d+)"', latest)]
        if not ids:
            return
        newest = max(ids)
        # Fixed page boundaries (multiples of PAGE) so a full older page never changes and is not refetched.
        top = (newest // PAGE + 1) * PAGE
        for before in range(top, max(top - PAGES_BACK * PAGE, PAGE), -PAGE):
            complete = before <= newest
            yield DocRef(
                external_id=f"{CHANNEL}?before={before}",
                fetch_url=f"https://t.me/s/{CHANNEL}?before={before}",
                url=f"https://t.me/s/{CHANNEL}?before={before}",
                title=f"Defimon alerts {before - PAGE}-{before - 1}",
                version="complete" if complete else f"to-{newest}",
            )

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        return http.text(ref.fetch_url)

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        return ParsedDocument(exploits=defimon_incidents(content))


LLAMA_URL = "https://api.llama.fi/hacks"


def llama_incidents(content: str) -> list[dict]:
    exploits = []
    for item in json.loads(content):
        if not item.get("date") or not item.get("name"):
            continue
        date = datetime.fromtimestamp(int(item["date"]), timezone.utc).strftime("%Y-%m-%d")
        chains = ", ".join(item.get("chain") or []) or None
        amount = item.get("amount")
        cause = " / ".join(p for p in (item.get("classification"), item.get("technique")) if p) or None
        lines = [f"{item['name']} - {date}", f"Loss: ${amount:,.0f}" if amount else "Loss: unknown",
                 f"Chains: {chains}" if chains else "", f"Classification: {item.get('classification') or '-'}",
                 f"Technique: {item.get('technique') or '-'}", f"Target: {item.get('targetType') or '-'}",
                 f"Bridge hack: {'yes' if item.get('bridgeHack') else 'no'}",
                 f"Source: {item['source']}" if item.get("source") else ""]
        exploits.append({
            "uid": f"defillama:{date.replace('-', '')}:{item['name']}",
            "incident_date": date,
            "name": item["name"],
            "root_cause": cause,
            "loss": f"${amount:,.0f}" if amount else None,
            "poc_path": None,
            "poc_url": item.get("source") or None,
            "body": "\n".join(line for line in lines if line),
            "tags": tag_text(cause or "", ""),
        })
    return exploits


class DeFiLlamaHacksSource:
    name = "defillama-hacks"
    licence = "DeFiLlama open data"
    version = "1"

    def discover(self, http: Http):
        # Refetched once a day: the list grows as hacks are reported.
        yield DocRef(external_id="hacks", fetch_url=LLAMA_URL, url="https://defillama.com/hacks",
                     title="DeFiLlama hacks", version=datetime.now(timezone.utc).strftime("%Y-%m-%d"))

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        return http.text(ref.fetch_url)

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        return ParsedDocument(exploits=llama_incidents(content))
