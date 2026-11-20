"""
Protocol scan: find live, mid-size protocols that run a bug bounty few hunters see.

Platform listings (Cantina, Sherlock) are where most researchers browse. Many protocols
instead publish their bounty on their own site or GitHub, or on Immunefi/HackenProof/Hats
behind a link only their docs carry. This scan starts from DeFiLlama's live protocols
($1M-$500M TVL, newest and least publicly audited first) and reads only each protocol's
own public pages:

- /.well-known/security.txt and /security.txt (RFC 9116, written for exactly this),
- the homepage, plus at most two of its links that mention a bug bounty or security,
- SECURITY.md in the protocol's GitHub org (.github repo, then its most recently pushed repo).

A page counts as a bounty when it links a program on a bounty platform, or describes a
bug bounty with a reward amount (self-hosted). Platform program pages themselves are
never fetched (Immunefi's terms forbid scraping): the link is kept for you to open.

Results are cached per protocol and rechecked weekly; each run checks a bounded batch,
a few requests per site, so a full pass over ~900 protocols spreads over several runs.
"""

import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin, urlparse

import httpx

from scsi.fileio import write_json
from scsi.targets import ingest

MIN_TVL, MAX_TVL = 1e6, 5e8
NON_EVM_CHAINS = {"Solana", "Sui", "Aptos", "Movement", "Starknet", "TON", "Tron", "Cosmos", "Osmosis", "Neutron",
                  "Injective", "Sei", "Near", "Stellar", "Cardano", "Algorand", "Bitcoin", "Stacks", "Hyperliquid L1",
                  "Ripple", "Tezos", "Eclipse", "Sonic SVM", "Archway", "Terra2", "Kujira", "Radix", "Fuel", "Aleo"}
SKIP_CATEGORIES = {"CEX", "Chain", "Canonical Bridge", "Bridge Aggregator", "Liquid Staking"}
RECHECK = timedelta(days=7)
BATCH = 150
WORKERS = 8
TIMEOUT = 10.0
MAX_BYTES = 600_000

PLATFORM_LINKS = [
    ("immunefi", re.compile(r"https?://(?:www\.)?immunefi\.com/(?:bug-bounty|bounty|boost)/[\w.-]+", re.I)),
    ("hackenproof", re.compile(r"https?://(?:www\.)?hackenproof\.com/(?:programs/)?[\w.-]+/[\w.-]+", re.I)),
    ("cantina", re.compile(r"https?://(?:www\.)?cantina\.xyz/bounties/[\w-]+", re.I)),
    ("hats", re.compile(r"https?://app\.hats\.finance/(?:bug-bounties|vaults)/[\w./-]+", re.I)),
    ("sherlock", re.compile(r"https?://audits\.sherlock\.xyz/bug-bounties/\d+", re.I)),
]
BOUNTY_WORDS = re.compile(r"bug[\s-]?bount(?:y|ies)|bounty program|responsible disclosure reward", re.I)
AMOUNT = re.compile(r"(?:\$|usd[ct]?\s?|usdc\s?)\s?(\d[\d,]*(?:\.\d+)?)\s?(k|m|million|thousand)?\b", re.I)
REWARD_WORDS = re.compile(r"up to|reward|maximum|max\.?|paid|payout|critical|high|bounty of|earn", re.I)
LINK = re.compile(r"""href=["']([^"'#]+)["']""", re.I)
LINK_HINT = re.compile(r"bug[-_]?bount|bounty|/security|security\.md|responsible[-_]disclosure", re.I)


def root():
    return ingest.SCSI_HOME / "discover"


def _client() -> httpx.Client:
    return httpx.Client(timeout=TIMEOUT, follow_redirects=True, headers={"User-Agent": "scsi-protocol-scan"})


def _get(client: httpx.Client, url: str) -> str | None:
    try:
        with client.stream("GET", url) as response:
            if response.status_code != 200 or "text" not in response.headers.get("content-type", "text"):
                return None
            body = b""
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > MAX_BYTES:
                    break
            return body.decode(response.encoding or "utf-8", errors="replace")
    except (httpx.HTTPError, UnicodeError, ValueError):
        return None


def _amount(text: str) -> float:
    """Largest reward stated right after the words "bug bounty" (self-hosted programs). The amount must follow
    reward wording ("up to", "reward", "maximum", "paid", "critical") within a short span, so TVL, volume and
    raise figures elsewhere on a homepage are not mistaken for a bounty."""
    best = 0.0
    for match in BOUNTY_WORDS.finditer(text):
        window = text[match.start(): match.end() + 700]
        for found in AMOUNT.finditer(window):
            lead = window[max(0, found.start() - 60): found.start()].lower()
            if not REWARD_WORDS.search(lead):
                continue
            number, unit = found.groups()
            value = float(number.replace(",", "")) * {"k": 1e3, "thousand": 1e3, "m": 1e6, "million": 1e6}.get((unit or "").lower(), 1)
            if 100 <= value <= 2e7:
                best = max(best, value)
    return best


def _plain(html: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<(script|style)[^>]*>.*?</\1>|<[^>]+>", " ", html, flags=re.S | re.I))


def examine(pages: dict[str, str]) -> dict | None:
    """Pages fetched for one protocol -> the bounty found, or None."""
    for platform, pattern in PLATFORM_LINKS:
        for url, html in pages.items():
            found = pattern.search(html)
            if found:
                return {"platform": platform, "url": found.group(0).rstrip(".,)"), "found_on": url, "max_reward": 0.0}
    for url, html in pages.items():
        text = _plain(html) if "<" in html[:2000] else html
        if BOUNTY_WORDS.search(text):
            amount = _amount(text)
            if amount:
                return {"platform": "self-hosted", "url": url, "found_on": url, "max_reward": amount}
    return None


def _site(url: str) -> str | None:
    parsed = urlparse(url if "://" in (url or "") else f"https://{url}")
    return f"https://{parsed.netloc}" if parsed.netloc and "." in parsed.netloc else None


def scan_protocol(protocol: dict, client: httpx.Client, gh_headers: dict) -> dict:
    pages: dict[str, str] = {}
    site = _site(protocol.get("url") or "")
    if site:
        for path in ("/.well-known/security.txt", "/security.txt"):
            text = _get(client, site + path)
            if text and ("Contact:" in text or "Policy:" in text):
                pages[site + path] = text
                break
        home = _get(client, site)
        if home:
            pages[site] = home
            links = [urljoin(site, href) for href in LINK.findall(home) if LINK_HINT.search(href)]
            for link in list(dict.fromkeys(links))[:2]:
                page = _get(client, link)
                if page:
                    pages[link] = page
    for org in (protocol.get("github") or [])[:2]:
        for repo in (".github", _latest_repo(client, org, gh_headers)):
            if not repo:
                continue
            for branch in ("main", "master"):
                text = _get(client, f"https://raw.githubusercontent.com/{org}/{repo}/{branch}/SECURITY.md")
                if text:
                    pages[f"https://github.com/{org}/{repo}/blob/{branch}/SECURITY.md"] = text
                    break
    found = examine(pages)
    contact = next((u for u in pages if u.endswith("security.txt")), None)
    return {"checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "bounty": found,
            "security_contact": contact, "pages": len(pages)}


def _latest_repo(client: httpx.Client, org: str, headers: dict) -> str | None:
    try:
        response = client.get(f"https://api.github.com/orgs/{org}/repos", params={"sort": "pushed", "per_page": 1},
                              headers=headers)
        if response.status_code != 200:
            response = client.get(f"https://api.github.com/users/{org}/repos",
                                  params={"sort": "pushed", "per_page": 1}, headers=headers)
        data = response.json() if response.status_code == 200 else []
        return data[0]["name"] if data else None
    except (httpx.HTTPError, ValueError, KeyError, IndexError):
        return None


def candidates(protocols: list[dict]) -> list[dict]:
    """Live mid-size protocols, newest and least publicly audited first."""
    live = [p for p in protocols if not p.get("deadUrl") and not p.get("rugged") and p.get("category") not in SKIP_CATEGORIES
            and MIN_TVL <= float(p.get("tvl") or 0) < MAX_TVL and (p.get("url") or p.get("github"))]
    return sorted(live, key=lambda p: (len(p.get("audit_links") or []) > 1, -(p.get("listedAt") or 0)))


def cached() -> dict:
    try:
        return json.loads((root() / "protocol-scan.json").read_text())
    except (OSError, ValueError):
        return {}


def run_scan(protocols: list[dict], limit: int = BATCH, scan=scan_protocol) -> dict:
    """Check up to `limit` candidates not checked in the last week. Returns the whole cache {slug: result}."""
    results = cached()
    now = datetime.now(timezone.utc)
    due = [p for p in candidates(protocols)
           if p.get("slug") and (p["slug"] not in results
                                 or now - datetime.fromisoformat(results[p["slug"]]["checked_at"]) > RECHECK)][:limit]
    from scsi.knowledge.http import github_token

    token = github_token()
    gh_headers = {"Authorization": f"Bearer {token}"} if token else {}
    with _client() as client, ThreadPoolExecutor(WORKERS) as pool:
        for protocol, result in zip(due, pool.map(lambda p: scan(p, client, gh_headers), due)):
            results[protocol["slug"]] = {**result, "name": protocol["name"]}
    if due:
        write_json(root() / "protocol-scan.json", results)
    return results


def opportunities(protocols: list[dict], results: dict) -> list[dict]:
    """Scan hits as Discover opportunity fields (scored later with the platform listings)."""
    by_slug = {p.get("slug"): p for p in protocols}
    out = []
    for slug, result in results.items():
        bounty, protocol = result.get("bounty"), by_slug.get(slug)
        if not bounty or not protocol:
            continue
        orgs = protocol.get("github") or []
        out.append({
            "id": f"scan:{slug}", "platform": bounty["platform"], "name": protocol["name"],
            "company": protocol["name"], "url": bounty["url"], "found_on": bounty["found_on"],
            "max_reward": bounty.get("max_reward") or 0.0, "website": protocol.get("url") or "",
            "github_org": orgs[0] if orgs else "", "category": protocol.get("category") or "",
            "listed_at": protocol.get("listedAt"),
            # Every chain it runs on is non-EVM (Sui, Solana, ...): the knowledge bank is thin there.
            "non_evm": bool(protocol.get("chains")) and set(protocol["chains"]) <= NON_EVM_CHAINS,
        })
    return out
