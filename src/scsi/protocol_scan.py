"""
Protocol scan: find live protocols and chains that run a bug bounty few hunters see.

Platform listings (Cantina, Sherlock) are where most researchers browse. Many protocols
instead publish their bounty on their own site or GitHub, or on Immunefi/HackenProof/Hats
behind a link only their docs carry. This scan starts from DeFiLlama's live protocols and
chains (TVL >= $250K; perps, vaults and chains first, then the least publicly audited and
newest) and reads only each protocol's own public pages:

- /.well-known/security.txt and /security.txt (RFC 9116, written for exactly this),
- the homepage and its docs site (docs.<domain>), plus links on them that mention a bug
  bounty or security, and the conventional /security and /bug-bounty paths,
- SECURITY.md in the protocol's GitHub org (.github repo, then its three most recently pushed repos).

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

MIN_TVL = 250_000
SCAN_VERSION = 2   # bump when the pages checked change, so cached protocols are rechecked
# Perps, vaults and chains (chain-halt bounties) are scanned first.
FOCUS = {"Derivatives", "Perps", "Options", "Yield", "Yield Aggregator", "Risk Curators", "Onchain Capital Allocator",
         "Leveraged Farming", "Basis Trading", "Chain", "Liquid Restaking", "Restaking"}
NON_EVM_CHAINS = {"Solana", "Sui", "Aptos", "Movement", "Starknet", "TON", "Tron", "Cosmos", "Osmosis", "Neutron",
                  "Injective", "Sei", "Near", "Stellar", "Cardano", "Algorand", "Bitcoin", "Stacks", "Hyperliquid L1",
                  "Ripple", "Tezos", "Eclipse", "Sonic SVM", "Archway", "Terra2", "Kujira", "Radix", "Fuel", "Aleo"}
SKIP_CATEGORIES = {"CEX"}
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
    ("remedy", re.compile(r"https?://(?:www\.)?r\.xyz/bug-bounty/programs/[\w.-]+", re.I)),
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
        host = urlparse(site).netloc.split(":")[0]
        apex = ".".join(host.split(".")[-2:])
        docs = f"https://docs.{apex}"
        links: list[str] = []
        for base in dict.fromkeys([site, docs]):
            page = _get(client, base)
            if not page:
                continue
            pages[base] = page
            links += [urljoin(base, href) for href in LINK.findall(page) if LINK_HINT.search(href)]
        if not links:  # nothing linked: try the conventional paths once
            links = [f"{docs}/security", f"{site}/bug-bounty", f"{site}/security"]
        for link in list(dict.fromkeys(links))[:3]:
            if link not in pages:
                page = _get(client, link)
                if page:
                    pages[link] = page
    for org in (protocol.get("github") or [])[:2]:
        for repo in (".github", *_latest_repos(client, org, gh_headers)):
            if not repo:
                continue
            for branch in ("main", "master"):
                text = _get(client, f"https://raw.githubusercontent.com/{org}/{repo}/{branch}/SECURITY.md")
                if text:
                    pages[f"https://github.com/{org}/{repo}/blob/{branch}/SECURITY.md"] = text
                    break
    found = examine(pages)
    contact = next((u for u in pages if u.endswith("security.txt")), None)
    return {"checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "version": SCAN_VERSION, "bounty": found,
            "security_contact": contact, "pages": len(pages)}


def _latest_repos(client: httpx.Client, org: str, headers: dict, count: int = 3) -> list[str]:
    try:
        response = client.get(f"https://api.github.com/orgs/{org}/repos", params={"sort": "pushed", "per_page": count},
                              headers=headers)
        if response.status_code != 200:
            response = client.get(f"https://api.github.com/users/{org}/repos",
                                  params={"sort": "pushed", "per_page": count}, headers=headers)
        data = response.json() if response.status_code == 200 else []
        return [repo["name"] for repo in data if not repo.get("fork")][:count]
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        return []


def candidates(protocols: list[dict]) -> list[dict]:
    """Live protocols with TVL: perps, vaults and chains first, then least publicly audited, then newest."""
    live = [p for p in protocols if not p.get("deadUrl") and not p.get("rugged") and p.get("category") not in SKIP_CATEGORIES
            and float(p.get("tvl") or 0) >= MIN_TVL and (p.get("url") or p.get("github"))]
    return sorted(live, key=lambda p: (p.get("category") not in FOCUS, len(p.get("audit_links") or []) > 1,
                                       -(p.get("listedAt") or 0)))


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
                                 or results[p["slug"]].get("version", 1) < SCAN_VERSION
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


# Finding a program's contracts ------------------------------------------------

SCOPE_LINK = re.compile(r"contract|address|deploy|deployment|smart-contracts|audits?$", re.I)
MAX_AUTO_ADDRESSES = 25
CODE_LANGUAGES = {"Solidity", "Vyper", "Rust", "Move", "Go", "Cairo"}
GITHUB_REPO = re.compile(r"https://github\.com/(?!orgs/|sponsors/|features/|about|pricing|login)[\w.-]+/[\w.-]+(?=[\"'/#?\s<]|$)")
PLATFORM_HOSTS = ("immunefi.com", "hackenproof.com", "cantina.xyz", "hats.finance", "sherlock.xyz", "r.xyz")


def _lines(html: str) -> str:
    """HTML as text lines a scope parser can read: each link becomes "label url" so explorer links keep their chain."""
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", html, flags=re.S | re.I)
    text = re.sub(r"""<a\b[^>]*href=["']([^"']+)["'][^>]*>(.*?)</a>""", lambda m: f" {re.sub('<[^>]+>', ' ', m.group(2))} {m.group(1)} ",
                  text, flags=re.S | re.I)
    text = re.sub(r"<(br|/p|/div|/li|/tr|/h\d|/td)[^>]*>", "\n", text, flags=re.I)
    return "\n".join(re.sub(r"\s+", " ", line).strip() for line in re.sub(r"<[^>]+>", " ", text).split("\n") if line.strip())


def find_scope(website: str, github_orgs: list[str], found_on: str = "", client: httpx.Client | None = None,
               gh_headers: dict | None = None, max_pages: int = 6) -> dict:
    """
    Candidate in-scope assets from the protocol's own pages: deployed-contract/address pages on its site and docs
    (and the page where the bounty was found), plus its most recently pushed code repos. Platform program pages
    are never fetched. Returns {"assets": [...], "sources": [...]}; every asset still needs checking against the
    program's official scope.
    """
    from scsi import scope_import

    own = client is None
    client = client or _client()
    try:
        pages: dict[str, str] = {}
        site = _site(website or "")
        seeds = [u for u in (found_on, site, f"https://docs.{'.'.join(urlparse(site).netloc.split('.')[-2:])}" if site else "")
                 if u and not any(h in u for h in PLATFORM_HOSTS)]
        links: list[str] = []
        for seed in dict.fromkeys(seeds):
            html = _get(client, seed)
            if html:
                pages[seed] = html
                links += [urljoin(seed, href) for href in LINK.findall(html)
                          if SCOPE_LINK.search(urlparse(urljoin(seed, href)).path or "")
                          and urlparse(urljoin(seed, href)).netloc.endswith(".".join(urlparse(seed).netloc.split(".")[-2:]))]
        def scope_links(base: str, html: str) -> list[str]:
            apex = ".".join(urlparse(base).netloc.split(".")[-2:])
            return [u for u in (urljoin(base, href) for href in LINK.findall(html))
                    if SCOPE_LINK.search(urlparse(u).path or "") and urlparse(u).netloc.endswith(apex)]

        def priority(url: str) -> int:  # address/deployment pages first; they hold the scope
            path = urlparse(url).path.lower()
            return 0 if re.search(r"address|deploy", path) else 1 if "contract" in path else 2

        for _hop in range(2):  # "contracts overview" -> "contract addresses" is usually one page deeper
            todo = sorted((u for u in dict.fromkeys(links) if u not in pages), key=priority)
            for link in todo[:max_pages]:
                html = _get(client, link)
                if html:
                    pages[link] = html
                    links += scope_links(link, html)
        assets, sources = [], []
        for url, html in pages.items():
            found = [a for a in scope_import.parse(_lines(html))["assets"] if a["kind"] == "address"]
            # Repo links straight from the page's hrefs (the paste parser skips them on pages that list addresses).
            found += [{"kind": "github", "value": repo.rstrip("/."), "chain": None, "label": "linked repo"}
                      for repo in dict.fromkeys(GITHUB_REPO.findall(html))]
            if found:
                sources.append(url)
            assets += [{**a, "label": (a.get("label") or "")[:60], "found_on": url} for a in found]
        for org in (github_orgs or [])[:2]:
            for repo in _code_repos(client, org, gh_headers or {}):
                assets.append({"kind": "github", "value": f"https://github.com/{org}/{repo}", "chain": None,
                               "label": "recently pushed repo", "found_on": f"https://github.com/{org}"})
        unique, seen = [], set()
        for a in assets:
            key = (a["kind"], a["value"].lower(), a.get("chain"))
            if key not in seen and not (a["kind"] == "github" and any(x in a["value"] for x in ("/blob/", "/tree/"))):
                seen.add(key)
                unique.append(a)
        # Docs often list every deployment (hundreds); the first ones listed are usually the core system contracts.
        addresses = [a for a in unique if a["kind"] == "address"]
        repos = [a for a in unique if a["kind"] == "github"]
        return {"assets": repos[:10] + addresses[:MAX_AUTO_ADDRESSES], "sources": sources,
                "more_addresses": max(0, len(addresses) - MAX_AUTO_ADDRESSES)}
    finally:
        if own:
            client.close()


def _code_repos(client: httpx.Client, org: str, headers: dict, count: int = 3) -> list[str]:
    try:
        response = client.get(f"https://api.github.com/orgs/{org}/repos", params={"sort": "pushed", "per_page": 20},
                              headers=headers)
        if response.status_code != 200:
            response = client.get(f"https://api.github.com/users/{org}/repos", params={"sort": "pushed", "per_page": 20},
                                  headers=headers)
        repos = response.json() if response.status_code == 200 else []
        return [r["name"] for r in repos if not r.get("fork") and not r.get("archived")
                and r.get("language") in CODE_LANGUAGES][:count]
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        return []
