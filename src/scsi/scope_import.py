"""
Read a bug-bounty program's scope from what the user gives us: text copied from
the program page, or a JSON/CSV file. Immunefi has no public API and its terms
forbid scraping, so nothing here fetches a page; the user pastes it.

`parse` returns a proposal (assets with their chains, asset types, in-scope
impacts, reward tiers, out-of-scope rules, whether a PoC is required) that the
user reviews before `bounty.apply_scope` saves it into the program. Pasted pages
are messy (tabs, "Copy" buttons, explorer links, a severity on one line and its
reward on the next), so the parser is line-based and forgiving, and says what it
could not place instead of guessing silently.
"""

import csv
import io
import json
import re

from scsi import platforms
from scsi.targets import ingest

ADDRESS_ANY = re.compile(r"0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")
GITHUB_URL = re.compile(r"https://(?:www\.)?github\.com/[\w.-]+/[\w.-]+?(?=\.git\b|[/#?\s)\]\"'>,]|$)")
URL = re.compile(r"https?://[^\s)\]\"'<>]+")
SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_WORD = re.compile(r"\b(critical|high|medium|low|informational|info|insight)\b", re.IGNORECASE)
MONEY = re.compile(r"(?:USD|USDC|USDT|US\$|\$)\s?[\d][\d,. ]*(?:\s?[kKmM]\b)?|[\d][\d,.]*\s?(?:USD|USDC|USDT|DAI)\b")

# Explorer host -> chain (names as in ingest.PUBLIC_RPC). Checked before chain words: a link is exact.
EXPLORERS = {
    "etherscan.io": "mainnet", "optimistic.etherscan.io": "optimism", "arbiscan.io": "arbitrum",
    "basescan.org": "base", "polygonscan.com": "polygon", "bscscan.com": "bsc", "snowtrace.io": "avalanche",
    "snowscan.xyz": "avalanche", "avascan.info": "avalanche", "gnosisscan.io": "gnosis", "celoscan.io": "celo",
    "explorer.celo.org": "celo", "gnosis.blockscout.com": "gnosis", "eth.blockscout.com": "mainnet",
    "optimism.blockscout.com": "optimism", "base.blockscout.com": "base", "arbitrum.blockscout.com": "arbitrum",
}
# routescan.io/address/... has no chain in the host; its query says which (chainid / network path).
ROUTESCAN_CHAIN_IDS = {"1": "mainnet", "43114": "avalanche", "10": "optimism", "42161": "arbitrum", "8453": "base",
                       "137": "polygon", "56": "bsc", "100": "gnosis", "42220": "celo"}
# Chain words in the text around an address, longest first ("arbitrum one" before "arbitrum").
CHAIN_WORDS = [
    ("avalanche", "avalanche"), ("avax", "avalanche"), ("c-chain", "avalanche"), ("snowtrace", "avalanche"),
    ("arbitrum", "arbitrum"), ("optimism", "optimism"), ("op mainnet", "optimism"), ("polygon", "polygon"),
    ("matic", "polygon"), ("bnb", "bsc"), ("bsc", "bsc"), ("binance", "bsc"), ("gnosis", "gnosis"), ("xdai", "gnosis"),
    ("celo", "celo"), ("base", "base"), ("ethereum", "mainnet"), ("mainnet", "mainnet"), ("eth", "mainnet"),
]
ASSET_TYPES = [("smart contract", "Smart Contract"), ("websites and applications", "Websites and Applications"),
               ("website", "Websites and Applications"), ("blockchain/dlt", "Blockchain/DLT"),
               ("blockchain", "Blockchain/DLT"), ("dlt", "Blockchain/DLT")]
# Short lines that start a section of a pasted program page.
SECTION_HEADINGS = [
    ("out_of_scope", re.compile(r"^(out[- ]of[- ]scope|out of scope (&|and) rules|prohibited activities|"
                                r"(general )?exclusions?|not eligible|ineligible|known issues|non-qualifying|"
                                r"these (impacts|issues) are out of scope|the following (activities|impacts) are prohibited)",
                                re.IGNORECASE)),
    ("impacts", re.compile(r"^(impacts? in scope|in[- ]scope impacts?|impacts?|smart contracts? impacts?)\b", re.IGNORECASE)),
    ("rewards", re.compile(r"^(rewards?( by threat level| by severity)?|bounty rewards?|payouts?|reward tiers?)\b", re.IGNORECASE)),
    ("assets", re.compile(r"^(assets?( in scope)?|in[- ]scope assets?|scope|targets?|contracts? in scope|smart contracts? in scope)\b",
                          re.IGNORECASE)),
    ("other", re.compile(r"^(program overview|overview|resources|documentation|kyc|feasibility|responsible publication|"
                         r"proof of concept|poc guidelines|rules|program rules|vault|primacy of)", re.IGNORECASE)),
]
# Page chrome that copies along with the content.
NOISE = re.compile(r"^(copy|copied|view|show more|show less|expand|collapse|added on.*|last updated.*|target|type|"
                   r"asset|impact|severity|reward|level|payout|max(imum)?|min(imum)?|\W*)$", re.IGNORECASE)
POC_YES = re.compile(r"(poc|proof[- ]of[- ]concept)s?\s*(is\s+|are\s+)?(required|mandatory)|"
                     r"(must|need to|required to|should)\s+(include|provide|submit|contain)\s+(a\s+|an\s+)?"
                     r"(runnable\s+|working\s+|coded\s+)?(poc|proof[- ]of[- ]concept)|"
                     r"(requires?|requiring)\s+(a\s+)?(runnable\s+|working\s+|coded\s+)?(poc|proof[- ]of[- ]concept)",
                     re.IGNORECASE)
POC_NO = re.compile(r"(poc|proof[- ]of[- ]concept)s?\s*(is\s+|are\s+)?(not\s+required|optional)", re.IGNORECASE)


def _normalize(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()


KNOWN_IMPACTS = {_normalize(impact): (severity, impact)
                 for severity, impacts in platforms.IMMUNEFI_IMPACTS.items() for impact in impacts}


def match_impact(line: str) -> tuple[str, str] | None:
    """The Immunefi v2.3 impact a pasted line names: exact after normalizing, or the line contains it, or the
    line is a long prefix of it (pages truncate "... other than unclaimed yield")."""
    text = _normalize(line)
    if len(text) < 8:
        return None
    if text in KNOWN_IMPACTS:
        return KNOWN_IMPACTS[text]
    best = None
    for known, value in KNOWN_IMPACTS.items():
        if known in text or (len(text) >= 25 and known.startswith(text)):
            if best is None or len(known) > len(best[0]):
                best = (known, value)
    return best[1] if best else None


def _severity(text: str) -> str | None:
    found = SEVERITY_WORD.search(text)
    if not found:
        return None
    word = found.group(1).lower()
    return "info" if word in {"informational", "insight"} else word


def _chain_from_text(text: str) -> str | None:
    lowered = text.lower()
    for url in URL.findall(text):
        host = re.sub(r"^https?://(www\.)?", "", url.lower()).split("/")[0]
        if host in EXPLORERS:
            return EXPLORERS[host]
        if host.endswith("routescan.io"):
            chain_id = re.search(r"(?:chainid=|/evm/|/network/\w+/evm/)(\d+)", url)
            if chain_id and chain_id.group(1) in ROUTESCAN_CHAIN_IDS:
                return ROUTESCAN_CHAIN_IDS[chain_id.group(1)]
    for word, chain in CHAIN_WORDS:
        if re.search(rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])", lowered):
            return chain
    return None


def _asset_type(text: str) -> str | None:
    lowered = text.lower()
    return next((label for word, label in ASSET_TYPES if word in lowered), None)


def _label(line: str) -> str:
    """What a scope line says about its asset, minus the address, links and chrome."""
    text = re.sub(r"\b(added|updated) on [^\t|]*", " ", line, flags=re.IGNORECASE)
    text = URL.sub(" ", ADDRESS_ANY.sub(" ", text))
    text = re.sub(r"\b(copy|view|smart contract|websites and applications|blockchain/dlt)\b", " ", text,
                  flags=re.IGNORECASE)
    text = re.sub(r"\s+", " ", re.sub(r"[|\t•·]+|^\W+|\W+$", " ", text)).strip(" -–—:,;")
    return text[:120]


def _section(line: str) -> str | None:
    # Headings are short: "Impacts caused by leaked keys" is an out-of-scope rule, not the impacts section.
    if len(line) > 50:
        return None
    return next((name for name, pattern in SECTION_HEADINGS if pattern.match(line.strip(" #*:-"))), None)


def _empty() -> dict:
    return {"name": "", "assets": [], "impacts": [], "rewards": [], "out_of_scope": [], "poc_required": None,
            "primacy": None, "warnings": []}


def parse(text: str, filename: str = "", default_chain: str | None = None) -> dict:
    """A scope proposal from pasted text or a JSON/CSV file's contents. Never saves anything."""
    text = (text or "").replace("\r\n", "\n").replace(" ", " ")
    stripped = text.strip()
    if len(stripped) > 500_000:
        raise ValueError("the pasted scope is longer than 500,000 characters")
    if filename.lower().endswith(".json") or (stripped[:1] in "{[" and _json_or_none(stripped) is not None):
        result = _from_json(_json_or_none(stripped), default_chain)
    elif filename.lower().endswith(".csv") or _looks_like_csv(stripped):
        result = _from_csv(stripped, default_chain)
    else:
        result = _from_text(text, default_chain)
    return _finish(result, default_chain)


def _json_or_none(text: str):
    try:
        return json.loads(text)
    except ValueError:
        return None


def _looks_like_csv(text: str) -> bool:
    header = text.split("\n", 1)[0].lower()
    return ("," in header or "\t" in header) and any(word in header for word in ("address", "asset", "target", "contract"))


def _asset(value: str, chain: str | None, label: str = "", asset_type: str | None = None) -> dict | None:
    value = value.strip()
    if ADDRESS_ANY.fullmatch(value):
        return {"kind": "address", "value": value, "chain": chain, "label": label, "type": asset_type or "Smart Contract"}
    github = GITHUB_URL.match(value)
    if github:
        return {"kind": "github", "value": github.group(0).removesuffix(".git"), "chain": None, "label": label,
                "type": asset_type or "Smart Contract"}
    if URL.fullmatch(value):
        return {"kind": "other", "value": value[:300], "chain": None, "label": label,
                "type": asset_type or "Websites and Applications"}
    return None


def _from_json(data, default_chain: str | None) -> dict:
    result = _empty()
    if isinstance(data, list):
        data = {"assets": data}
    if not isinstance(data, dict):
        result["warnings"].append("the JSON is neither an object nor a list of assets")
        return result
    result["name"] = str(data.get("name") or data.get("program") or "")[:120]
    items = data.get("assets") or data.get("contracts") or data.get("scope") or data.get("targets") or []
    for item in items if isinstance(items, list) else []:
        if isinstance(item, str):
            item = {"address": item}
        if not isinstance(item, dict):
            continue
        value = str(item.get("address") or item.get("value") or item.get("target") or item.get("url") or item.get("asset") or "")
        chain = _chain_name(item.get("chain") or item.get("network")) or _chain_from_text(value)
        found = _asset(value, chain or default_chain,
                       str(item.get("name") or item.get("label") or item.get("description") or "")[:120],
                       item.get("type") or None)
        if found:
            result["assets"].append(found)
        else:
            result["warnings"].append(f"not an address or URL: {value[:80]!r}")
    for entry in data.get("impacts") or []:
        if isinstance(entry, dict):
            impact, severity = str(entry.get("impact") or entry.get("name") or ""), entry.get("severity")
        else:
            impact, severity = str(entry), None
        known = match_impact(impact)
        severity = str(severity or (known[0] if known else "")).lower() or None
        if impact.strip():
            result["impacts"].append({"severity": severity if severity in SEVERITIES else None,
                                      "impact": known[1] if known else impact.strip()[:200], "known": bool(known)})
    rewards = data.get("rewards") or {}
    if isinstance(rewards, dict):
        rewards = [{"severity": k, "reward": v} for k, v in rewards.items()]
    for entry in rewards if isinstance(rewards, list) else []:
        if isinstance(entry, dict) and entry.get("reward"):
            result["rewards"].append({"severity": _severity(str(entry.get("severity") or "")) or str(entry.get("severity") or ""),
                                      "reward": str(entry["reward"])[:120]})
    result["out_of_scope"] = [str(x).strip()[:300] for x in data.get("out_of_scope") or data.get("outOfScope") or [] if str(x).strip()]
    poc = data.get("poc_required", data.get("pocRequired"))
    result["poc_required"] = poc if isinstance(poc, bool) else None
    return result


def _chain_name(value) -> str | None:
    if not value:
        return None
    text = str(value).strip().lower()
    if text in ingest.PUBLIC_RPC:
        return text
    if text in ROUTESCAN_CHAIN_IDS:
        return ROUTESCAN_CHAIN_IDS[text]
    return _chain_from_text(text)


def _from_csv(text: str, default_chain: str | None) -> dict:
    result = _empty()
    dialect = "\t" if "\t" in text.split("\n", 1)[0] else ","
    reader = csv.DictReader(io.StringIO(text), delimiter=dialect)
    columns = {name.lower().strip(): name for name in reader.fieldnames or []}

    def column(row: dict, *names: str) -> str:
        return next((str(row.get(columns[n]) or "").strip() for n in names if n in columns and row.get(columns[n])), "")

    for row in reader:
        value = column(row, "address", "asset", "target", "contract", "url", "value")
        chain = _chain_name(column(row, "chain", "network", "blockchain")) or _chain_from_text(value)
        found = _asset(value, chain or default_chain, column(row, "name", "label", "description", "contract name")[:120],
                       column(row, "type", "asset type") or None)
        if found:
            result["assets"].append(found)
        elif value:
            result["warnings"].append(f"not an address or URL: {value[:80]!r}")
    return result


def _from_text(text: str, default_chain: str | None) -> dict:
    result = _empty()
    lines = [line.strip() for line in text.split("\n")]
    section = "assets"
    severity_context: str | None = None   # the last severity heading seen (impacts and rewards are grouped by it)
    pending_label = ""                    # a name on the line before a bare address
    for i, raw in enumerate(lines):
        line = re.sub(r"\s+", " ", raw).strip()
        if not line:
            continue
        lowered = line.lower()
        if "primacy of impact" in lowered:
            result["primacy"] = "impact"
        elif "primacy of rules" in lowered:
            result["primacy"] = "rules"
        if POC_NO.search(line):
            result["poc_required"] = False
        elif POC_YES.search(line) and result["poc_required"] is None:
            result["poc_required"] = True

        heading = _section(line)
        addresses = ADDRESS_ANY.findall(line)
        urls = [u for u in URL.findall(line) if not ADDRESS_ANY.search(u)]
        if heading and not addresses and not urls:
            section = heading
            severity_context = None
            pending_label = ""
            continue

        # Assets: an address anywhere on the page is scope unless it sits in the out-of-scope section.
        if addresses or (section == "assets" and urls):
            window = " ".join(lines[max(0, i - 2):i + 2])
            chain = _chain_from_text(line) or _chain_from_text(window) or default_chain
            asset_type = _asset_type(line) or _asset_type(lines[i - 1] if i else "")
            label = _label(line) or pending_label
            target_list = "assets" if section != "out_of_scope" else None
            for address in dict.fromkeys(addresses):
                if target_list:
                    result["assets"].append({"kind": "address", "value": address, "chain": chain, "label": label,
                                             "type": asset_type or "Smart Contract"})
            for url in urls:
                if section == "out_of_scope" or (addresses and not GITHUB_URL.match(url)):
                    continue  # explorer links next to an address are not separate assets
                found = _asset(url, None, label, asset_type)
                if found:
                    result["assets"].append(found)
            if section == "out_of_scope" and addresses:
                result["out_of_scope"].append(line[:300])
            pending_label = ""
            continue

        known = match_impact(line)
        line_severity = _severity(line) if len(line) <= 40 or MONEY.search(line) else None
        money = MONEY.findall(line)
        if known and section != "out_of_scope":
            result["impacts"].append({"severity": known[0], "impact": known[1], "known": True})
            continue
        if money and (line_severity or severity_context) and section != "out_of_scope":
            result["rewards"].append({"severity": line_severity or severity_context, "reward": _reward_text(line)})
            continue
        if line_severity and len(line) <= 40:
            severity_context = line_severity
            continue
        if section == "out_of_scope":
            rule = re.sub(r"^[-*•\d.)\s]+", "", line).strip()
            if len(rule) >= 12 and not NOISE.match(rule):
                result["out_of_scope"].append(rule[:300])
            continue
        if section == "impacts" and severity_context and 12 <= len(line) <= 200 and not NOISE.match(line):
            result["impacts"].append({"severity": severity_context, "impact": line, "known": False})
            continue
        if section == "assets" and not NOISE.match(line) and len(line) <= 120:
            # A name on its own line labels the address below it; a bare chain or type line does not.
            if not (_chain_from_text(line) and len(line) <= 20) and _asset_type(line) is None:
                pending_label = _label(line)
    return result


def _reward_text(line: str) -> str:
    text = re.sub(r"\b(critical|high|medium|low|informational|info|insight)\b[:\s-]*", "", line, count=1, flags=re.IGNORECASE)
    return re.sub(r"\s+", " ", text).strip(" -:|")[:120]


def _finish(result: dict, default_chain: str | None) -> dict:
    """Deduplicate, check chains against the ones we can fork, and flag what needs the user's eye."""
    seen = set()
    assets = []
    for asset in result["assets"]:
        key = (asset["kind"], asset["value"].lower(), asset.get("chain"))
        if key in seen:
            continue
        seen.add(key)
        asset["include"] = asset["kind"] != "other"
        if asset["kind"] == "address" and asset.get("chain") not in ingest.PUBLIC_RPC:
            asset["include"] = False
            asset["problem"] = (f"unsupported chain {asset['chain']!r}" if asset.get("chain") else
                                "chain not found in the text: choose it")
        assets.append(asset)
    result["assets"] = assets
    impacts, seen_impacts = [], set()
    for impact in result["impacts"]:
        if impact["impact"].lower() not in seen_impacts:
            seen_impacts.add(impact["impact"].lower())
            impacts.append(impact)
    result["impacts"] = impacts
    result["out_of_scope"] = list(dict.fromkeys(result["out_of_scope"]))[:50]
    rewards, seen_rewards = [], set()
    for reward in result["rewards"]:
        key = (reward.get("severity"), reward["reward"])
        if key not in seen_rewards:
            seen_rewards.add(key)
            rewards.append(reward)
    result["rewards"] = rewards
    if not assets:
        result["warnings"].append("no contract address, repository or URL found: paste the program's assets section")
    unknown = [i["impact"] for i in impacts if not i.get("known")]
    if unknown:
        result["warnings"].append(f"{len(unknown)} impact line(s) are not on the Immunefi v2.3 list; check them")
    chains = {a["chain"] for a in assets if a["kind"] == "address" and a.get("chain")}
    if len(chains) > 1:
        result["warnings"].append(f"assets on {len(chains)} chains ({', '.join(sorted(chains))}): a scope target forks one "
                                  "chain, so each chain is audited separately")
    result["default_chain"] = default_chain
    return result


def rewards_text(rewards: list[dict]) -> str:
    """Reward tiers as the program's free-text rewards field."""
    return "\n".join(f"{(r.get('severity') or '').capitalize() or 'Reward'}: {r['reward']}" for r in rewards if r.get("reward"))
