"""
Discover what to audit: live bug bounties and audit contests where a finding is
already promised a payout, ranked for this system.

Hunting unsolicited targets (every new deployment, any protocol with TVL) finds
bugs nobody agreed to pay for; researchers who try it report teams that fix and
go silent. So discovery starts from programs that publish scope and rewards:

- Cantina: the public opportunities list (live bounties and competitions, each with
  its in-scope assets and reward tiers).
- Sherlock: contests that are running or about to start (scope lives on the
  contest page and its GitHub repo; paste it into the program after adopting).
- Immunefi has no public API and its terms forbid scraping, so its programs are
  still added by pasting the scope page (scope_import).

Each opportunity is scored on what makes a target worth the hours: the maximum
reward, whether the code is public, whether the protocol type is one the knowledge
bank is strong in, how new it is (new code, fewer eyes), a running contest's
guaranteed pool, and recent real hacks in the same class (variants of fresh
exploits are where the next one usually is). The score explains itself in
`reasons`. Adopting an opportunity creates a Program from its scope and puts its
deployed contracts on the Monitor watchlist, so an upgrade or redeploy of an
in-scope contract raises an alert that calls for a re-audit.

Listings are the platforms' public JSON (the same data their sites show), fetched
at most every few hours.
"""

import json
import math
import re
import sqlite3
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from scsi import bounty, monitor, scope_import
from scsi.fileio import write_json
from scsi.knowledge.taxonomy import infer_categories, tag_text
from scsi.targets import ingest

CANTINA_URL = "https://cantina.xyz/api/v0/opportunities?limit=200"
SHERLOCK_URL = "https://mainnet-contest.sherlock.xyz/contests?status={status}"
SHERLOCK_STATUSES = ("RUNNING", "CREATED")
MAX_AGE = timedelta(hours=12)
# Protocol types the heuristic cards cover in depth (lending, AMMs, vaults, perps, staking, bridges...).
STRONG_CATEGORIES = {"lending", "dex", "vault-yield", "stablecoin", "staking", "bridge", "derivatives", "governance",
                     "oracle", "launchpad", "prediction-market", "account-abstraction", "rwa"}
NON_EVM_WORDS = re.compile(r"\b(rust|solana|anchor|move|sui|aptos|cosmwasm|cairo|starknet)\b", re.I)
EVM_WORDS = re.compile(r"\bsolidity\b|\.sol\b|\bevm\b|\bfoundry\b|\bhardhat\b|\bvyper\b", re.I)
CHAIN_WORDS = re.compile(r"\b(consensus|validator|node|execution client|p2p|mempool|sequencer)\b", re.I)
CHAIN_GROUP = re.compile(r"blockchain|consensus|node|client|\bbft\b|\bchain\b", re.I)


def _surface(groups: list[str], blob: str) -> tuple[bool, bool]:
    """(non_evm, chain_level): contracts in a non-EVM language; a chain/node client in scope with no contract group."""
    contracts = any(re.search(r"contract", g, re.I) for g in groups)
    non_evm = bool(NON_EVM_WORDS.search(blob)) and not EVM_WORDS.search(blob)
    chain = (any(CHAIN_GROUP.search(g) for g in groups) or len({m.lower() for m in CHAIN_WORDS.findall(blob)}) >= 3)
    return non_evm, chain and not contracts


@dataclass
class Opportunity:
    id: str
    platform: str
    kind: str                      # bounty | contest
    name: str
    company: str
    url: str
    max_reward: float
    currency: str
    starts_at: str | None
    ends_at: str | None
    findings: int | None           # reports already filed (crowding)
    kyc: bool
    submission_fee: str
    rewards: str                   # human-readable tiers
    assets: list[dict] = field(default_factory=list)   # {kind, value, chain, label}
    categories: list[str] = field(default_factory=list)
    non_evm: bool = False
    chain_level: bool = False      # a chain/node client (Go, Rust, C++), not contracts
    score: int = 0
    reasons: list[str] = field(default_factory=list)
    related_hacks: list[str] = field(default_factory=list)
    website: str = ""
    github_org: str = ""
    # From DeFiLlama, when the program matches a listed protocol: funds at risk and how scrutinised it is.
    defillama: list[str] = field(default_factory=list)  # matched protocol names
    tvl: float | None = None
    tvl_change_7d: float | None = None
    audit_reports: int | None = None                     # public audit reports linked on DeFiLlama
    inactive: bool = False                               # listed but dead, rugged or with no TVL
    source: str = "platform"                             # platform listing | scan (found on the protocol's own pages)
    found_on: str = ""                                   # scan: the protocol page that links or states the bounty
    listed_at: float | None = None                       # DeFiLlama listing time (new protocols = new code)


def root() -> Path:
    return ingest.SCSI_HOME / "discover"


def _money(value) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def _iso(value) -> str | None:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="seconds")
    return str(value)


def _assets_from_text(text: str, label: str) -> list[dict]:
    found = []
    chain = scope_import._chain_from_text(text)
    for url in scope_import.GITHUB_URL.findall(text):
        found.append({"kind": "github", "value": url.rstrip("/"), "chain": None, "label": label})
    for address in scope_import.ADDRESS_ANY.findall(text):
        found.append({"kind": "address", "value": address.lower(), "chain": chain, "label": label})
    return found


def cantina(data: dict) -> list[Opportunity]:
    out = []
    for item in data.get("items") or []:
        if item.get("status") not in {"live", "upcoming"}:
            continue
        kind = "contest" if "contest" in (item.get("kind") or "") else "bounty"
        assets, tiers, texts = [], {}, [item.get("name") or "", (item.get("company") or {}).get("name") or ""]
        for group in item.get("assetGroups") or []:
            if group.get("hidden") or group.get("outOfScope"):
                continue
            texts.append(group.get("description") or "")
            for reward in group.get("rewards") or []:
                amount = _money(reward.get("maxReward"))
                if amount > tiers.get(reward.get("severity"), 0):
                    tiers[reward.get("severity")] = amount
            for asset in group.get("assets") or []:
                if asset.get("hidden"):
                    continue
                text = " ".join(str(asset.get(k) or "") for k in ("name", "description", "reference"))
                texts.append(text)
                assets += _assets_from_text(text, str(asset.get("name") or "")[:80])
        seen, unique = set(), []
        for a in assets:
            key = (a["kind"], a["value"].lower(), a["chain"])
            if key not in seen:
                seen.add(key)
                unique.append(a)
        frame = item.get("timeframe") or {}
        blob = "\n".join(texts)
        out.append(Opportunity(
            id=f"cantina:{item['id']}", platform="cantina", kind=kind, name=item.get("name") or "?",
            company=(item.get("company") or {}).get("name") or "", url=item.get("url") or "",
            max_reward=max([_money(item.get("totalRewardPot")), *tiers.values()] or [0]),
            currency=item.get("currencyCode") or "USD", starts_at=_iso(frame.get("start")), ends_at=_iso(frame.get("end")),
            findings=item.get("totalFindings"), kyc=bool(item.get("kycRequired")),
            submission_fee=str(item.get("submissionFee") or ""),
            rewards="; ".join(f"{s}: up to ${v:,.0f}" for s, v in tiers.items() if v) or "",
            assets=unique[:100], categories=infer_categories(blob),
            website=str((item.get("company") or {}).get("website") or ""),
            github_org=str((item.get("company") or {}).get("github") or ""),
        ))
        out[-1].non_evm, out[-1].chain_level = _surface(
            [g.get("name") or "" for g in item.get("assetGroups") or [] if not g.get("outOfScope")], blob)
    return out


def sherlock(items: list[dict]) -> list[Opportunity]:
    out = []
    for item in items:
        if item.get("private"):
            continue
        text = f"{item.get('title') or ''}\n{item.get('short_description') or ''}"
        out.append(Opportunity(
            id=f"sherlock:{item['id']}", platform="sherlock",
            kind="bounty" if "Bounty" in (item.get("type_label") or "") else "contest",
            name=item.get("title") or "?", company=item.get("title") or "",
            url=f"https://audits.sherlock.xyz/contests/{item['id']}",
            max_reward=_money(item.get("rewards") or item.get("prize_pool")), currency=item.get("token") or "USDC",
            starts_at=_iso(item.get("starts_at")), ends_at=_iso(item.get("ends_at")), findings=None, kyc=False,
            submission_fee="", rewards=f"pool ${_money(item.get('prize_pool')):,.0f} {item.get('token') or ''}".strip(),
            categories=infer_categories(text), non_evm=bool(NON_EVM_WORDS.search(text)) and not EVM_WORDS.search(text),
        ))
    return out


LLAMA_PROTOCOLS_URL = "https://api.llama.fi/protocols"


def _domain(url: str) -> str:
    host = re.sub(r"^https?://", "", (url or "").lower()).split("/")[0].split(":")[0]
    parts = [p for p in host.split(".") if p and p != "www"]
    return ".".join(parts[-2:]) if len(parts) >= 2 else ""


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


GENERIC_NAME = re.compile(r"\b(bug bounty|bounty|program|protocol|contracts?|labs?|finance|foundation|competition)\b", re.I)


def match_protocols(opp: Opportunity, protocols: list[dict]) -> list[dict]:
    """DeFiLlama protocols that are this program: same GitHub org, else same website domain, else same name."""
    orgs = {opp.github_org.lower()} - {""}
    for asset in opp.assets:
        if asset["kind"] == "github":
            orgs.add(asset["value"].split("github.com/")[-1].split("/")[0].lower())
    hits = [p for p in protocols if orgs & {g.lower() for g in p.get("github") or []}]
    domain = _domain(opp.website)
    if not hits and domain and domain not in {"github.com", "gitbook.io", "medium.com", "x.com", "twitter.com"}:
        hits = [p for p in protocols if _domain(p.get("url") or "") == domain]
    if not hits:
        key = _norm(GENERIC_NAME.sub(" ", opp.company or opp.name))
        if len(key) >= 4:
            hits = [p for p in protocols if _norm(p.get("name") or "").startswith(key)]
    return hits[:25]


def kb_audit_count(conn: sqlite3.Connection | None, opp: Opportunity) -> int:
    """Public audit reports about this protocol in the knowledge bank (firm reports and contests)."""
    key = _norm(GENERIC_NAME.sub(" ", opp.company or opp.name))
    if conn is None or len(key) < 4:
        return 0
    return conn.execute("SELECT COUNT(*) FROM reports WHERE replace(replace(lower(protocol), '-', ''), ' ', '') LIKE ?",
                        (f"%{key}%",)).fetchone()[0]


def enrich(opp: Opportunity, protocols: list[dict], conn: sqlite3.Connection | None = None) -> Opportunity:
    hits = match_protocols(opp, protocols)
    known = kb_audit_count(conn, opp)
    if known:
        opp.audit_reports = known
    if not hits:
        return opp
    live = [p for p in hits if not p.get("deadUrl") and not p.get("rugged")]
    opp.defillama = [p["name"] for p in hits][:8]
    opp.tvl = sum(float(p.get("tvl") or 0) for p in live)
    weights = [(float(p.get("tvl") or 0), p.get("change_7d")) for p in live if p.get("change_7d") is not None]
    total = sum(w for w, _ in weights)
    opp.tvl_change_7d = round(sum(w * c for w, c in weights) / total, 1) if total else None
    opp.audit_reports = max([len(p.get("audit_links") or []) for p in hits] + [known])
    opp.inactive = not live or opp.tvl < 10_000
    return opp


LLAMA_CATEGORIES = {"Lending": "lending", "Dexs": "dex", "Yield": "vault-yield", "Yield Aggregator": "vault-yield",
                    "Derivatives": "derivatives", "Options": "derivatives", "CDP": "stablecoin", "Stablecoins": "stablecoin",
                    "Algo-Stables": "stablecoin", "Restaking": "staking", "Liquid Restaking": "staking", "Staking Pool": "staking",
                    "Bridge": "bridge", "RWA": "rwa", "RWA Lending": "lending", "Prediction Market": "prediction-market",
                    "Launchpad": "launchpad", "Basis Trading": "derivatives", "Leveraged Farming": "vault-yield"}


def from_scan(hit: dict) -> Opportunity:
    category = LLAMA_CATEGORIES.get(hit["category"])
    return Opportunity(
        id=hit["id"], platform=hit["platform"], kind="bounty", name=hit["name"], company=hit["company"], url=hit["url"],
        max_reward=float(hit["max_reward"] or 0), currency="USD", starts_at=None, ends_at=None, findings=None, kyc=False,
        submission_fee="", rewards=f"up to ${hit['max_reward']:,.0f} (stated on their page)" if hit["max_reward"] else "",
        categories=[category] if category else [], website=hit["website"], github_org=hit["github_org"],
        source="scan", found_on=hit["found_on"], listed_at=hit["listed_at"], non_evm=bool(hit.get("non_evm")))


def recent_hacks(conn: sqlite3.Connection | None, days: int = 60) -> list[tuple[str, set[str]]]:
    """(name, tags) of exploits in the last `days`, from the knowledge bank's live feeds."""
    if conn is None:
        return []
    since = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")
    rows = conn.execute("SELECT name, tags FROM exploits WHERE incident_date >= ? AND uid NOT LIKE 'defillama:%'",
                        (since,)).fetchall()
    return [(name, set(json.loads(tags or "[]"))) for name, tags in rows]


def score(opp: Opportunity, hacks: list[tuple[str, set[str]]], now: datetime | None = None) -> Opportunity:
    now = now or datetime.now(timezone.utc)
    points, reasons = 0.0, []
    if opp.max_reward > 0:
        reward = min(25.0, 5 * math.log10(max(opp.max_reward, 1000) / 1000))
        points += reward
        reasons.append(f"up to ${opp.max_reward:,.0f}")
    code = {a["kind"] for a in opp.assets}
    if "github" in code:
        points += 15
        reasons.append("public code in scope")
    elif "address" in code:
        points += 8
        reasons.append("deployed contracts only (audit from address)")
    elif opp.platform == "sherlock":
        points += 10
        reasons.append("contest repo published at start")
    if opp.chain_level:
        points -= 10
        reasons.append("chain/node client scope: big payouts, but the knowledge bank is thin there")
    elif opp.non_evm:
        points -= 10
        reasons.append("non-EVM contracts: knowledge bank is thin there")
    elif set(opp.categories) & STRONG_CATEGORIES:
        points += 15
        reasons.append(f"strong knowledge: {', '.join(opp.categories)}")
    elif opp.categories:
        points += 5
    started = datetime.fromisoformat(opp.starts_at.replace("Z", "+00:00")) if opp.starts_at else None
    ended = datetime.fromisoformat(opp.ends_at.replace("Z", "+00:00")) if opp.ends_at else None
    if opp.kind == "contest" and (ended is None or ended > now):
        points += 20
        reasons.append("running contest: guaranteed pool, fixed window" if not started or started <= now
                       else "contest starting soon")
    elif started and now - started < timedelta(days=45):
        points += 15
        reasons.append("new program (fewer eyes so far)")
    if opp.tvl is None:
        reasons.append("TVL unknown (not matched on DeFiLlama)")
    elif opp.inactive:
        points -= 10
        reasons.append("no live TVL on DeFiLlama (little at risk, or inactive)")
    else:
        # Funds at risk set the real impact (many programs pay a share of it); mid-size TVL is the sweet spot,
        # blue chips have it but are the most scrutinised.
        tvl = opp.tvl
        points += 12 if 10e6 <= tvl < 1e9 else 8 if 1e6 <= tvl < 10e6 or tvl >= 1e9 else 3
        trend = f", {opp.tvl_change_7d:+.0f}% 7d" if opp.tvl_change_7d is not None else ""
        reasons.append(f"active, TVL {_short(tvl)}{trend}")
    if opp.tvl is not None and opp.tvl >= 1e9:
        points -= 6
        reasons.append("blue chip: the most scrutinised code there is")
    elif opp.audit_reports is not None and not opp.inactive:
        if opp.audit_reports <= 1:
            points += 10
            reasons.append("lightly audited: " + ("no public audit reports (private or none)" if opp.audit_reports == 0
                                                  else "1 public audit report"))
        elif opp.audit_reports >= 4:
            points -= 8
            reasons.append(f"heavily audited ({opp.audit_reports} public reports)")
        else:
            reasons.append(f"{opp.audit_reports} public audit reports")
    if opp.source == "scan":
        points += 10
        reasons.append("bounty found on the protocol's own pages, not a big listing (fewer hunters)"
                       if opp.platform == "self-hosted" else f"{opp.platform} program linked from their own pages")
    if opp.listed_at and now.timestamp() - opp.listed_at < 120 * 86400:
        points += 8
        reasons.append("new protocol (listed on DeFiLlama in the last 4 months)")
    if opp.findings is not None and opp.findings < 25:
        points += 5
        reasons.append(f"only {opp.findings} reports filed")
    if opp.kyc:
        reasons.append("KYC required")
    if opp.submission_fee and _money(opp.submission_fee) > 0:
        reasons.append(f"submission fee ${_money(opp.submission_fee):,.0f}")
    tags = set(tag_text(" ".join(opp.categories), opp.name)) | set(opp.categories)
    related = [name for name, hack_tags in hacks if tags & hack_tags]
    if related:
        points += min(10, 2 * len(related))
        reasons.append(f"{len(related)} recent hacks in this class (e.g. {', '.join(related[:3])})")
    opp.score, opp.reasons, opp.related_hacks = max(0, round(points)), reasons, related[:10]
    return opp


def _short(n: float) -> str:
    return f"${n / 1e9:.1f}B" if n >= 1e9 else f"${n / 1e6:.1f}M" if n >= 1e6 else f"${n / 1e3:.0f}K"


def refresh(http=None, conn: sqlite3.Connection | None = None, scan_limit: int = 0) -> dict:
    from scsi.knowledge.http import Http

    own = http is None
    http = http or Http(timeout=30.0, retries=2)
    errors, opportunities = [], []
    try:
        try:
            opportunities += cantina(json.loads(http.text(CANTINA_URL) or "{}"))
        except ValueError as exc:
            errors.append(f"cantina: {exc}")
        for status in SHERLOCK_STATUSES:
            try:
                opportunities += sherlock(json.loads(http.text(SHERLOCK_URL.format(status=status)) or "{}").get("items") or [])
            except ValueError as exc:
                errors.append(f"sherlock {status}: {exc}")
        try:
            protocols = json.loads(http.text(LLAMA_PROTOCOLS_URL) or "[]")
        except ValueError as exc:
            protocols = []
            errors.append(f"defillama: {exc}")
    finally:
        if own:
            http.close()
    if conn is None:
        from scsi.config import kb_path
        conn = sqlite3.connect(kb_path()) if Path(kb_path()).exists() else None
    from scsi import protocol_scan

    if scan_limit and protocols:
        protocol_scan.run_scan(protocols, scan_limit)
    listed = {o.url.rstrip("/") for o in opportunities}
    opportunities += [from_scan(hit) for hit in protocol_scan.opportunities(protocols, protocol_scan.cached())
                      if hit["url"].rstrip("/") not in listed]
    opportunities = [enrich(o, protocols, conn) for o in opportunities]
    hacks = recent_hacks(conn)
    ranked = sorted((score(o, hacks) for o in opportunities), key=lambda o: o.score, reverse=True)
    result = {"fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "errors": errors, "items": [asdict(o) for o in ranked]}
    if ranked or not (root() / "opportunities.json").exists():
        write_json(root() / "opportunities.json", result)
    return result


def cached() -> dict | None:
    try:
        return json.loads((root() / "opportunities.json").read_text())
    except (OSError, ValueError):
        return None


def listing(max_age: timedelta = MAX_AGE, fetch=refresh) -> dict:
    data = cached()
    if data is None or datetime.now(timezone.utc) - datetime.fromisoformat(data["fetched_at"]) > max_age:
        data = fetch()
    adopted = {p.url: p.id for p in bounty.list_programs()}
    for item in data["items"]:
        item["program_id"] = adopted.get(item["url"])
    return data


def watch_assets(program: bounty.Program, mon: monitor.Monitor | None = None) -> list[str]:
    """Put every deployed in-scope contract on the Monitor watchlist (upgrades, ownership changes, drains)."""
    mon = mon or monitor.Monitor(monitor.MONITOR_ROOT)
    watched = {w.key for w in mon.watchlist()}
    added = []
    for asset in program.assets:
        if asset.kind != "address" or not asset.chain or f"{asset.chain}:{asset.value.lower()}" in watched:
            continue
        try:
            mon.add(asset.chain, asset.value, f"{program.name}: {asset.notes or 'in scope'}"[:80])
            added.append(f"{asset.chain}:{asset.value}")
        except ValueError:
            continue
    return added


def adopt(opportunity_id: str, authorization_note: str, mon: monitor.Monitor | None = None) -> dict:
    """Create a Program from a discovered opportunity (the user confirms they accept its rules) and watch its contracts."""
    data = cached() or {"items": []}
    item = next((o for o in data["items"] if o["id"] == opportunity_id), None)
    if item is None:
        raise KeyError(opportunity_id)
    existing = next((p for p in bounty.list_programs() if p.url == item["url"]), None)
    if existing:
        return {"program_id": existing.id, "created": False, "watched": watch_assets(existing, mon), "skipped": []}
    platform = item["platform"] if item["platform"] in bounty.PLATFORMS else "other"
    program = bounty.create_program({
        "name": item["name"], "platform": platform, "url": item["url"], "authorized": True,
        "authorization_note": authorization_note, "rewards": item["rewards"],
    })
    usable, skipped = [], []
    for asset in item["assets"]:
        if asset["kind"] == "address" and asset["chain"] not in ingest.PUBLIC_RPC:
            skipped.append(f"{asset['value']} (chain not recognised: add it by hand)")
            continue
        usable.append({**asset, "include": True})
    bounty.apply_scope(program, {"assets": usable[:100]})
    program = bounty.load(program.id)
    return {"program_id": program.id, "created": True, "watched": watch_assets(program, mon), "skipped": skipped}


def add_commands(sub) -> None:
    cmd = sub.add_parser("discover", help="Live bug bounties and contests worth auditing, ranked")
    cmd.add_argument("--refresh", action="store_true", help="Fetch the platforms now instead of using the cache")
    cmd.add_argument("--top", type=int, default=20)
    cmd.add_argument("--scan", type=int, default=0, metavar="N",
                     help="Also check N more DeFiLlama protocols' own pages for a bug bounty (with --refresh)")


def run(args) -> int:
    data = refresh(scan_limit=args.scan) if args.refresh else listing()
    for error in data["errors"]:
        print(f"warning: {error}")
    print(f"{len(data['items'])} opportunities (fetched {data['fetched_at']})")
    for item in data["items"][:args.top]:
        print(f"{item['score']:>3}  {item['platform']:<11} {item['kind']:<7} {item['name'][:34]:<34} "
              f"{'; '.join(item['reasons'])[:110]}")
    return 0
