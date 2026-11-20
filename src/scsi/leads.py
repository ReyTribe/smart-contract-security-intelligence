"""
Leads: protocols with funds at risk and NO bug bounty anywhere.

Nothing promises a payout for these, so they are not bounty targets. They are worth
knowing for three reasons: an unaudited protocol holding real money is a sales lead for
a paid audit; watching it on the Monitor catches an attack in progress (attacker
contract deployed, flash-loan probes) early enough to warn the team or SEAL 911; and
BSC forks repeat the bugs behind recent hacks, which sharpens the system. Findings go
privately to the team's security contact, never conditioned on payment.

Two sources:

- Listed protocols (DeFiLlama) whose own pages showed no bounty in the protocol scan,
  with their security contact when one was found.
- The BSC radar, straight from the chain: it reads protocol events (ERC-4626 vault
  deposits/withdrawals, Compound/Aave borrows and supplies, MasterChef farm deposits,
  GMX-style perps positions) over block windows, keeps every contract that emits them,
  then looks up each one's verified source (Etherscan v2, needs ETHERSCAN_API_KEY) and
  the value it holds in major tokens. Each run continues where the last stopped, so the
  registry of active BSC protocols grows over time, including ones no listing knows.
"""

import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

import httpx
from eth_utils import keccak

from scsi.fileio import write_json
from scsi.targets import ingest

# Topic-only eth_getLogs needs an RPC that allows it; 48.club allows 250-block windows.
LOGS_RPC = os.environ.get("SCSI_RPC_BSC_LOGS", "https://rpc-bsc.48.club")
CALL_RPC = os.environ.get("SCSI_RPC_BSC", ingest.PUBLIC_RPC["bsc"])
WINDOW = 250
EVENTS = {
    "Deposit(address,address,uint256,uint256)": "vault",                       # ERC-4626
    "Withdraw(address,address,address,uint256,uint256)": "vault",              # ERC-4626
    "Borrow(address,uint256,uint256,uint256)": "lending",                      # Compound / Venus forks
    "Borrow(address,address,address,uint256,uint8,uint256,uint16)": "lending",  # Aave v3 forks
    "Supply(address,address,address,uint256,uint16)": "lending",               # Aave v3 forks
    "Deposit(address,uint256,uint256)": "farm",                                # MasterChef forks
    "Withdraw(address,uint256,uint256)": "farm",
    "IncreasePosition(bytes32,address,address,address,uint256,uint256,bool,uint256,uint256)": "perps",  # GMX v1 forks
    "DecreasePosition(bytes32,address,address,address,uint256,uint256,bool,uint256,uint256)": "perps",
}
TOPICS = {"0x" + keccak(text=sig).hex(): kind for sig, kind in EVENTS.items()}
# Major BSC assets a protocol's funds sit in (address -> decimals).
TOKENS = {
    "0x55d398326f99059ff775485246999027b3197955": 18,  # USDT
    "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d": 18,  # USDC
    "0xc5f0f7b66764f6ec8c8dff7ba683102295e16409": 18,  # FDUSD
    "0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c": 18,  # WBNB
    "0x7130d2a12b9bcbfae4f2634d864a1ee1ce3ead9c": 18,  # BTCB
    "0x2170ed0880ac9a755fd29b2688956bd959f933f8": 18,  # ETH
}
NATIVE = "0x0000000000000000000000000000000000000000"
SKIP_NAMES = re.compile(r"pair|^pancakev3pool|uniswapv3pool|^erc20|token$|^bep20", re.I)
MIN_LEAD_USD = 100_000


def root():
    return ingest.SCSI_HOME / "discover"


def _state_path():
    return root() / "bsc-radar.json"


def _api_key() -> str | None:
    key = os.environ.get("ETHERSCAN_API_KEY")
    if key:
        return key
    try:  # the scheduled run does not source secrets.env
        for line in (ingest.SCSI_HOME / "secrets.env").read_text().splitlines():
            if line.startswith("ETHERSCAN_API_KEY="):
                return line.split("=", 1)[1].strip().strip("'\"") or None
    except OSError:
        pass
    return None


@dataclass
class RadarContract:
    address: str
    kinds: dict = field(default_factory=dict)   # kind -> events seen
    first_block: int = 0
    last_block: int = 0
    name: str = ""                              # verified contract name ("" = unknown)
    verified: bool | None = None
    proxy_impl: str = ""
    usd: float = 0.0
    checked_at: str = ""


def load_state() -> dict:
    try:
        data = json.loads(_state_path().read_text())
    except (OSError, ValueError):
        return {"next_block": None, "contracts": {}}
    data["contracts"] = {k: RadarContract(**v) for k, v in data.get("contracts", {}).items()}
    return data


def save_state(state: dict) -> None:
    write_json(_state_path(), {**state, "contracts": {k: asdict(v) for k, v in state["contracts"].items()}})


def _rpc(client: httpx.Client, url: str, method: str, params: list):
    for attempt in range(3):
        try:
            data = client.post(url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).json()
        except (httpx.HTTPError, ValueError):
            time.sleep(1 + attempt)
            continue
        if "error" in data:
            if attempt == 2:
                raise RuntimeError(str(data["error"].get("message"))[:160])
            time.sleep(1 + attempt)
            continue
        return data.get("result")
    raise RuntimeError(f"{method} failed")


def scan(blocks: int = 20_000, client: httpx.Client | None = None, state: dict | None = None,
         backfill: bool = False) -> dict:
    """Read protocol events over the next `blocks` blocks (the first run looks back from the head). With
    `backfill`, read the `blocks` before the oldest block scanned so far instead, to reach quieter protocols."""
    own = client is None
    client = client or httpx.Client(timeout=30)
    state = state if state is not None else load_state()
    try:
        head = int(_rpc(client, LOGS_RPC, "eth_blockNumber", []), 16)
        if backfill and state.get("oldest_block"):
            end = state["oldest_block"] - 1
            start = max(0, end - blocks)
        else:
            start = state.get("next_block") or head - blocks
            end = min(head, start + blocks)
        state["oldest_block"] = min(state.get("oldest_block") or start, start)
        topics = list(TOPICS)
        for lo in range(start, end + 1, WINDOW):
            hi = min(lo + WINDOW - 1, end)
            for log in _rpc(client, LOGS_RPC, "eth_getLogs", [{"fromBlock": hex(lo), "toBlock": hex(hi), "topics": [topics]}]) or []:
                address = log["address"].lower()
                kind = TOPICS.get(log["topics"][0])
                if not kind:
                    continue
                number = int(log["blockNumber"], 16)
                contract = state["contracts"].setdefault(address, RadarContract(address, first_block=number))
                contract.kinds[kind] = contract.kinds.get(kind, 0) + 1
                contract.last_block = max(contract.last_block, number)
                contract.first_block = min(contract.first_block or number, number)
            if not backfill:
                state["next_block"] = hi + 1
        if not backfill:
            state["scanned_to"] = end
    finally:
        if own:
            client.close()
    save_state(state)
    return state


def _prices(client: httpx.Client) -> dict[str, float]:
    keys = ",".join(f"bsc:{a}" for a in TOKENS) + ",coingecko:binancecoin"
    try:
        coins = client.get(f"https://coins.llama.fi/prices/current/{keys}").json().get("coins", {})
    except (httpx.HTTPError, ValueError):
        return {}
    prices = {k.split(":", 1)[1].lower(): float(v.get("price") or 0) for k, v in coins.items() if k.startswith("bsc:")}
    prices[NATIVE] = float((coins.get("coingecko:binancecoin") or {}).get("price") or 0)
    return prices


def _value(client: httpx.Client, address: str, prices: dict[str, float]) -> float:
    total = 0.0
    padded = address[2:].rjust(64, "0")
    for token, decimals in TOKENS.items():
        try:
            raw = _rpc(client, CALL_RPC, "eth_call", [{"to": token, "data": "0x70a08231" + padded}, "latest"])
            total += int(raw or "0x0", 16) / 10 ** decimals * prices.get(token, 0)
        except (RuntimeError, ValueError):
            continue
    try:
        total += int(_rpc(client, CALL_RPC, "eth_getBalance", [address, "latest"]) or "0x0", 16) / 1e18 * prices.get(NATIVE, 0)
    except (RuntimeError, ValueError):
        pass
    return round(total, 2)


def classify(limit: int = 200, client: httpx.Client | None = None, state: dict | None = None) -> dict:
    """Name (verified source) and value held for radar contracts not checked yet, most active first."""
    own = client is None
    client = client or httpx.Client(timeout=30)
    state = state if state is not None else load_state()
    key = _api_key()
    try:
        prices = _prices(client)
        todo = sorted((c for c in state["contracts"].values() if not c.checked_at),
                      key=lambda c: -sum(c.kinds.values()))[:limit]
        for contract in todo:
            if key:
                try:
                    data = client.get("https://api.etherscan.io/v2/api", params={
                        "chainid": 56, "module": "contract", "action": "getsourcecode", "address": contract.address,
                        "apikey": key}).json()
                    info = (data.get("result") or [{}])[0] if isinstance(data.get("result"), list) else {}
                    contract.name = info.get("ContractName") or ""
                    contract.verified = bool(info.get("SourceCode"))
                    contract.proxy_impl = (info.get("Implementation") or "").lower() if info.get("Proxy") == "1" else ""
                    time.sleep(0.25)  # stay under the free tier's rate
                except (httpx.HTTPError, ValueError, IndexError):
                    pass
            contract.usd = _value(client, contract.address, prices)
            contract.checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    finally:
        if own:
            client.close()
    save_state(state)
    return state


def radar_leads(state: dict | None = None, min_usd: float = MIN_LEAD_USD) -> list[dict]:
    state = state if state is not None else load_state()
    out = []
    for c in state["contracts"].values():
        if not c.checked_at or c.usd < min_usd or SKIP_NAMES.search(c.name or ""):
            continue
        out.append({
            "id": f"bsc:{c.address}", "source": "chain", "name": c.name or f"Unverified contract {c.address[:10]}…",
            "chain": "bsc", "address": c.address, "kinds": sorted(c.kinds, key=lambda k: -c.kinds[k]),
            "events": sum(c.kinds.values()), "usd": c.usd, "verified": c.verified, "proxy_impl": c.proxy_impl,
            "explorer": f"https://bscscan.com/address/{c.address}",
        })
    return sorted(out, key=lambda x: -x["usd"])


def listed_leads(protocols: list[dict], chain: str | None = None, min_tvl: float = 250_000) -> list[dict]:
    """DeFiLlama protocols the scan checked and found no bounty for."""
    from scsi import protocol_scan

    results = protocol_scan.cached()
    out = []
    for p in protocols:
        result = results.get(p.get("slug") or "")
        if not result or result.get("bounty") or p.get("deadUrl") or p.get("rugged"):
            continue
        tvl = float((p.get("chainTvls") or {}).get(chain, 0) if chain else p.get("tvl") or 0)
        if tvl < min_tvl:
            continue
        out.append({
            "id": f"llama:{p['slug']}", "source": "listed", "name": p["name"], "chain": chain or "", "slug": p["slug"],
            "category": p.get("category") or "", "tvl": tvl, "chains": p.get("chains") or [],
            "audits": len(p.get("audit_links") or []), "website": p.get("url") or "",
            "github": (p.get("github") or [None])[0], "security_contact": result.get("security_contact"),
            "listed_at": p.get("listedAt"),
        })
    return sorted(out, key=lambda x: (x["audits"] > 1, -x["tvl"]))


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def known_programs() -> tuple[set[str], set[str], set[str]]:
    """(addresses, protocol-name keys, website domains) of every program Discover knows (platform listings, the
    imported Immunefi list, scan hits) and every saved program: a lead must match none of them."""
    from scsi import bounty, discover

    addresses, names, domains = set(), set(), set()
    items = list((discover.cached() or {}).get("items") or [])
    items += [asdict(o) for o in discover.imported_immunefi()[0]]
    for item in items:
        for asset in item.get("assets") or []:
            if asset.get("kind") == "address":
                addresses.add(asset["value"].lower())
        for name in [item.get("company"), item.get("name"), *(item.get("defillama") or [])]:
            key = _norm(discover.GENERIC_NAME.sub(" ", name or ""))
            if len(key) >= 4:
                names.add(key)
        if item.get("website"):
            domains.add(discover._domain(item["website"]))
    for program in bounty.list_programs():
        addresses |= {a.value.lower() for a in program.assets if a.kind == "address"}
        names.add(_norm(discover.GENERIC_NAME.sub(" ", program.name)))
    return addresses, names - {""}, domains - {""}


def _has_program(lead: dict, names: set[str], domains: set[str]) -> bool:
    from scsi import discover

    key = _norm(discover.GENERIC_NAME.sub(" ", lead["name"]))
    if lead.get("website") and discover._domain(lead["website"]) in domains:
        return True
    return len(key) >= 4 and any(key.startswith(n) or n.startswith(key) for n in names)


def leads(chain: str = "Binance") -> dict:
    """Both lead sources for a chain (DeFiLlama naming: Binance = BSC), minus anything with a known program."""
    try:
        protocols = json.loads(httpx.get("https://api.llama.fi/protocols", timeout=60).text)
    except (httpx.HTTPError, ValueError):
        protocols = []
    state = load_state()
    addresses, names, domains = known_programs()
    listed = [x for x in listed_leads(protocols, chain) if not _has_program(x, names, domains)]
    radar = [x for x in (radar_leads(state) if chain == "Binance" else [])
             if x["address"] not in addresses and x["proxy_impl"] not in addresses]
    return {"listed": listed, "chain": radar,
            "note": "No bounty found anywhere we look; a team may still run a private or unlisted one. Ask first.",
            "radar": {"scanned_to": state.get("scanned_to"), "contracts": len(state["contracts"]),
                      "classified": sum(1 for c in state["contracts"].values() if c.checked_at)}}


def find_contracts(slug: str) -> dict:
    """Contracts and repos for a listed lead, from the protocol's own pages (same finder as programs)."""
    from scsi import protocol_scan

    protocols = json.loads(httpx.get("https://api.llama.fi/protocols", timeout=60).text)
    p = next((x for x in protocols if x.get("slug") == slug), None)
    if p is None:
        raise KeyError(slug)
    return protocol_scan.find_scope(p.get("url") or "", p.get("github") or [], "")


def add_commands(sub) -> None:
    cmd = sub.add_parser("leads", help="Protocols with funds and no bug bounty (leads), and the BSC on-chain radar")
    cmd.add_argument("--radar", type=int, default=0, metavar="BLOCKS", help="Scan BLOCKS more BSC blocks for protocol events")
    cmd.add_argument("--classify", type=int, default=0, metavar="N", help="Look up name and value for N new radar contracts")
    cmd.add_argument("--backfill", type=int, default=0, metavar="BLOCKS",
                     help="Scan BLOCKS further back in time than the radar has reached (quieter protocols)")
    cmd.add_argument("--top", type=int, default=20)


def run(args) -> int:
    if args.radar:
        state = scan(args.radar)
        print(f"radar: scanned to block {state.get('scanned_to')}, {len(state['contracts'])} protocol contracts seen")
    if args.backfill:
        state = scan(args.backfill, backfill=True)
        print(f"radar backfill: reached block {state.get('oldest_block')}, {len(state['contracts'])} protocol contracts seen")
    if args.classify:
        classify(args.classify)
    data = leads()
    print(f"BSC leads: {len(data['listed'])} listed protocols with no bounty, {len(data['chain'])} from the chain radar "
          f"({data['radar']['contracts']} contracts seen, {data['radar']['classified']} classified)")
    for lead in data["chain"][:args.top]:
        print(f"  chain   ${lead['usd']:>14,.0f}  {lead['name'][:36]:<36} {','.join(lead['kinds'])}  {lead['explorer']}")
    for lead in data["listed"][:args.top]:
        print(f"  listed  ${lead['tvl']:>14,.0f}  {lead['name'][:36]:<36} {lead['category']}  audits {lead['audits']}")
    return 0
