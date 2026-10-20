"""
Funds at risk: what the audited contracts actually hold on-chain.

For a deployed target (fetched by address), `scsi audit impact` reads the
native balance and the balances of the chain's major assets (wrapped native
coin, USD stablecoins, WBTC) for every given address, prices them with
Chainlink feeds (stablecoins at $1) and writes `impact.json`. The report then
shows a "Funds at risk" section and, on every medium-or-higher finding, the
value the audited contracts hold: an upper bound on what a fund-draining bug
can take, not an estimate of what a given finding loses.
"""

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from scsi.monitor import _rpc, rpc_url


# chain -> [(symbol, token address, decimals, price key)]; price key "usd" means $1.
ASSETS = {
    "mainnet": [("WETH", "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", 18, "eth"),
                ("USDC", "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", 6, "usd"),
                ("USDT", "0xdAC17F958D2ee523a2206206994597C13D831ec7", 6, "usd"),
                ("DAI", "0x6B175474E89094C44Da98b954EedeAC495271d0F", 18, "usd"),
                ("WBTC", "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599", 8, "btc")],
    "base": [("WETH", "0x4200000000000000000000000000000000000006", 18, "eth"),
             ("USDC", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 6, "usd")],
    "optimism": [("WETH", "0x4200000000000000000000000000000000000006", 18, "eth"),
                 ("USDC", "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", 6, "usd")],
    "arbitrum": [("WETH", "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1", 18, "eth"),
                 ("USDC", "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", 6, "usd"),
                 ("USDT", "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", 6, "usd")],
}
# Chainlink feeds (8 decimals). ETH-native chains price their native coin as "eth".
FEEDS = {
    "mainnet": {"eth": "0x5f4eC3Df9cbd43714FE2740f5E3616155c5b8419",
                "btc": "0xF4030086522a5bEEa4988F8cA5B36dbC97BeE88c"},
}
NATIVE_PRICE_KEY = {"mainnet": "eth", "base": "eth", "optimism": "eth", "arbitrum": "eth"}
BALANCE_OF = "0x70a08231"
LATEST_ROUND_DATA = "0xfeaf968c"


@dataclass
class Holding:
    address: str
    asset: str
    amount: float
    usd: float | None


@dataclass
class Impact:
    chain: str
    addresses: list[str]
    at: str
    holdings: list[Holding] = field(default_factory=list)
    total_usd: float = 0.0
    unpriced: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _prices(chain: str, call) -> dict[str, float]:
    """USD prices by key. L2s use mainnet's ETH/BTC feeds (same asset, same price)."""
    prices = {"usd": 1.0}
    mainnet = rpc_url("mainnet")
    for key, feed in FEEDS["mainnet"].items():
        try:
            result = call(mainnet, "eth_call", [{"to": feed, "data": LATEST_ROUND_DATA}, "latest"])
            prices[key] = int(result[2 + 64: 2 + 128], 16) / 1e8
        except Exception:
            continue
    return prices


def measure(chain: str, addresses: list[str], call=_rpc) -> Impact:
    impact = Impact(chain=chain, addresses=[a.lower() for a in addresses],
                    at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    url = rpc_url(chain)
    if url is None:
        impact.errors.append(f"no RPC for chain {chain}")
        return impact
    prices = _prices(chain, call)
    for address in impact.addresses:
        word = "0" * 24 + address[2:]
        try:
            native = int(call(url, "eth_getBalance", [address, "latest"]) or "0x0", 16) / 1e18
        except Exception as exc:
            impact.errors.append(f"{address} native balance: {type(exc).__name__}")
            native = 0.0
        key = NATIVE_PRICE_KEY.get(chain)
        if native:
            impact.holdings.append(Holding(address, f"{chain} native", native,
                                           native * prices[key] if key in prices else None))
        for symbol, token, decimals, price_key in ASSETS.get(chain, []):
            try:
                raw = int(call(url, "eth_call", [{"to": token, "data": BALANCE_OF + word}, "latest"]) or "0x0", 16)
            except Exception as exc:
                impact.errors.append(f"{address} {symbol}: {type(exc).__name__}")
                continue
            if raw:
                amount = raw / 10 ** decimals
                impact.holdings.append(Holding(address, symbol, amount,
                                               amount * prices[price_key] if price_key in prices else None))
    impact.total_usd = round(sum(h.usd for h in impact.holdings if h.usd), 2)
    impact.unpriced = sorted({h.asset for h in impact.holdings if h.usd is None})
    return impact


def write(audit_dir: Path, impact: Impact) -> None:
    (audit_dir / "impact.json").write_text(json.dumps(asdict(impact), indent=1))


def load(audit_dir: Path) -> dict | None:
    try:
        return json.loads((audit_dir / "impact.json").read_text())
    except (OSError, json.JSONDecodeError):
        return None


def usd(value: float) -> str:
    return f"${value:,.0f}"


def section(impact: dict | None) -> str:
    """The report's "Funds at risk" section (empty for off-chain targets)."""
    if not impact:
        return ""
    lines = ["", "## Funds at risk", "",
             f"On-chain holdings of the audited contracts on {impact['chain']} at {impact['at']}: "
             f"**{usd(impact['total_usd'])}**" + (f" plus unpriced {', '.join(impact['unpriced'])}"
                                                   if impact.get("unpriced") else "")
             + ". This is the most a fund-draining bug could take today, not a per-finding loss estimate.", "",
             "| Contract | Asset | Amount | USD |", "|---|---|---|---|"]
    for h in impact.get("holdings", []):
        lines.append(f"| `{h['address']}` | {h['asset']} | {h['amount']:,.4f} | "
                     f"{usd(h['usd']) if h['usd'] is not None else '-'} |")
    if not impact.get("holdings"):
        lines.append("| - | none of the tracked assets | 0 | $0 |")
    return "\n".join(lines) + "\n"
