"""
Shared vocabulary for the knowledge bank.

Keyword tagging here is a deliberately simple first pass, recorded with
tag_method='keyword-v1' so a later LLM distillation step can replace it
without losing track of which labels were machine-guessed.
"""

import re


SEVERITIES = ("critical", "high", "medium", "low", "info", "gas")

_SEVERITY_ALIASES = {
    "c": "critical", "crit": "critical", "critical": "critical",
    "h": "high", "high": "high", "3": "high",
    "m": "medium", "med": "medium", "medium": "medium", "2": "medium",
    "l": "low", "low": "low", "qa": "low",
    "i": "info", "info": "info", "informational": "info", "n": "info",
    "nc": "info", "note": "info",
    "g": "gas", "gas": "gas",
}


def normalize_severity(raw: str | None) -> str:
    if not raw:
        return "info"
    key = raw.strip().lower().split()[0].strip("*:-")
    return _SEVERITY_ALIASES.get(key, "info")


# Protocol categories. Each entry: category -> keywords seen in the
# protocol description. Weighted by number of hits.
PROTOCOL_CATEGORIES: dict[str, tuple[str, ...]] = {
    "lending": ("lending", "borrow", "collateral", "liquidat", "loan", "debt", "money market"),
    "dex": ("dex", "amm", "swap", "liquidity pool", "order book", "orderbook", "concentrated liquidity", "uniswap", "limit order"),
    "vault-yield": ("vault", "yield", "erc4626", "strategy", "strategies", "aggregator", "asset management", "auto-compound"),
    "stablecoin": ("stablecoin", "peg", "cdp", "synthetic dollar", "mint and redeem"),
    "staking": ("staking", "restaking", "liquid staking", "validator", "staked"),
    "bridge": ("bridge", "cross-chain", "crosschain", "layerzero", "ccip", "omnichain", "wormhole"),
    "governance": ("governance", "dao", "voting", "proposal", "vote-escrow", "vetoken"),
    "derivatives": ("perpetual", "perps", "derivative", "options protocol", "option vault", "futures", "leverage", "margin trading", "funding rate"),
    "launchpad": ("launchpad", "token sale", "presale", "bonding curve", "fundraising", "ido", "vesting"),
    "nft-gaming": ("nft", "erc721", "erc1155", "game", "gaming", "raffle", "lottery"),
    "account-abstraction": ("account abstraction", "erc4337", "erc-4337", "smart account", "paymaster", "smart wallet", "entrypoint"),
    "oracle": ("oracle", "price feed"),
    "rwa": ("real world asset", "rwa", "tokenized", "treasury bill"),
    "prediction-market": ("prediction market", "betting", "wager"),
    "insurance": ("insurance", "underwrit", "coverage pool"),
    "payments": ("payment", "streaming", "payroll", "escrow", "subscription"),
}


def infer_categories(text: str | None, limit: int = 3) -> list[str]:
    if not text:
        return []
    lowered = text.lower()
    scores = {
        category: sum(lowered.count(keyword) for keyword in keywords)
        for category, keywords in PROTOCOL_CATEGORIES.items()
    }
    top = max(scores.values(), default=0)
    # Keep only categories that are strongly present and close to the
    # leading one; secondary mentions ("uses an oracle") are not a category.
    ranked = sorted(
        (item for item in scores.items() if item[1] >= 3 and item[1] >= top * 0.4),
        key=lambda item: item[1],
        reverse=True,
    )
    return [category for category, _ in ranked[:limit]]


# Root-cause / mechanism tags for findings.
FINDING_TAGS: dict[str, tuple[str, ...]] = {
    "access-control": ("access control", "unauthorized", "anyone can call", "missing access", "lack of access", "onlyowner", "permissionless", "unprotected"),
    "reentrancy": ("reentran", "re-entran", "reenter", "re-enter", "read-only reentrancy"),
    "oracle": ("oracle", "price feed", "chainlink", "pyth", "twap", "stale price", "latestrounddata"),
    "price-manipulation": ("spot price", "price manipulation", "manipulate the price", "flash loan", "flashloan", "manipulat"),
    "rounding-precision": ("rounding", "round down", "round up", "precision loss", "loss of precision", "truncat", "division before multiplication"),
    "decimals": ("decimals", "decimal mismatch"),
    "share-inflation": ("first depositor", "inflation attack", "donation attack", "share price", "pricepershare", "exchange rate manipulation"),
    "slippage": ("slippage", "minamountout", "amountoutmin", "min amount out"),
    "deadline": ("deadline",),
    "front-running": ("front-run", "frontrun", "front run", "sandwich", "mev"),
    "dos": ("denial of service", "dos ", "dos.", "unbounded loop", "out of gas", "grief", "permanently stuck", "block withdrawals"),
    "signature-replay": ("signature", "replay", "ecrecover", "eip-712", "eip712", "permit(", "eip-2612", "erc20permit", "nonce"),
    "upgradeability": ("initializ", "upgradeable", "proxy", "storage collision", "storage gap", "uups", "_disableinitializers"),
    "token-compatibility": ("fee-on-transfer", "fee on transfer", "rebasing", "weird erc20", "usdt", "return value", "safetransfer", "erc777"),
    "accounting": ("accounting", "incorrect calculation", "double count", "not updated", "wrong amount", "miscalculat", "accounted"),
    "liquidation": ("liquidat",),
    "rewards-interest": ("reward", "interest accru", "accrue", "emission"),
    "cross-chain": ("cross-chain", "crosschain", "bridge", "layerzero", "ccip", "chainid", "chain id", "message relay"),
    "governance": ("governance", "voting power", "proposal", "quorum", "delegate"),
    "centralization": ("centraliz", "admin can", "owner can", "malicious owner", "malicious admin", "compromised admin", "rug"),
    "unchecked-call": ("low-level call", "unchecked return", "return value of", ".call{"),
    "erc4626": ("erc4626", "erc-4626", "previewdeposit", "previewredeem", "maxwithdraw", "maxdeposit"),
    "nft-callbacks": ("onerc721received", "safemint", "safetransferfrom", "erc1155"),
    "timestamp-randomness": ("block.timestamp", "randomness", "prevrandao", "vrf", "pseudo-random"),
    "integer-overflow": ("overflow", "underflow", "unsafe cast", "downcast", "safecast"),
    "native-eth": ("msg.value", "native eth", "receive()", "refund"),
    "l2-sequencer": ("sequencer", "l2 ", "arbitrum", "optimism", "base chain"),
    # Node / DLT mechanisms (client advisories, L1 audits).
    "consensus": ("consensus", "fork choice", "fork-choice", "finality", "equivocat", "validator set",
                  "block proposal", "light client", "blocksync", "state sync"),
    "p2p-networking": ("p2p", "libp2p", "devp2p", "discv5", "gossip", "peer-to-peer", "malicious peer"),
    "node-crash": ("nil pointer", "null pointer", "panic", "node crash", "crash the node", "out of memory",
                   "out-of-memory", "index out of range", "stack overflow", "chain halt"),
    "vm-execution": ("precompile", "interpreter", "gas metering", "wasm", "opcode", "jit compil"),
    "rpc-api": ("json-rpc", "rpc endpoint", "grpc", "rpc server", "rpc request", "rpc method"),
}


# Keywords match at the start of a word, so stems like "liquidat" still
# work but "permit" no longer fires on "permitted" inside other words.
_TAG_PATTERNS = {
    tag: re.compile("|".join(rf"(?<![a-z0-9_]){re.escape(k)}" for k in keywords))
    for tag, keywords in FINDING_TAGS.items()
}


def tag_text(*parts: str | None) -> list[str]:
    lowered = " ".join(part for part in parts if part).lower()
    return [tag for tag, pattern in _TAG_PATTERNS.items() if pattern.search(lowered)]


# Code references.
GITHUB_PERMALINK_RE = re.compile(
    r"https://github\.com/[\w.-]+/[\w.-]+/blob/[\w.-]+/[^\s)#\]]+(?:#L\d+(?:-L\d+)?)?"
)
SOLIDITY_FILE_RE = re.compile(r"\b[\w./-]+\.(?:sol|vy|rs|move|cairo)\b")
FUNCTION_RE = re.compile(r"`(?:[\w]+\.)?([a-zA-Z_]\w*)\(\)?[^`]{0,80}`")


def extract_code_refs(text: str) -> list[str]:
    refs = dict.fromkeys(GITHUB_PERMALINK_RE.findall(text))
    for match in SOLIDITY_FILE_RE.findall(text):
        refs.setdefault(match.rsplit("/", 1)[-1], None)
    return list(refs)[:30]


def extract_functions(text: str) -> list[str]:
    names = dict.fromkeys(FUNCTION_RE.findall(text))
    names.pop("require", None)
    names.pop("assert", None)
    return list(names)[:30]


# Platform detection from report text (counts of file extensions, idioms and chain names). ---------

LANGUAGE_RES = [("solidity", re.compile(r"\b[\w/.-]+\.sol\b|\bpragma solidity\b|\bSolidity\b")),
                ("rust", re.compile(r"\b[\w/.-]+\.rs\b|\bfn\s+\w+\s*\(|\bpub fn\b")),
                ("move", re.compile(r"\b[\w/.-]+\.move\b|\bmodule\s+0x")),
                ("cairo", re.compile(r"\b[\w/.-]+\.cairo\b|\bCairo\b")),
                ("go", re.compile(r"\b[\w/.-]+\.go\b|\bfunc\s+\(")),
                ("vyper", re.compile(r"\b[\w/.-]+\.vy\b|\bVyper\b"))]
SOLANA_RE = re.compile(r"\b(?:Solana|anchor_lang|solana_program|Anchor)\b")
CHAIN_RES = [("solana", SOLANA_RE), ("aptos", re.compile(r"\bAptos\b")), ("sui", re.compile(r"\bSui\b")),
             ("starknet", re.compile(r"\bStarknet\b|\bStarkNet\b")), ("cosmos", re.compile(r"\bCosmos SDK\b|\bCosmWasm\b")),
             ("near", re.compile(r"\bNEAR\b")),
             ("stellar", re.compile(r"\bSoroban\b|\bStellar\b", re.IGNORECASE)), ("ton", re.compile(r"\bTON\b|\bFunC\b"))]


def report_language(text: str, default: str | None = None) -> str | None:
    counts = sorted(((len(pattern.findall(text)), language) for language, pattern in LANGUAGE_RES), reverse=True)
    hits, language = counts[0]
    if hits < 3:
        return default
    if language == "rust" and len(SOLANA_RE.findall(text)) >= 3:
        return "solana"  # the bank's other sources label Solana programs this way
    return language


# SDK idioms that only appear in code for one chain: safe to count across the whole report.
SDK_CHAIN_RES = [("solana", re.compile(r"\b(?:anchor_lang|solana_program)::")),
                 ("stellar", re.compile(r"\bsoroban_sdk::")),
                 ("sui", re.compile(r"\bsui::(?:object|transfer|tx_context|coin)\b")),
                 ("aptos", re.compile(r"\baptos_framework::"))]


def report_chains(text: str) -> list[str]:
    """Chains named at least three times near the top (overview, scope), or whose SDK the code uses throughout."""
    head = text[:30000]
    found = [chain for chain, pattern in CHAIN_RES if len(pattern.findall(head)) >= 3]
    found += [chain for chain, pattern in SDK_CHAIN_RES if chain not in found and len(pattern.findall(text)) >= 3]
    return found
