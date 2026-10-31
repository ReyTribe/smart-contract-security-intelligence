"""
Early warning: the steps attackers take before (or while) draining a contract,
read from the blocks between two monitor checks over plain JSON-RPC.

- Exploit contract deployed: a contract-creation transaction whose creation code
  or constructor arguments contain the watched address. Attackers deploy their
  attack contract minutes before using it (Fence Finance, 2026-10-27: dry run
  ~21 minutes before the drain), so this is the earliest on-chain sign. A
  deployer with a low account nonce (a fresh wallet) raises the severity.
- Flash-loan funded interaction: a transaction that touched the watched
  contract (called it directly or made it emit an event) and also took an Aave,
  Balancer, Uniswap V3 or Morpho flash loan.
- Probing: several reverted transactions to the watched contract from one
  sender, the shape of an attacker testing an exploit against live state.

Only the most recent MAX_SCAN_BLOCKS blocks of a gap are scanned, and at most
MAX_RECEIPTS transactions per check are inspected, so a long gap between checks
costs a bounded number of RPC calls; blocks are shared by all watches on a chain.
"""

FLASH_LOANS = {
    "0xefefaba5e921573100900a3ad9cf29f222d995fb3b6045797eaea7521bd8d6f0": "Aave V3",
    "0x631042c832b07452973831137f2d73e395028b44b250dedc5abb0ee766e168ac": "Aave V2",
    "0x0d7d75e01ab95780d3cd1c8ec0dd6c2ce19e3a20427eec8bf53283b6fb8e95f0": "Balancer",
    "0xbdbdb71d7860376ba52b25a5028beea23581364a40522f6bcfb86bb1f2dca633": "Uniswap V3",
    "0xc76f1b4fe4396ac07a9fa55a415d4ca430e72651d37d3401f3bed7cb13fc4f12": "Morpho",
}
MAX_SCAN_BLOCKS = 300
MAX_RECEIPTS = 40
FRESH_NONCE = 5  # a deployer that has sent fewer transactions than this is a fresh wallet
PROBE_REVERTS = 3  # reverted calls from one sender in one window that count as probing


def _block(chain: str, url: str, number: int, call, cache: dict) -> dict:
    key = (chain, number)
    if key not in cache:
        cache[key] = call(url, "eth_getBlockByNumber", [hex(number), True]) or {}
    return cache[key]


def scan(watch, start: int, end: int, url: str, call, alert, cache: dict | None = None) -> list:
    """Early-warning alerts for blocks start..end. `alert(kind, severity, before, after, message)` builds an
    alert in the monitor's format; `cache` shares fetched blocks between the watches of one check."""
    cache = {} if cache is None else cache
    address = watch.address.lower()
    needle = address[2:]
    alerts = []
    first = max(start, end - MAX_SCAN_BLOCKS + 1)
    if first > start:
        alerts.append(alert("early-warning", "info", None, None,
                            f"early-warning scan covered only the last {MAX_SCAN_BLOCKS} blocks ({first}-{end}); "
                            "check more often to cover every block"))
    touched: dict[str, dict] = {}  # tx hash -> transaction, for transactions sent straight to the contract
    try:
        for number in range(first, end + 1):
            for tx in _block(watch.chain, url, number, call, cache).get("transactions") or []:
                if not isinstance(tx, dict):
                    continue
                if tx.get("to") is None and needle in (tx.get("input") or "").lower():
                    nonce = int(tx.get("nonce") or "0x0", 16)
                    fresh = nonce < FRESH_NONCE
                    alerts.append(alert(
                        "deploy", "high" if fresh else "medium", None, tx.get("from"),
                        f"{tx.get('from')} ({'fresh wallet, ' if fresh else ''}nonce {nonce}) deployed a contract "
                        f"whose creation code names this contract, block {number}, tx {tx.get('hash')}: attackers "
                        "deploy their exploit contract shortly before using it, so review what it calls"))
                elif (tx.get("to") or "").lower() == address:
                    touched[tx["hash"]] = tx
        emitted = call(url, "eth_getLogs", [{"address": watch.address, "fromBlock": hex(first),
                                             "toBlock": hex(end)}]) or []
    except Exception as exc:  # node limits or outages: report and keep the rest of the check
        return alerts + [alert("error", "info", None, None, f"early-warning scan {first}-{end} failed: "
                                                           f"{type(exc).__name__}")]
    hashes = list(touched) + [h for h in dict.fromkeys(log.get("transactionHash") for log in emitted)
                              if h and h not in touched]
    reverts: dict[str, list[str]] = {}
    for tx_hash in hashes[:MAX_RECEIPTS]:
        try:
            receipt = call(url, "eth_getTransactionReceipt", [tx_hash]) or {}
        except Exception:
            continue
        sender = receipt.get("from") or touched.get(tx_hash, {}).get("from")
        if receipt.get("status") == "0x0" and tx_hash in touched:
            reverts.setdefault(sender, []).append(tx_hash)
        lenders = sorted({FLASH_LOANS[t[0]] for t in (log.get("topics") or [] for log in receipt.get("logs") or [])
                          if t and t[0] in FLASH_LOANS})
        if lenders and receipt.get("status") != "0x0":
            via = "" if (receipt.get("to") or "").lower() == address else f" through contract {receipt.get('to')}"
            alerts.append(alert(
                "flashloan", "high", None, sender,
                f"{sender} took a flash loan from {', '.join(lenders)} and used it against this contract{via}, "
                f"tx {tx_hash}: check the contract's balances and accounting now"))
    for sender, failed in reverts.items():
        if len(failed) >= PROBE_REVERTS:
            alerts.append(alert(
                "probe", "medium", None, sender,
                f"{sender} sent {len(failed)} reverted transactions to this contract since the last check "
                f"(latest {failed[-1]}): possibly testing an exploit against live state"))
    if len(hashes) > MAX_RECEIPTS:
        alerts.append(alert("early-warning", "info", None, None,
                            f"{len(hashes)} transactions touched the contract; only {MAX_RECEIPTS} were inspected"))
    return alerts
