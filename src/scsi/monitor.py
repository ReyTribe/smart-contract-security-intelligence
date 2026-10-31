"""
Live monitoring of deployed contracts: alerts on the on-chain changes that
precede or reveal most incidents.

A watchlist (`data/monitor/watchlist.json`) names contracts by chain and
address. Each check reads, over plain JSON-RPC, the state an auditor would
want to be told about between audits:

- the runtime code (a hash: a change means a redeploy or self-destruct),
- EIP-1967 implementation, admin and beacon slots, and the older ZeppelinOS
  slots (proxy upgrades),
- `owner()` and `paused()` when the contract has them,
- the native balance (a sharp drop is the usual sign of a drain),
- admin events since the last check (Upgraded, AdminChanged, OwnershipTransferred,
  RoleGranted/RoleRevoked, Paused/Unpaused), so a change that was reverted
  before the next check is still reported,
- large ERC-20 outflows (one token leaving at >= 25% of what the contract held),
- for Chainlink-style feeds, price moves over 10% and staleness over 24 hours,
- early warnings (scsi.early_warning): exploit contracts deployed against the
  watched address, flash-loan funded interactions and reverted probing calls.

The first check records a baseline; later checks compare with it and append
an alert to `data/monitor/alerts.jsonl` for every change. RPC endpoints come
from SCSI_RPC_<CHAIN> or a public default; they are never written to disk or
to alerts, because private endpoints carry credentials in the URL. Set
SCSI_MONITOR_WEBHOOK to also POST every non-info alert to a webhook (Slack,
Discord or anything that accepts JSON).
"""

import hashlib
import json
import os
import re
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from scsi import early_warning
from scsi.config import PROJECT_ROOT
from scsi.targets.ingest import PUBLIC_RPC
from scsi.fileio import write_json


MONITOR_ROOT = PROJECT_ROOT / "data" / "monitor"
ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
SLOTS = {
    "implementation": "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
    "admin": "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103",
    "beacon": "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50",
}
# Pre-EIP-1967 proxies (ZeppelinOS / OpenZeppelin SDK, e.g. USDC) keep the same facts here.
LEGACY_SLOTS = {
    "implementation": "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3",
    "admin": "0x10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b",
}
CALLS = {"owner": "0x8da5cb5b", "paused": "0x5c975abb"}
BALANCE_DROP_ALERT = 0.2  # alert when the native balance falls by more than 20% between checks
# Admin events worth an alert whenever they happen, even if state is back by the next check.
EVENTS = {
    "0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b": ("Upgraded", "high"),
    "0x7e644d79422f17c01e4894b5f4f588d331ebfa28653d42ae832dc59e38c9798f": ("AdminChanged", "high"),
    "0x1cf3b03a6cf19fa2baba4df148e9dcabedea7f8a5c07840e207e5c089be95d3e": ("BeaconUpgraded", "high"),
    "0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0": ("OwnershipTransferred", "high"),
    "0x2f8788117e7eff1d82e926ec794901d17c78024a50270940304540a733656f0d": ("RoleGranted", "high"),
    "0xf6391f5c32d9c69d2a47ea670b442974b53935d1edc7fd64eb21e047a839171b": ("RoleRevoked", "medium"),
    "0x62e78cea01bee320cd4e420270b5ea74000d11b0c9f74754ebdbfc544b05a258": ("Paused", "medium"),
    "0x5db9ee0a495bf2e6ff9c91a7834c1ba4fdd244a5e8aa4e537bd38aeae4b073aa": ("Unpaused", "medium"),
}
MAX_LOG_BLOCKS = 5000  # many public nodes cap eth_getLogs ranges
TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
LARGE_OUTFLOW = 0.25  # alert when one token leaves the contract at >= 25% of what it held
LATEST_ROUND_DATA = "0xfeaf968c"
ORACLE_DEVIATION = 0.10  # alert when a price feed moves more than 10% between checks
ORACLE_STALE_SECONDS = 24 * 3600


@dataclass
class Watch:
    chain: str
    address: str
    label: str = ""
    added_at: str = ""

    @property
    def key(self) -> str:
        return f"{self.chain}:{self.address.lower()}"


@dataclass
class Alert:
    at: str
    watch: str
    label: str
    kind: str  # code | implementation | admin | beacon | owner | paused | balance | event | outflow | oracle
    # | deploy | flashloan | probe | early-warning | error
    severity: str  # critical | high | medium | info
    before: str | None
    after: str | None
    message: str


@dataclass
class Snapshot:
    at: str
    code_hash: str | None = None
    values: dict = field(default_factory=dict)
    balance_wei: int | None = None
    errors: list[str] = field(default_factory=list)
    block: int | None = None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def rpc_url(chain: str) -> str | None:
    return os.environ.get(f"SCSI_RPC_{chain.upper().replace('-', '_')}") or PUBLIC_RPC.get(chain)


def _rpc(url: str, method: str, params: list) -> object:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(url, body, {"Content-Type": "application/json", "User-Agent": "scsi-monitor"})
    with urllib.request.urlopen(request, timeout=30) as response:
        data = json.loads(response.read())
    if data.get("error"):
        raise RuntimeError(str(data["error"].get("message", data["error"]))[:200])
    return data.get("result")


def _address_word(word: str | None) -> str | None:
    if not word or word in {"0x", "0x0"}:
        return None
    value = int(word, 16)
    return None if value == 0 else "0x" + f"{value:040x}"[-40:]


def snapshot(watch: Watch, call=_rpc) -> Snapshot:
    url = rpc_url(watch.chain)
    snap = Snapshot(at=_now())
    if url is None:
        snap.errors.append(f"no RPC for chain {watch.chain}: set SCSI_RPC_{watch.chain.upper()}")
        return snap
    try:
        snap.block = int(call(url, "eth_blockNumber", []) or "0x0", 16)
        code = call(url, "eth_getCode", [watch.address, "latest"]) or "0x"
        snap.code_hash = hashlib.sha256(code.encode()).hexdigest() if code != "0x" else "no-code"
        snap.balance_wei = int(call(url, "eth_getBalance", [watch.address, "latest"]) or "0x0", 16)
        for name, slot in SLOTS.items():
            snap.values[name] = _address_word(call(url, "eth_getStorageAt", [watch.address, slot, "latest"]))
            if snap.values[name] is None and name in LEGACY_SLOTS:
                snap.values[name] = _address_word(
                    call(url, "eth_getStorageAt", [watch.address, LEGACY_SLOTS[name], "latest"]))
    except Exception as exc:  # network or node errors: record, never raise into the loop
        snap.errors.append(f"rpc: {type(exc).__name__}: {str(exc)[:160]}")
        return snap
    for name, selector in CALLS.items():
        try:
            result = call(url, "eth_call", [{"to": watch.address, "data": selector}, "latest"])
        except Exception:
            continue  # the contract has no such function
        if isinstance(result, str) and len(result) == 66:
            snap.values[name] = _address_word(result) if name == "owner" else str(int(result, 16) != 0).lower()
    try:  # Chainlink-style feeds: (roundId, answer, startedAt, updatedAt, answeredInRound)
        result = call(url, "eth_call", [{"to": watch.address, "data": LATEST_ROUND_DATA}, "latest"])
    except Exception:
        result = None
    if isinstance(result, str) and len(result) == 2 + 64 * 5:
        words = [result[2 + 64 * i: 2 + 64 * (i + 1)] for i in range(5)]
        answer = int(words[1], 16)
        snap.values["oracle_answer"] = str(answer - (1 << 256) if answer >= 1 << 255 else answer)
        snap.values["oracle_updated_at"] = str(int(words[3], 16))
    return snap


def _stale(snap: Snapshot) -> bool:
    updated = snap.values.get("oracle_updated_at")
    return bool(updated) and datetime.fromisoformat(snap.at).timestamp() - int(updated) > ORACLE_STALE_SECONDS


def compare(watch: Watch, before: Snapshot | None, after: Snapshot) -> list[Alert]:
    def alert(kind, severity, old, new, message):
        return Alert(after.at, watch.key, watch.label, kind, severity, old, new, message)

    if after.errors:
        return [alert("error", "info", None, None, "; ".join(after.errors))]
    if before is None or before.errors:
        return []
    alerts = []
    if before.code_hash != after.code_hash:
        gone = after.code_hash == "no-code"
        alerts.append(alert("code", "critical", before.code_hash, after.code_hash,
                            "contract code removed (self-destruct?)" if gone else "runtime code changed"))
    for name, severity, what in [("implementation", "high", "proxy implementation upgraded"),
                                 ("admin", "high", "proxy admin changed"), ("beacon", "high", "beacon changed"),
                                 ("owner", "high", "owner changed"), ("paused", "medium", "pause state changed")]:
        old, new = before.values.get(name), after.values.get(name)
        if old != new and (old is not None or new is not None):
            alerts.append(alert(name, severity, old, new, f"{what}: {old} -> {new}"))
    old_answer, new_answer = before.values.get("oracle_answer"), after.values.get("oracle_answer")
    if old_answer and new_answer and int(old_answer) != 0:
        move = abs(int(new_answer) - int(old_answer)) / abs(int(old_answer))
        if move > ORACLE_DEVIATION:
            alerts.append(alert("oracle", "high", old_answer, new_answer,
                                f"price feed moved {move:.0%} since the last check ({old_answer} -> {new_answer})"))
    if _stale(after) and not _stale(before):  # alert once, when the feed goes stale
        alerts.append(alert("oracle", "medium", before.values.get("oracle_updated_at"),
                            after.values.get("oracle_updated_at"), "price feed has not updated for more than 24 hours"))
    if before.balance_wei and after.balance_wei is not None:
        drop = (before.balance_wei - after.balance_wei) / before.balance_wei
        if drop > BALANCE_DROP_ALERT:
            alerts.append(alert("balance", "critical" if drop > 0.5 else "high", str(before.balance_wei),
                                str(after.balance_wei), f"native balance fell {drop:.0%} since the last check"))
    return alerts


def events(watch: Watch, before: Snapshot | None, after: Snapshot, call=_rpc, blocks: dict | None = None) -> list[Alert]:
    """Alerts for admin events, large outflows and early warnings since the previous check (at most
    MAX_LOG_BLOCKS back). `blocks` caches fetched blocks for the other watches on the same chain."""
    if not before or before.block is None or after.block is None or after.block <= before.block:
        return []
    url = rpc_url(watch.chain)
    start = max(before.block + 1, after.block - MAX_LOG_BLOCKS + 1)
    try:
        logs = call(url, "eth_getLogs", [{"address": watch.address, "fromBlock": hex(start),
                                          "toBlock": hex(after.block), "topics": [list(EVENTS)]}]) or []
    except Exception as exc:
        return [Alert(after.at, watch.key, watch.label, "error", "info", None, None,
                      f"event scan {start}-{after.block} failed: {type(exc).__name__}")]
    alerts = outflows(watch, start, after, url, call)
    alerts += early_warning.scan(watch, start, after.block, url, call,
                                 lambda *fields: Alert(after.at, watch.key, watch.label, *fields), blocks)
    for log in logs:
        name, severity = EVENTS.get((log.get("topics") or [""])[0], ("?", "info"))
        args = [_address_word(t) or t for t in (log.get("topics") or [])[1:]]
        block = int(log.get("blockNumber", "0x0"), 16)
        alerts.append(Alert(after.at, watch.key, watch.label, "event", severity, None, ", ".join(map(str, args)),
                            f"{name}({', '.join(map(str, args))}) in block {block}, tx {log.get('transactionHash')}"))
    return alerts


def outflows(watch: Watch, start: int, after: Snapshot, url: str, call=_rpc) -> list[Alert]:
    """Large ERC-20 outflows from the watched contract since the last check: per token, the
    amount sent out against what the contract held before (current balance + amount sent)."""
    sender = "0x" + "0" * 24 + watch.address[2:].lower()
    try:
        logs = call(url, "eth_getLogs", [{"fromBlock": hex(start), "toBlock": hex(after.block),
                                          "topics": [TRANSFER_TOPIC, sender]}]) or []
    except Exception:
        return []  # many nodes refuse address-less log queries; state checks still run
    sent: dict[str, int] = {}
    for log in logs:
        if len(log.get("topics") or []) == 3 and len(log.get("data") or "") == 66:  # ERC-20, not ERC-721
            sent[log["address"].lower()] = sent.get(log["address"].lower(), 0) + int(log["data"], 16)
    alerts = []
    for token, amount in sent.items():
        try:
            balance = int(call(url, "eth_call", [{"to": token, "data": "0x70a08231" + sender[2:]}, "latest"]) or "0x0", 16)
        except Exception:
            continue
        share = amount / (balance + amount) if balance + amount else 0
        if share >= LARGE_OUTFLOW:
            alerts.append(Alert(after.at, watch.key, watch.label, "outflow", "critical" if share >= 0.5 else "high",
                                str(balance + amount), str(balance),
                                f"{share:.0%} of its {token} balance left the contract since the last check "
                                f"({amount} units)"))
    return alerts


class Monitor:
    def __init__(self, root: Path = MONITOR_ROOT):
        self.root = root

    def _read(self, name: str, default):
        try:
            return json.loads((self.root / name).read_text())
        except (OSError, json.JSONDecodeError):
            return default

    def _write(self, name: str, data) -> None:
        write_json(self.root / name, data)

    def watchlist(self) -> list[Watch]:
        return [Watch(**item) for item in self._read("watchlist.json", [])]

    def add(self, chain: str, address: str, label: str = "") -> Watch:
        if not ADDRESS_RE.match(address):
            raise ValueError("address must be 0x followed by 40 hex characters")
        if chain not in PUBLIC_RPC and not os.environ.get(f"SCSI_RPC_{chain.upper().replace('-', '_')}"):
            raise ValueError(f"unknown chain {chain}: use one of {sorted(PUBLIC_RPC)} or set SCSI_RPC_{chain.upper()}")
        watch = Watch(chain, address.lower(), label.strip()[:80], _now())
        items = [w for w in self.watchlist() if w.key != watch.key] + [watch]
        self._write("watchlist.json", [asdict(w) for w in items])
        return watch

    def remove(self, key: str) -> bool:
        items = self.watchlist()
        kept = [w for w in items if w.key != key]
        self._write("watchlist.json", [asdict(w) for w in kept])
        state = self._read("state.json", {})
        state.pop(key, None)
        self._write("state.json", state)
        return len(kept) != len(items)

    def state(self) -> dict[str, Snapshot]:
        return {key: Snapshot(**value) for key, value in self._read("state.json", {}).items()}

    def alerts(self, limit: int = 200) -> list[dict]:
        path = self.root / "alerts.jsonl"
        if not path.exists():
            return []
        lines = path.read_text().splitlines()[-limit:]
        return [json.loads(line) for line in reversed(lines) if line.strip()]

    def check(self, call=_rpc, stop=None) -> list[Alert]:
        """Check every watch; `stop()` returning True ends the check after the current contract."""
        state = self.state()
        alerts: list[Alert] = []
        blocks: dict = {}
        for watch in self.watchlist():
            if stop is not None and stop():
                break
            after = snapshot(watch, call)
            alerts += compare(watch, state.get(watch.key), after)
            if not after.errors:
                alerts += events(watch, state.get(watch.key), after, call, blocks)
            if not after.errors:  # keep the last good baseline when a check fails
                state[watch.key] = after
        self._write("state.json", {key: asdict(snap) for key, snap in state.items()})
        if alerts:
            self.root.mkdir(parents=True, exist_ok=True)
            with (self.root / "alerts.jsonl").open("a") as handle:
                for item in alerts:
                    handle.write(json.dumps(asdict(item)) + "\n")
            notify([a for a in alerts if a.severity != "info"])
        return alerts


def notify(alerts: list[Alert], post=None) -> bool:
    """POST alerts to SCSI_MONITOR_WEBHOOK (Slack/Discord-compatible `text` plus the raw alerts).
    The URL is a secret: it is read from the environment only and never logged or stored."""
    url = os.environ.get("SCSI_MONITOR_WEBHOOK")
    if not url or not alerts:
        return False
    text = "\n".join(f"[{a.severity}] {a.label or a.watch}: {a.message}" for a in alerts)
    body = json.dumps({"text": text, "content": text[:1900], "alerts": [asdict(a) for a in alerts]}).encode()
    try:
        if post:
            post(url, body)
        else:
            request = urllib.request.Request(url, body, {"Content-Type": "application/json"})
            urllib.request.urlopen(request, timeout=15).close()
    except Exception:
        return False  # a broken webhook must not stop monitoring
    return True


def add_commands(sub) -> None:
    monitor = sub.add_parser("monitor", help="Watch deployed contracts for upgrades, owner/pause changes, drains")
    monitor_sub = monitor.add_subparsers(dest="monitor_cmd", required=True)
    add = monitor_sub.add_parser("add", help="Add a contract to the watchlist")
    add.add_argument("address")
    add.add_argument("--chain", default="mainnet")
    add.add_argument("--label", default="")
    remove = monitor_sub.add_parser("remove", help="Remove a contract (chain:address)")
    remove.add_argument("key")
    monitor_sub.add_parser("list", help="Watchlist with the latest state")
    check = monitor_sub.add_parser("check", help="Check every contract once (or forever with --every)")
    check.add_argument("--every", type=int, default=0, help="Repeat every N seconds")
    monitor_sub.add_parser("alerts", help="Most recent alerts")


def run(args) -> int:
    import time

    monitor = Monitor()
    if args.monitor_cmd == "add":
        try:
            watch = monitor.add(args.chain, args.address, args.label)
        except ValueError as exc:
            print(f"! {exc}")
            return 2
        print(f"watching {watch.key}; run `scsi monitor check` to record the baseline")
        return 0
    if args.monitor_cmd == "remove":
        return 0 if monitor.remove(args.key) else 1
    if args.monitor_cmd == "list":
        state = monitor.state()
        for watch in monitor.watchlist():
            snap = state.get(watch.key)
            summary = (f"checked {snap.at}, " + ", ".join(f"{k}={v}" for k, v in snap.values.items() if v)
                       if snap else "not checked yet")
            print(f"{watch.key}  {watch.label}  {summary}")
        return 0
    if args.monitor_cmd == "alerts":
        for item in monitor.alerts(50):
            print(f"{item['at']}  {item['severity']:8} {item['watch']}  {item['message']}")
        return 0
    while True:
        for item in monitor.check():
            print(f"{item.at}  {item.severity:8} {item.watch}  {item.message}")
        if not args.every:
            return 0
        time.sleep(args.every)
