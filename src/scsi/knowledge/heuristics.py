"""
Heuristic cards: knowledge/heuristics/<family>.yaml.

One file per vulnerability family, one entry per variant. These files are
the distilled knowledge bank the auditor's specialist agents work from;
they are written by reading family dossiers and are reviewed like code.
`validate` enforces the schema and checks every cited finding exists.
"""

import json
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from scsi.config import PROJECT_ROOT


HEURISTICS_DIR = PROJECT_ROOT / "knowledge" / "heuristics"
FAMILIES_FILE = PROJECT_ROOT / "knowledge" / "families" / "families.yaml"

PREFIX = {
    "signatures-and-proofs": "SIG", "access-control": "ACL", "centralization-admin": "CEN",
    "initialization-upgradeability": "UPG", "reentrancy": "REE", "oracle": "ORC",
    "price-manipulation-mev": "MEV", "slippage-swaps": "SWP", "vault-share-accounting": "VLT",
    "lending-borrowing": "LND", "liquidation": "LIQ", "derivatives-perps": "PRP",
    "rewards-staking": "RWD", "liquid-staking-restaking": "LST", "governance": "GOV",
    "token-integration": "TKI", "token-implementation": "TKN", "nft": "NFT",
    "auctions-orders": "AUC", "gaming-randomness": "RND", "dos-griefing": "DOS",
    "native-eth": "ETH", "cross-chain": "XCH", "arithmetic-precision": "MTH", "fees": "FEE",
    "time-locks-vesting": "TIM", "withdrawals-fund-flows": "WDR", "external-calls": "EXT",
    "account-abstraction": "AA", "state-logic": "LOG", "node-client-offchain": "NODE",
    "solana-programs": "SOL", "cairo-starknet": "CAI", "zk-circuits": "ZK", "cosmos-cosmwasm": "COS",
    "move-sui-aptos": "MOV", "vyper": "VYP", "bitcoin-utxo": "BTC",
}
SEVERITIES = {"critical", "high", "medium", "low"}

FAMILY_FIELDS = {"family": str, "version": int, "summary": str, "specialist_brief": str, "triggers": list,
                 "variants": list}
VARIANT_FIELDS = {
    "id": str, "name": str, "severity": str, "root_cause": str, "preconditions": list, "code_signals": list,
    "questions": list, "invariant": str, "false_positive_guards": list, "exploit_scenario": str,
    "poc_recipe": list, "fix": str, "protocol_types": list, "examples": list,
}
# Real incidents attached by `kb heuristics apply-proposals`: [{uid, note}].
OPTIONAL_FIELDS = {"incidents", "references"}  # references: source URLs (articles, specs) a variant draws on
MIN_ITEMS = {"preconditions": 1, "code_signals": 1, "questions": 3, "false_positive_guards": 1,
             "poc_recipe": 2, "protocol_types": 1, "examples": 2}


@dataclass
class Report:
    family: str
    variants: int = 0
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def family_path(family: str) -> Path:
    return HEURISTICS_DIR / f"{family}.yaml"


_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)  # libyaml is ~10x faster when installed
_LOADED: dict[str, tuple[tuple[int, int], dict]] = {}


def load(family: str) -> dict:
    """A family's cards, parsed once per file version (callers get their own copy)."""
    import copy

    path = family_path(family)
    stat = path.stat()
    stamp = (stat.st_mtime_ns, stat.st_size)
    hit = _LOADED.get(family)
    if not hit or hit[0] != stamp:
        hit = (stamp, yaml.load(path.read_text(encoding="utf-8"), Loader=_LOADER))  # noqa: S506 - a SafeLoader
        _LOADED[family] = hit
    return copy.deepcopy(hit[1])


def available() -> list[str]:
    return sorted(path.stem for path in HEURISTICS_DIR.glob("*.yaml"))


def validate(family: str, conn: sqlite3.Connection | None = None) -> Report:
    report = Report(family)
    try:
        data = load(family)
    except (OSError, yaml.YAMLError) as exc:
        report.errors.append(f"cannot load: {exc}")
        return report

    def check(obj: dict, fields: dict, where: str) -> None:
        for name, kind in fields.items():
            value = obj.get(name)
            if value is None or value == "" or value == []:
                report.errors.append(f"{where}: missing {name}")
            elif not isinstance(value, kind):
                report.errors.append(f"{where}: {name} must be {kind.__name__}")
            elif isinstance(value, list):
                if len(value) < MIN_ITEMS.get(name, 1):
                    report.errors.append(f"{where}: {name} needs at least {MIN_ITEMS.get(name, 1)} items")
                if name != "variants" and not all(isinstance(item, str) and item.strip() for item in value):
                    report.errors.append(f"{where}: {name} items must be non-empty strings")
        for extra in set(obj) - set(fields) - OPTIONAL_FIELDS:
            report.warnings.append(f"{where}: unknown field {extra}")

    if not isinstance(data, dict):
        report.errors.append("file must be a mapping")
        return report
    check(data, FAMILY_FIELDS, family)
    if data.get("family") != family:
        report.errors.append(f"family field is {data.get('family')!r}, expected {family!r}")

    prefix = PREFIX.get(family, "X")
    ids, names, uids = set(), set(), []
    for index, variant in enumerate(data.get("variants") or []):
        where = f"{family}[{index}]"
        if not isinstance(variant, dict):
            report.errors.append(f"{where}: must be a mapping")
            continue
        where = f"{family}/{variant.get('id', index)}"
        check(variant, VARIANT_FIELDS, where)
        variant_id = variant.get("id", "")
        if not re.fullmatch(rf"{prefix}-\d{{2}}", str(variant_id)):
            report.errors.append(f"{where}: id must look like {prefix}-01")
        if variant_id in ids:
            report.errors.append(f"{where}: duplicate id")
        ids.add(variant_id)
        name = str(variant.get("name", "")).lower()
        if name in names:
            report.errors.append(f"{where}: duplicate name")
        names.add(name)
        if variant.get("severity") not in SEVERITIES:
            report.errors.append(f"{where}: severity must be one of {sorted(SEVERITIES)}")
        for question in variant.get("questions") or []:
            if isinstance(question, str) and not question.rstrip().endswith("?"):
                report.errors.append(f"{where}: question is not a question: {question[:60]!r}")
        uids.extend((where, uid) for uid in variant.get("examples") or [] if isinstance(uid, str))
        uids.extend((where, item.get("uid")) for item in variant.get("incidents") or []
                    if isinstance(item, dict) and isinstance(item.get("uid"), str))
    report.variants = len(ids)

    holdout = _holdout_prefixes()
    for where, uid in uids:
        if uid.startswith(holdout):
            report.errors.append(f"{where}: example comes from a held-out evaluation contest: {uid}")

    if conn is not None and uids:
        marks = ",".join("?" * len(uids))
        params = [uid for _, uid in uids]
        known = {
            row[0]: row[1]
            for row in conn.execute(f"SELECT uid, duplicate_of FROM findings WHERE uid IN ({marks})", params)
        }
        # Real-world exploits are valid examples too (never duplicates).
        known.update((row[0], None) for row in conn.execute(f"SELECT uid FROM exploits WHERE uid IN ({marks})", params))
        for where, uid in uids:
            if uid not in known:
                report.errors.append(f"{where}: example uid not in knowledge bank: {uid}")
            elif known[uid] is not None:
                report.warnings.append(f"{where}: example is a duplicate finding: {uid}")
    return report


def _holdout_prefixes() -> tuple[str, ...]:
    """uid prefixes of contests reserved for evaluation (knowledge/families/holdout.json)."""
    path = FAMILIES_FILE.parent / "holdout.json"
    if not path.exists():
        return ()
    documents = json.loads(path.read_text(encoding="utf-8")).get("documents", [])
    return tuple(f"{doc['source']}:{doc['external_id']}:" for doc in documents)


def iter_variants(families: list[str] | None = None):
    for family in families or available():
        data = load(family)
        for variant in data.get("variants") or []:
            yield family, variant
