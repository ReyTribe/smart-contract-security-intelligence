"""
Security advisories for blockchain node clients, VMs, SDKs and contract libraries, from the
OSV.dev bulk exports (https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip).

Licence: OSV aggregates upstream databases under their own terms, all open:
GitHub Advisory Database (GHSA-*) CC-BY-4.0, Go Vulnerability Database (GO-*) CC-BY-4.0,
PyPA advisory database (PYSEC-*) CC-BY-4.0, RustSec (RUSTSEC-*) CC0-1.0. The bucket is the
documented bulk-download interface (https://google.github.io/osv.dev/data/#data-dumps);
no scraping. Attribution is kept through each finding's advisory URL.

Only advisories whose affected package (or repository) is on the PROJECTS allowlist are kept:
L1/L2 node clients, consensus engines, p2p stacks, VMs, Cosmos/Substrate/Solana SDKs, bridges,
zk provers, smart-contract libraries and compilers. GO-*/GHSA-*/PYSEC-* records of the same
vulnerability (linked by `aliases`) are merged into one finding, preferring the GHSA text,
which carries a severity. Each advisory is one document holding one report, so its
publication date is the report date (the `before` filter of evaluations stays exact).

The zips are streamed to a temporary file, filtered, and deleted; only the kept advisories
are cached (as JSON) in the raw store.
"""

import json
import re
import tempfile
import zipfile
from pathlib import Path

from scsi.knowledge.http import Http
from scsi.knowledge.markdown import ParsedFinding
from scsi.knowledge.sources.base import DocRef, ParsedDocument, ParsedReport, held_out


BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
# GIT (NVD-derived records keyed by repository) comes last: it adds C++/Haskell nodes (Bitcoin Core,
# zcashd, rippled, Cardano) and repeats many package advisories, which the alias check drops.
ECOSYSTEMS = ("Go", "crates.io", "PyPI", "npm", "Maven", "NuGet", "GIT")
# Repository-keyed (GIT) records name no language: guess it from the project.
GIT_LANGUAGE = {"go-ethereum": "go", "erigon": "go", "prysm": "go", "cometbft": "go", "tendermint": "go",
                "cosmos-sdk": "go", "ibc-go": "go", "cosmos": "go", "evmos": "go", "cosmos-chains": "go",
                "avalanchego": "go", "op-stack": "go", "arbitrum-nitro": "go", "polygon": "go", "bsc": "go",
                "klever": "go", "hyperledger": "go", "filecoin": "go", "flow": "go", "thorchain": "go",
                "lighthouse": "rust", "reth": "rust", "solana": "rust", "sui": "rust", "aptos": "rust",
                "near": "rust", "substrate": "rust", "starknet": "rust", "zksync": "rust", "fuel": "rust",
                "nethermind": "csharp", "besu": "java", "teku": "java", "vyper": "vyper",
                "openzeppelin-contracts": "solidity", "solidity": "c++", "cosmwasm": "rust"}
LANGUAGE_BY_ECOSYSTEM = {"Go": "go", "crates.io": "rust", "PyPI": "python", "npm": "javascript",
                         "Maven": "java", "NuGet": "csharp"}

# (project, chain/ecosystem, layer, language override or None, package/repo regex).
# The regex runs on "<ecosystem>:<package name>" and on the advisory's repository URLs, lowercased.
# First match wins, so specific projects come before their organisation's catch-all.
PROJECTS: list[tuple[str, str, str, str | None, str]] = [
    # Ethereum execution / consensus clients and libraries
    ("go-ethereum", "ethereum", "node", None, r"github\.com/ethereum/go-ethereum"),
    ("erigon", "ethereum", "node", None, r"github\.com/(?:ledgerwatch|erigontech)/erigon"),
    ("prysm", "ethereum", "node", None, r"github\.com/prysmaticlabs/"),
    ("lighthouse", "ethereum", "node", None, r"github\.com/sigp/|crates\.io:lighthouse"),
    ("reth", "ethereum", "node", None, r"github\.com/paradigmxyz/reth|crates\.io:reth"),
    ("nethermind", "ethereum", "node", None, r"nuget:nethermind|github\.com/nethermindeth/"),
    ("besu", "ethereum", "node", None, r"maven:org\.hyperledger\.besu|github\.com/hyperledger/besu"),
    ("teku", "ethereum", "node", None, r"maven:tech\.pegasys"),
    ("ethereumj", "ethereum", "node", None, r"maven:org\.ethereum:"),
    ("solidity", "ethereum", "compiler", "c++", r"npm:solc$|github\.com/ethereum/solidity"),
    ("ethereum", "ethereum", "node", None, r"github\.com/ethereum/"),
    ("bsc", "bnb", "node", None, r"github\.com/(?:binance-chain|bnb-chain)/"),
    ("op-stack", "optimism", "node", None, r"github\.com/ethereum-optimism/"),
    ("arbitrum-nitro", "arbitrum", "node", None, r"github\.com/offchainlabs/"),
    ("polygon", "polygon", "node", None, r"github\.com/(?:maticnetwork|0xpolygon\w*)/"),
    ("avalanchego", "avalanche", "node", None, r"github\.com/ava-labs/"),
    ("celo", "celo", "node", None, r"github\.com/celo-org/"),
    ("flashbots", "ethereum", "node", None, r"github\.com/flashbots/"),
    ("rust-evm", "ethereum", "vm", None, r"crates\.io:evm(?:-[a-z]+)?$"),
    ("revm", "ethereum", "vm", None, r"crates\.io:revm"),
    ("alloy", "ethereum", "sdk", None, r"crates\.io:alloy-|crates\.io:ethers|crates\.io:ethereum$"),
    ("ethereumjs", "ethereum", "vm", None, r"npm:(?:@ethereumjs/|ethereumjs-)"),
    ("web3", "ethereum", "sdk", None, r"npm:(?:web3$|web3-)|pypi:web3$|maven:org\.web3j|nuget:nethereum"),
    ("ethers", "ethereum", "sdk", None, r"npm:ethers$"),
    ("eth-python", "ethereum", "sdk", None, r"pypi:(?:eth-|py-evm|py-ecc|eth_)"),
    ("metamask", "ethereum", "wallet", None, r"npm:(?:@metamask/|eth-ledger-bridge-keyring)"),
    ("wallet-sdks", "ethereum", "wallet", None, r"npm:(?:@coinbase/wallet-sdk|@web3-react/|@walletconnect/|@safe-global/)"),
    ("uniswap", "ethereum", "contracts", "solidity", r"npm:@uniswap/"),
    ("openzeppelin-contracts", "ethereum", "contracts", "solidity",
     r"npm:(?:@openzeppelin/contracts|@openzeppelin/confidential-contracts|openzeppelin-solidity|openzeppelin-eth)"),
    ("openzeppelin-cairo", "starknet", "contracts", "cairo", r"pypi:openzeppelin-cairo-contracts"),
    ("vyper", "ethereum", "compiler", "vyper", r"pypi:vyper$"),
    # Cosmos
    ("cometbft", "cosmos", "consensus", None, r"github\.com/cometbft/|crates\.io:cometbft"),
    ("tendermint", "cosmos", "consensus", None, r"github\.com/tendermint/|crates\.io:tendermint"),
    ("ibc-go", "cosmos", "bridge", None, r"github\.com/cosmos/ibc-go|crates\.io:ibc"),
    ("cosmos-sdk", "cosmos", "node", None, r"github\.com/cosmos/cosmos-sdk|cosmossdk\.io|crates\.io:cosmos[-_]sdk"),
    ("cosmos", "cosmos", "node", None, r"github\.com/cosmos/"),
    ("cosmwasm", "cosmos", "vm", None, r"github\.com/cosmwasm/|cosmwasm|serde-json-wasm"),
    ("evmos", "cosmos", "vm", None, r"github\.com/evmos/"),
    ("cosmos-chains", "cosmos", "node", None,
     r"github\.com/(?:osmosis-labs|sei-protocol|cheqd|mantra-chain|crypto-org-chain|kava-labs|celestiaorg|"
     r"axelarnetwork|dydxprotocol|injectivelabs|strangelove-ventures|persistenceone|neutron-org|umee-network|"
     r"stride-labs|provenance-io|akash-network|zeta-chain|initia-labs|skip-mev|babylon\w*|berachain|"
     r"rollkit|evmos|terra-money|classic-terra|irisnet|okx|public-awesome|archway-network|cosmology-tech|"
     r"notional-labs|quicksilver-zone|elys-network|nolus-protocol|mitosis-org|warden-protocol)/"),
    ("cosmjs", "cosmos", "sdk", None, r"npm:@cosmjs/"),
    # Other L1s
    ("solana", "solana", "node", None, r"crates\.io:(?:solana|agave|anchor-lang|spl-)|npm:@solana/|github\.com/(?:solana-labs|anza-xyz)/"),
    ("sui", "sui", "node", None, r"crates\.io:sui[-_]|npm:@mysten/|github\.com/mystenlabs/"),
    ("aptos", "aptos", "node", None, r"crates\.io:(?:aptos|move-)|npm:@aptos-labs/|github\.com/aptos-labs/"),
    ("near", "near", "node", None, r"crates\.io:near-|github\.com/near/"),
    ("substrate", "polkadot", "node", None,
     r"crates\.io:(?:pallet-|sp-|frame-|sc-|substrate|polkadot|cumulus|xcm|staging-xcm|wasmi|parity-wasm|parity-)|"
     r"npm:@polkadot/|github\.com/paritytech/"),
    ("starknet", "starknet", "node", None, r"crates\.io:(?:starknet|cairo-|katana|blockifier)|npm:starknet$|github\.com/(?:starkware-libs|dojoengine)/"),
    ("zksync", "zksync", "node", None, r"github\.com/matter-labs/|crates\.io:zksync"),
    ("fuel", "fuel", "node", None, r"npm:@fuel-ts/|crates\.io:fuel-"),
    ("klever", "klever", "node", None, r"github\.com/klever-io/"),
    ("hyperledger", "hyperledger", "node", None, r"github\.com/hyperledger/|maven:org\.hyperledger|pypi:hyperledger"),
    ("thorchain", "thorchain", "node", None, r"gitlab\.com/thorchain/|github\.com/thorchain/"),
    ("wormhole", "wormhole", "bridge", None, r"github\.com/(?:wormhole-foundation|certusone)/"),
    ("xrpl", "xrpl", "node", None, r"npm:xrpl$|github\.com/(?:ripple|xrplf)/"),
    ("stellar", "stellar", "node", None, r"npm:(?:stellar-sdk|@stellar/)|crates\.io:(?:stellar-|soroban-)|github\.com/stellar/"),
    ("flow", "flow", "node", None, r"github\.com/onflow/"),
    ("filecoin", "filecoin", "node", None, r"github\.com/filecoin-project/"),
    ("bitcoin", "bitcoin", "node", None, r"github\.com/(?:btcsuite|lightningnetwork)/|maven:org\.bitcoinj|npm:bitcoinjs-lib|crates\.io:bitcoin"),
    ("bitcoin-core", "bitcoin", "node", "c++", r"github\.com/bitcoin/bitcoin|github\.com/bitcoin-core/"),
    ("zcashd", "zcash", "node", "c++", r"github\.com/zcash/zcash"),
    ("zcash", "zcash", "node", "rust", r"crates\.io:(?:zebra-|zcash|orchard|halo2)|github\.com/zcashfoundation/"),
    ("rippled", "xrpl", "node", "c++", r"github\.com/(?:ripple|xrplf)/rippled"),
    ("monero", "monero", "node", "c++", r"github\.com/monero-project/"),
    ("cardano", "cardano", "node", "haskell", r"github\.com/(?:cardano-scaling|input-output-hk|intersectmbo)/"),
    ("electrum", "bitcoin", "wallet", "python", r"github\.com/spesmilo/electrum"),
    ("frontier", "polkadot", "vm", "rust", r"github\.com/polkadot-evm/"),
    ("nimiq", "nimiq", "node", None, r"crates\.io:nimiq-"),
    ("monero", "monero", "node", None, r"crates\.io:monero"),
    # Shared infrastructure: p2p, zk, cryptography used by clients
    ("libp2p", "multi-chain", "p2p", None, r"github\.com/libp2p/|crates\.io:libp2p|npm:(?:@libp2p/|libp2p|@chainsafe/libp2p)|pypi:libp2p$"),
    ("zk-provers", "multi-chain", "zk", None, r"crates\.io:(?:risc0-|sp1[-_]|plonky|halo2)|github\.com/consensys/gnark|npm:(?:snarkjs|circomlib)"),
    ("consensys", "ethereum", "crypto", None, r"github\.com/consensys/"),
    ("crypto-libs", "multi-chain", "crypto", None,
     r"npm:(?:elliptic|secp256k1|tiny-secp256k1|@noble/)|crates\.io:(?:libsecp256k1|secp256k1|k256|curve25519-dalek|"
     r"ed25519-dalek|blst|bls|frost-|bip32|bip39|hd-wallet)|github\.com/(?:supranational/blst|bnb-chain/tss-lib)"),
]
_PROJECT_RES = [(project, chain, layer, language, re.compile(pattern)) for project, chain, layer, language, pattern in PROJECTS]

SEVERITY_BY_GHSA = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}
ID_PREFERENCE = ("GHSA-", "RUSTSEC-", "GO-", "PYSEC-", "CVE-")
REPO_RE = re.compile(r"https?://(?:github\.com|gitlab\.com)/[\w.-]+/[\w.-]+", re.IGNORECASE)
# Words of the advisory text that say what part of a node it hits (source_tags, besides taxonomy).
LAYER_TAGS = {
    "consensus": ("consensus", "validator", "fork choice", "finality", "proposer", "block proposal", "equivocat",
                  "slashing", "attestation", "blocksync", "state sync", "light client"),
    "p2p-networking": ("p2p", "peer", "gossip", "libp2p", "devp2p", "discv5", "mempool", "flood"),
    "node-crash": ("panic", "nil pointer", "null pointer", "crash", "out of memory", "out-of-memory", "oom",
                   "index out of range", "stack overflow", "infinite loop", "halt"),
    "vm-execution": ("precompile", "interpreter", "opcode", "gas metering", "wasm", "jit", "bytecode", "evm"),
    "rpc-api": ("rpc", "grpc", "graphql", "api endpoint", "rest api", "websocket"),
}


def match_project(names: list[str]) -> tuple[str, str, str, str | None] | None:
    """Package names decide first; repository URLs (GIT ranges, fix links) only when no package matches."""
    packages = [name for name in names if not name.startswith(("http", "github.com", "gitlab.com"))]
    for keys in (packages, names):
        for project, chain, layer, language, pattern in _PROJECT_RES:
            if any(pattern.search(name) for name in keys):
                return project, chain, layer, language
    return None


def repo_language(records: list[dict]) -> str | None:
    """Language hint from a GIT record's repository name (go-libp2p, rust-libp2p, js-libp2p)."""
    repos = " ".join(r.get("repo", "") for a in records for x in a.get("affected", []) for r in x.get("ranges", []))
    for hint, language in (("/go-", "go"), ("/rust-", "rust"), ("/js-", "javascript"), ("/lnd", "go"),
                           ("/btcd", "go"), ("stellar-core", "c++"), ("/blst", "c")):
        if hint in repos.lower():
            return language
    return None


def advisory_keys(advisory: dict) -> list[str]:
    """`ecosystem:package` names plus repository URLs, lowercased, for matching against PROJECTS."""
    keys = []
    for affected in advisory.get("affected", []):
        package = affected.get("package") or {}
        if package.get("name"):
            keys.append(f"{package.get('ecosystem', '')}:{package['name']}".lower())
        keys += [r.get("repo", "").lower() for r in affected.get("ranges", []) if r.get("repo")]
    for reference in advisory.get("references", []):
        if reference.get("type") in ("PACKAGE", "FIX"):
            keys += [m.lower() for m in REPO_RE.findall(reference.get("url", ""))]
    # Go module paths are already repository-like: make them comparable to URLs.
    return keys + [key.split(":", 1)[1] for key in keys if key.startswith("go:")]


def _id_rank(identifier: str) -> int:
    return next((i for i, prefix in enumerate(ID_PREFERENCE) if identifier.startswith(prefix)), len(ID_PREFERENCE))


def merge_aliases(advisories: list[dict]) -> list[list[dict]]:
    """Group records of the same vulnerability (GO-x / GHSA-y / PYSEC-z linked by aliases); best first."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for advisory in advisories:
        for alias in advisory.get("aliases", []):
            parent[find(alias)] = find(advisory["id"])
        find(advisory["id"])
    groups: dict[str, list[dict]] = {}
    for advisory in advisories:
        groups.setdefault(find(advisory["id"]), []).append(advisory)
    return [sorted(group, key=lambda a: (_id_rank(a["id"]), a["id"])) for group in groups.values()]


def advisory_url(identifier: str) -> str:
    if identifier.startswith("GHSA-"):
        return f"https://github.com/advisories/{identifier}"
    if identifier.startswith("GO-"):
        return f"https://pkg.go.dev/vuln/{identifier}"
    if identifier.startswith("RUSTSEC-"):
        return f"https://rustsec.org/advisories/{identifier}.html"
    return f"https://osv.dev/vulnerability/{identifier}"


def severity_of(group: list[dict]) -> str:
    for advisory in group:
        raw = (advisory.get("database_specific") or {}).get("severity")
        if isinstance(raw, str) and raw.upper() in SEVERITY_BY_GHSA:
            return SEVERITY_BY_GHSA[raw.upper()]
    for advisory in group:
        for entry in advisory.get("severity", []):
            score = cvss3_base_score(entry.get("score", ""))
            if score is not None:
                return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
    # Unrated (most GO-* and RUSTSEC-* records): a published advisory is at least a medium.
    return "medium"


_CVSS3 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62}, "C": {"H": 0.56, "L": 0.22, "N": 0}, "I": {"H": 0.56, "L": 0.22, "N": 0},
    "A": {"H": 0.56, "L": 0.22, "N": 0},
}


def cvss3_base_score(vector: str) -> float | None:
    """CVSS v3.x base score from a vector string (None for v2/v4 or malformed vectors)."""
    import math

    if not vector.startswith("CVSS:3"):
        return None
    try:
        metrics = dict(part.split(":") for part in vector.split("/")[1:])
        changed = metrics["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[metrics["PR"]]
        iss = 1 - (1 - _CVSS3["C"][metrics["C"]]) * (1 - _CVSS3["I"][metrics["I"]]) * (1 - _CVSS3["A"][metrics["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        exploitability = 8.22 * _CVSS3["AV"][metrics["AV"]] * _CVSS3["AC"][metrics["AC"]] * pr * _CVSS3["UI"][metrics["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    raw = min(1.08 * (impact + exploitability), 10) if changed else min(impact + exploitability, 10)
    return math.ceil(raw * 10) / 10


def _affected_lines(group: list[dict]) -> list[str]:
    lines = []
    for affected in group[0].get("affected", []):
        package = affected.get("package") or {}
        spans = []
        for r in affected.get("ranges", []):
            introduced = fixed = None
            for event in r.get("events", []):
                introduced = event.get("introduced", introduced)
                fixed = event.get("fixed", fixed) or event.get("last_affected", fixed)
                if fixed is not None:
                    spans.append(f">= {introduced or '0'}, < {fixed}")
                    introduced = fixed = None
            if introduced is not None:
                spans.append(f">= {introduced}")
        name = package.get("name") or (affected.get("ranges") or [{}])[0].get("repo", "?")
        lines.append(f"- {package.get('ecosystem', 'GIT')} `{name}`: {'; '.join(spans) or 'see advisory'}")
    return lines


def _fix_refs(group: list[dict]) -> list[str]:
    refs = dict.fromkeys(
        ref["url"] for advisory in group for ref in advisory.get("references", [])
        if ref.get("type") == "FIX" or "/commit/" in ref.get("url", "") or "/pull/" in ref.get("url", "")
    )
    return list(refs)[:12]


class OsvSource:
    name = "osv"
    licence = "CC-BY-4.0 (GHSA, Go vulndb, PyPA) / CC0-1.0 (RustSec), via OSV.dev bulk export"
    version = "2"

    def __init__(self, ecosystems: tuple[str, ...] = ECOSYSTEMS):
        self.ecosystems = ecosystems
        self._content: dict[str, str] = {}

    # discover ------------------------------------------------------------------
    def _download(self, http: Http, ecosystem: str, directory: Path) -> Path:
        path = directory / f"{ecosystem}.zip"
        with http.client.stream("GET", f"{BUCKET}/{ecosystem}/all.zip") as response:
            response.raise_for_status()
            with path.open("wb") as out:
                for chunk in response.iter_bytes(1 << 20):
                    out.write(chunk)
        return path

    def select(self, ecosystem: str, advisories: list[dict]) -> list[dict]:
        """Allowlisted, non-withdrawn, non-malware advisories, merged by alias; one dict per vulnerability."""
        kept = []
        for advisory in advisories:
            if advisory.get("withdrawn") or advisory["id"].startswith("MAL-"):
                continue
            project = match_project(advisory_keys(advisory))
            if project is None:
                continue
            kept.append(advisory)
        out = []
        for group in merge_aliases(kept):
            project, chain, layer, language = match_project([k for a in group for k in advisory_keys(a)])
            if held_out(project):
                continue
            out.append({"ecosystem": ecosystem, "project": project, "chain": chain, "layer": layer,
                        "language": language or LANGUAGE_BY_ECOSYSTEM.get(ecosystem) or repo_language(group) or GIT_LANGUAGE.get(project), "records": group})
        return out

    def discover(self, http: Http):
        seen: set[str] = set()
        with tempfile.TemporaryDirectory(prefix="scsi-osv-") as directory:
            for ecosystem in self.ecosystems:
                path = self._download(http, ecosystem, Path(directory))
                advisories = []
                with zipfile.ZipFile(path) as archive:
                    for member in archive.namelist():
                        if member.startswith("MAL-") or not member.endswith(".json"):
                            continue
                        advisory = json.loads(archive.read(member))
                        # Filter while reading: the GIT export alone is ~120k records.
                        if match_project(advisory_keys(advisory)) is not None:
                            advisories.append(advisory)
                path.unlink()  # keep no bulk zip on disk
                for entry in self.select(ecosystem, advisories):
                    ids = {a["id"] for a in entry["records"]} | {x for a in entry["records"] for x in a.get("aliases", [])}
                    if ids & seen:  # same vulnerability already taken from another ecosystem
                        continue
                    seen |= ids
                    primary = entry["records"][0]
                    content = json.dumps(entry, sort_keys=True)
                    self._content[primary["id"]] = content
                    yield DocRef(
                        external_id=primary["id"],
                        fetch_url=f"{BUCKET}/{ecosystem}/{primary['id']}.json",
                        url=advisory_url(primary["id"]),
                        title=primary.get("summary") or primary["id"],
                        version=max(a.get("modified", "") for a in entry["records"]),
                        extra={"project": entry["project"], "ecosystem": ecosystem},
                    )

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        return self._content.get(ref.external_id)

    # parse ---------------------------------------------------------------------
    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        entry = json.loads(content)
        group = entry["records"]
        primary = group[0]
        ids = list(dict.fromkeys([a["id"] for a in group] + [x for a in group for x in a.get("aliases", [])]))
        details = max((a.get("details") or "" for a in group), key=len).strip()
        # NVD-derived (GIT) records have no summary: their first sentence is the title.
        first_sentence = re.split(r"(?<=[.!?])\s", details, maxsplit=1)[0][:160] if details else None
        title = next((a["summary"] for a in group if a.get("summary")), None) or first_sentence or primary["id"]
        fixes = _fix_refs(group)
        severity = severity_of(group)
        text = f"{title}\n{details}".lower()
        layer_tags = [tag for tag, words in LAYER_TAGS.items() if any(w in text for w in words)]
        source_tags = ["security-advisory", f"chain:{entry['chain']}", f"layer:{entry['layer']}"] + layer_tags
        affected = _affected_lines(group)
        body = "\n\n".join(part for part in [
            f"# {title}",
            f"Advisory: {', '.join(ids)} ({entry['project']}, {entry['ecosystem']})",
            f"Severity: {severity}",
            details,
            "## Affected versions\n" + "\n".join(affected) if affected else "",
            "## Fix\n" + "\n".join(f"- {u}" for u in fixes) if fixes else "",
        ] if part)
        finding = ParsedFinding(
            local_id=primary["id"],
            severity_original=severity,
            title=title,
            body=body,
            url=advisory_url(primary["id"]),
            description=details or title,
            recommendation=("Upgrade to a fixed version. Fix: " + ", ".join(fixes[:3])) if fixes else
                           "Upgrade to a fixed version (see affected versions).",
            finders=[c["name"] for a in group for c in a.get("credits", []) if c.get("name")][:5],
            status="fixed" if fixes or any("fixed" in json.dumps(a.get("affected", [])) for a in group) else None,
            source_tags=source_tags,
        )
        published = min((a.get("published") or "" for a in group if a.get("published")), default="")
        fix_commit = next((u.rsplit("/", 1)[-1] for u in fixes if "/commit/" in u), None)
        repo = next((m.group(0) for u in fixes for m in [REPO_RE.match(u)] if m), None)
        report = ParsedReport(
            firm="OSV advisory",
            protocol=entry["project"],
            findings=[finding],
            chains=[entry["chain"]],
            language=entry["language"],
            audit_type="security-advisory",
            report_date=published[:10] or None,
            date_method="osv-published" if published else None,
            audited_commit=fix_commit,
            scope_repo=repo,
            summary=f"{entry['layer']} advisory for {entry['project']} ({entry['ecosystem']})",
        )
        return ParsedDocument(reports=[report])
