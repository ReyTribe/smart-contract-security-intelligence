"""
Audit recon: map a target codebase and decide which specialists to send.

    project -> compile (forge, into a temp dir) -> per-contract map of
    state, functions, modifiers, external calls and reachable entry points
    -> protocol category guess -> per-family trigger hits (file:line)
    -> ranked list of specialist families to run.

If compilation fails, recon still runs on source text (no AST map), so
a broken build degrades the audit instead of stopping it.
"""

import json
import re
import tomllib
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

from scsi.compilation.foundry_build import BuildError, build_project
from scsi.compilation.project_index import ContractInfo, ProjectIndex, walk
from scsi.config import PROJECT_ROOT
from scsi.knowledge import heuristics
from scsi.knowledge.taxonomy import infer_categories


FAMILIES_FILE = PROJECT_ROOT / "knowledge" / "families" / "families.yaml"
SOURCE_SUFFIXES = (".sol", ".vy")
# Skipped only at the project root (e.g. Foundry's lib/ holds dependencies,
# but contracts/lib/ is first-party code) ...
ROOT_SKIP_DIRS = {"lib", "script", "scripts", "out", "cache", "broadcast"}
# ... and skipped at any depth.
SKIP_DIRS = {"node_modules", "test", "tests", "mocks", "mock"}

# Families every audit runs, whatever the triggers say: these bug classes
# show up in any protocol.
ALWAYS = ["access-control", "state-logic", "arithmetic-precision", "reentrancy", "centralization-admin",
          "external-calls", "dos-griefing", "token-integration"]
# Protocol category -> families it makes relevant.
BY_CATEGORY = {
    "lending": ["lending-borrowing", "liquidation", "oracle", "price-manipulation-mev", "vault-share-accounting"],
    "dex": ["slippage-swaps", "price-manipulation-mev", "fees", "oracle"],
    "vault-yield": ["vault-share-accounting", "rewards-staking", "slippage-swaps", "withdrawals-fund-flows", "fees"],
    "stablecoin": ["oracle", "lending-borrowing", "liquidation", "price-manipulation-mev", "token-implementation"],
    "staking": ["rewards-staking", "liquid-staking-restaking", "time-locks-vesting", "withdrawals-fund-flows"],
    "bridge": ["cross-chain", "signatures-and-proofs", "native-eth"],
    "governance": ["governance", "time-locks-vesting", "signatures-and-proofs"],
    "derivatives": ["derivatives-perps", "oracle", "liquidation", "price-manipulation-mev", "fees"],
    "launchpad": ["auctions-orders", "time-locks-vesting", "token-implementation", "native-eth", "slippage-swaps"],
    "nft-gaming": ["nft", "gaming-randomness", "auctions-orders", "native-eth"],
    "account-abstraction": ["account-abstraction", "signatures-and-proofs", "external-calls"],
    "oracle": ["oracle", "price-manipulation-mev"],
    "rwa": ["token-implementation", "oracle", "withdrawals-fund-flows", "access-control"],
    "prediction-market": ["oracle", "auctions-orders", "fees"],
    "payments": ["time-locks-vesting", "native-eth", "withdrawals-fund-flows"],
}
# Structural signals: regexes over source text (which includes inheritance
# lists and imports) that make a family relevant even without card triggers.
STRUCTURAL = {
    "initialization-upgradeability": r"\b(Initializable|UUPSUpgradeable|TransparentUpgradeableProxy|ERC1967|initializer\b|reinitializer|delegatecall)",
    # ERC4626 names, or any share-based accounting (mint shares for deposits).
    "vault-share-accounting": r"\b(ERC4626|totalAssets|convertToShares|previewDeposit|previewRedeem|shares?|toShares|fromShares|sharesOf|pricePerShare)\b",
    "nft": r"\b(ERC721|ERC1155|onERC721Received|_safeMint|tokenURI)\b",
    "signatures-and-proofs": r"\b(ecrecover|ECDSA|EIP712|SignatureChecker|isValidSignature|MerkleProof|permit\s*\()",
    "native-eth": r"\b(payable|msg\.value|receive\s*\(\s*\)|fallback\s*\()",
    "oracle": r"\b(latestRoundData|AggregatorV3Interface|IPyth|getPrice|priceFeed)\b",
    "governance": r"\b(Governor|getVotes|delegate\s*\(|quorum|proposal)",
    "cross-chain": r"\b(lzReceive|_lzReceive|ccipReceive|ILayerZero|IRouterClient|IWormhole|chainSelector)\b",
    "slippage-swaps": r"\b(swapExact|exactInput|exactOutput|ISwapRouter|IUniswapV[234]|amountOutMin)\b",
    "rewards-staking": r"\b(rewardPerToken|earned\s*\(|notifyRewardAmount|stake\s*\(|unstake)",
    "time-locks-vesting": r"\b(vesting|cliff|unlockTime|lockDuration|TimelockController)\b",
    "account-abstraction": r"\b(validateUserOp|IEntryPoint|UserOperation|IPaymaster)\b",
    "lending-borrowing": r"\b(borrow\s*\(|repay\s*\(|collateral|healthFactor|interestRate)",
    "liquidation": r"\b(liquidat\w*)",
    "gaming-randomness": r"\b(VRFConsumer|requestRandomWords|block\.prevrandao|random)",
    "token-implementation": r"\b(contract\s+\w+\s+is\s+[^{]*\bERC20\b|_mint\s*\(|_burn\s*\()",
}

EXTERNAL_CALL_MEMBERS = {"call", "delegatecall", "staticcall", "transfer", "send", "transferFrom", "safeTransfer",
                         "safeTransferFrom", "approve", "safeApprove", "forceApprove", "permit"}


@dataclass
class FunctionInfo:
    name: str
    visibility: str
    mutability: str
    modifiers: list[str]
    location: str | None
    external_calls: list[str] = field(default_factory=list)
    end_line: int | None = None


@dataclass
class ContractMap:
    name: str
    path: str
    kind: str
    abstract: bool
    bases: list[str]
    state_variables: list[str]
    functions: list[FunctionInfo]

    @property
    def entry_points(self) -> list[FunctionInfo]:
        return [f for f in self.functions
                if f.visibility in ("external", "public") and f.mutability not in ("view", "pure")]


@dataclass
class TriggerHit:
    trigger: str
    locations: list[str]


@dataclass
class FamilyPlan:
    family: str
    name: str
    score: float
    reasons: list[str]
    has_heuristics: bool
    trigger_hits: list[TriggerHit] = field(default_factory=list)


@dataclass
class AuditMap:
    project: str
    compiled: bool
    build_error: str | None
    sources: list[str]
    lines_of_code: int
    categories: list[str]
    contracts: list[ContractMap]
    plan: list[FamilyPlan]
    ecosystem: str = "evm"
    test_command: str | None = "forge test"


def _foundry_src(project: Path) -> str | None:
    try:
        config = tomllib.loads((project / "foundry.toml").read_text())
    except (OSError, tomllib.TOMLDecodeError):
        return None
    source = config.get("profile", {}).get("default", {}).get("src")
    return source if isinstance(source, str) else None


BUILD_TIMEOUT_VIA_IR = 3600  # a via-IR build of a mid-size project takes well over 15 minutes (Tare)


def _via_ir(project: Path) -> bool:
    try:
        config = tomllib.loads((project / "foundry.toml").read_text())
    except (OSError, tomllib.TOMLDecodeError):
        return False
    return any(isinstance(p, dict) and p.get("via_ir") is True for p in config.get("profile", {}).values())


def _source_root(project: Path) -> Path:
    """foundry.toml's `src`, else src/ or contracts/, whichever holds source files: a project can keep
    TypeScript in src/ and its contracts in contracts/ (Tare)."""
    configured = _foundry_src(project)
    for root in ([project / configured] if configured else []) + [project / "src", project / "contracts"]:
        if root.is_dir() and any(path.suffix in SOURCE_SUFFIXES for path in root.rglob("*")):
            return root
    return project


def application_sources(project: Path) -> list[Path]:
    roots = [_source_root(project)]
    files = []
    for root in roots:
        for path in root.rglob("*"):
            folders = path.relative_to(project).parts[:-1]
            if path.suffix not in SOURCE_SUFFIXES or set(folders) & SKIP_DIRS:
                continue
            if folders and folders[0] in ROOT_SKIP_DIRS:
                continue
            files.append(path)
    return sorted(files)


def _code_lines(text: str) -> int:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return sum(1 for line in text.splitlines() if line.strip() and not line.strip().startswith("//"))


def modifier_names(function: dict) -> list[str]:
    return [m.get("modifierName", {}).get("name", "") for m in function.get("modifiers", [])]


def _external_calls(function_node: dict) -> list[str]:
    calls = []
    for node in walk(function_node.get("body") or {}):
        if node.get("nodeType") != "FunctionCall":
            continue
        expression = node.get("expression", {})
        if expression.get("nodeType") == "FunctionCallOptions":  # x.call{value: v}(...)
            expression = expression.get("expression", {})
        member = expression.get("memberName")
        base = expression.get("expression", {})
        base_type = (base.get("typeDescriptions") or {}).get("typeString", "")
        if member and (member in EXTERNAL_CALL_MEMBERS or base_type.startswith("contract ")):
            target = base.get("name") or base.get("memberName") or base_type.removeprefix("contract ")
            calls.append(f"{target}.{member}")
    return list(dict.fromkeys(calls))


def map_contract(contract: ContractInfo) -> ContractMap:
    functions, state = [], []
    for base in contract.linearized_bases():
        inherited = base is not contract.node
        for node in base.get("nodes", []):
            kind = node.get("nodeType")
            if kind == "VariableDeclaration" and node.get("stateVariable"):
                type_string = (node.get("typeDescriptions") or {}).get("typeString", "")
                state.append(f"{type_string} {node.get('name')}" + (f" (from {base.get('name')})" if inherited else ""))
            elif kind == "FunctionDefinition" and node.get("implemented", True):
                name = node.get("name") or node.get("kind", "")
                if any(f.name == name for f in functions):
                    continue  # overridden by a more derived contract
                location = contract.unit.location(node)
                functions.append(FunctionInfo(
                    name=name + (f" (from {base.get('name')})" if inherited else ""),
                    visibility=node.get("visibility", ""),
                    mutability=node.get("stateMutability", ""),
                    modifiers=modifier_names(node),
                    location=f"{location.source_path}:{location.line}" if location else None,
                    external_calls=_external_calls(node),
                    end_line=location.end_line if location else None,
                ))
    return ContractMap(contract.name, contract.source_path, contract.kind, contract.abstract,
                       contract.base_names()[1:], state, functions)


def _families() -> dict[str, dict]:
    return yaml.safe_load(FAMILIES_FILE.read_text())["families"]


def _trigger_hits(family: str, sources: dict[str, str]) -> list[TriggerHit]:
    if family not in heuristics.available():
        return []
    hits = []
    triggers = heuristics.load(family).get("triggers") or []
    # Cards list alternatives in one trigger ("bid( / placeBid / highestBid"); each is matched on its own.
    needles = dict.fromkeys(part.strip().strip('"') for trigger in triggers for part in str(trigger).split(" / "))
    for needle in needles:
        if len(needle) < 4:
            continue
        locations = [
            f"{path}:{number}"
            for path, text in sources.items()
            for number, line in enumerate(text.splitlines(), start=1)
            if needle in line
        ]
        if locations:
            hits.append(TriggerHit(needle, locations[:12]))
    return hits


def plan_families(categories: list[str], sources: dict[str, str], ecosystem: str = "evm") -> list[FamilyPlan]:
    from scsi.audit.native import FAMILIES as ECOSYSTEM_FAMILIES

    families = _families()
    plans = []
    for family, meta in families.items():
        if family == "hygiene":
            continue
        reasons, score = [], 0.0
        if family in ALWAYS:
            score += 1.0
            reasons.append("baseline for every audit")
        for rank, category in enumerate(categories):
            if family in BY_CATEGORY.get(category, []):
                score += 2.0 / (rank + 1)
                reasons.append(f"protocol looks like {category}")
        if family in ECOSYSTEM_FAMILIES.get(ecosystem, []):
            score += 1.5
            reasons.append(f"relevant to {ecosystem} code")
        structural = STRUCTURAL.get(family)
        if structural:
            count = sum(len(re.findall(structural, text)) for text in sources.values())
            if count:
                score += 1.0 + min(count, 20) / 20
                reasons.append(f"{count} structural matches")
        hits = _trigger_hits(family, sources)
        if hits:
            total = sum(len(hit.locations) for hit in hits)
            score += 1.0 + min(total, 20) / 10
            reasons.append(f"{total} trigger hits ({', '.join(hit.trigger for hit in hits[:4])})")
        if score > 0:
            plans.append(FamilyPlan(family, meta["name"], round(score, 2), reasons,
                                    family in heuristics.available(), hits))
    return sorted(plans, key=lambda plan: -plan.score)


def recon(project_path: str | Path, compile_project: bool = True) -> AuditMap:
    project = Path(project_path).resolve()
    files = application_sources(project)
    if not files:
        return recon_native(project)
    sources = {str(path.relative_to(project)): path.read_text(encoding="utf-8", errors="replace") for path in files}

    readme = next((p for p in (project / "README.md", project / "readme.md") if p.exists()), None)
    description = (readme.read_text(errors="replace")[:20000] if readme else "") + "\n" + "\n".join(sources.values())
    categories = infer_categories(description)

    contracts, compiled, error = [], False, None
    if compile_project:
        try:
            with tempfile.TemporaryDirectory(prefix="scsi-recon-") as work:
                build = build_project(project, work, timeout=BUILD_TIMEOUT_VIA_IR if _via_ir(project) else 900)
                index = ProjectIndex.from_build_info(build.build_info_files)
                prefixes = tuple(sorted({path.split("/")[0] + "/" for path in sources})) or ("src/",)
                contracts = [map_contract(c) for c in index.application_contracts(prefixes)]
                compiled = True
        except BuildError as exc:
            error = str(exc)[-2000:]

    return AuditMap(
        project=str(project),
        compiled=compiled,
        build_error=error,
        sources=list(sources),
        lines_of_code=sum(_code_lines(text) for text in sources.values()),
        categories=categories,
        contracts=contracts,
        plan=plan_families(categories, sources),
    )


def recon_native(project: Path) -> AuditMap:
    """Non-EVM codebases: framework-convention map, no compilation (see audit/native.py)."""
    from scsi.audit import native

    ecosystem, test_command = native.detect(project)
    files = native.sources(project, ecosystem)
    sources = {str(path.relative_to(project)): path.read_text(encoding="utf-8", errors="replace") for path in files}
    readme = next((p for p in (project / "README.md", project / "readme.md") if p.exists()), None)
    categories = infer_categories((readme.read_text(errors="replace")[:20000] if readme else "") + "\n"
                                  + "\n".join(sources.values()))
    return AuditMap(
        project=str(project), compiled=False,
        build_error=None if files else f"no Solidity, Vyper or known non-EVM sources found (ecosystem: {ecosystem})",
        sources=list(sources), lines_of_code=sum(_code_lines(text) for text in sources.values()),
        categories=categories, contracts=native.map_sources(project, ecosystem, files),
        plan=plan_families(categories, sources, ecosystem), ecosystem=ecosystem, test_command=test_command)


def to_json(audit_map: AuditMap) -> str:
    data = asdict(audit_map)
    for contract, original in zip(data["contracts"], audit_map.contracts):
        contract["entry_points"] = [f.name for f in original.entry_points]
    return json.dumps(data, indent=1)


COMPACT_OVER = 150  # above this many contracts, audit-map.md lists one line per contract


def to_markdown(audit_map: AuditMap) -> str:
    lines = [
        f"# Audit map: {Path(audit_map.project).name}",
        "",
        f"- sources: {len(audit_map.sources)} files, {audit_map.lines_of_code} lines of code",
        f"- ecosystem: {audit_map.ecosystem}; tests and PoCs run with `{audit_map.test_command}`",
        f"- compiled: {'yes' if audit_map.compiled else 'NO: ' + (audit_map.build_error or '')[:300]}"
        if audit_map.ecosystem == "evm" else
        "- map: from framework conventions (no compiler AST); mappers must still read every function",
        f"- protocol categories (keyword guess): {', '.join(audit_map.categories) or 'unknown'}",
        "",
        "## Specialists to run",
        "",
    ]
    for plan in audit_map.plan:
        flag = "" if plan.has_heuristics else " (no heuristics file yet: use family scope only)"
        lines.append(f"- **{plan.family}** score {plan.score}: {'; '.join(plan.reasons)}{flag}")
    lines += ["", "## Contracts", ""]
    concrete = [c for c in audit_map.contracts if c.kind != "interface"]
    if len(concrete) > COMPACT_OVER:
        # A node or monorepo (klever-go: 911 files) would make this file too large for an agent to read;
        # one line per file here, functions in audit-map.json.
        lines.append(f"{len(concrete)} contracts/modules: one line each; functions, modifiers and calls are in "
                     "audit-map.json (or `SCSI audit map` notes for the in-scope part).")
        lines.append("")
        lines += [f"- {c.name} ({c.kind}) - {c.path}: {len(c.entry_points)} entry points" for c in concrete]
        return "\n".join(lines)
    for contract in concrete:
        lines.append(f"### {contract.name} ({contract.kind}{', abstract' if contract.abstract else ''}) - {contract.path}")
        if contract.bases:
            lines.append(f"inherits: {', '.join(contract.bases)}")
        if contract.state_variables:
            lines.append("state: " + "; ".join(contract.state_variables[:40]))
        for function in contract.entry_points:
            mods = f" [{', '.join(function.modifiers)}]" if function.modifiers else ""
            calls = f" -> {', '.join(function.external_calls[:6])}" if function.external_calls else ""
            payable = " payable" if function.mutability == "payable" else ""
            lines.append(f"- `{function.name}`{payable}{mods} ({function.location}){calls}")
        lines.append("")
    return "\n".join(lines)
