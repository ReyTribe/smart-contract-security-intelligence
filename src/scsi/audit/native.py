"""
Recon for non-EVM codebases: Solana (Anchor or native), CosmWasm, Cosmos SDK
chains, Move (Sui, Aptos), Cairo (Starknet), Stellar Soroban, Bitcoin protocol
code (client-side validation such as RGB, asset and staking indexers, bridges,
in Rust or Go), and plain Rust or Go.

There is no solc AST here, so functions and entry points come from each
framework's conventions (an Anchor `#[program]` module, CosmWasm
`#[entry_point]`s, Cosmos `msgServer` methods and block hooks, Move `entry`
functions, Cairo `#[external(v0)]` / `#[abi(embed_v0)]` impls, Soroban
`#[contractimpl]` blocks). The map is
coarser than the Solidity one and says so; mappers still read every function.
Proofs of concept use the ecosystem's own test runner (`test_command`).
"""

import re
from pathlib import Path

from scsi.audit.recon import ContractMap, FunctionInfo


BITCOIN_RUST = (r"(?m)^\s*(?:rgb-[\w-]+|rgb_[\w]+|bp-[\w-]+|commit_verify|single_use_seals|bitcoin|bitcoincore-rpc"
                r"|bdk[\w-]*|ordinals|runes?-[\w-]+|strict_encoding)\s*=")

# (ecosystem, manifest, required text in the manifest or None, test command)
ECOSYSTEMS = [
    ("solana-anchor", "Anchor.toml", None, "anchor test"),
    ("solana", "Cargo.toml", r"solana-program|solana_program|pinocchio", "cargo test-sbf"),
    ("cosmwasm", "Cargo.toml", r"cosmwasm-std", "cargo test"),
    ("cosmos-sdk", "go.mod", r"cosmos-sdk", "go test ./..."),
    ("soroban", "Cargo.toml", r"soroban-sdk", "cargo test"),
    ("sui-move", "Move.toml", r"(?i)sui", "sui move test"),
    ("aptos-move", "Move.toml", r"(?i)aptos", "aptos move test"),
    ("move", "Move.toml", None, "sui move test"),
    ("cairo", "Scarb.toml", None, "snforge test"),
    # Bitcoin protocol code: RGB / client-side validation (rgb-*, bp-*, commit_verify, single_use_seals),
    # rust-bitcoin based indexers, bridges and wallets. Checked after the chain frameworks above.
    ("bitcoin-rust", "Cargo.toml", BITCOIN_RUST, "cargo test"),
    ("rust", "Cargo.toml", None, "cargo test"),
    ("bitcoin-go", "go.mod", r"btcsuite/btcd|lightninglabs/taproot-assets|lightningnetwork/lnd", "go test ./..."),
    ("go", "go.mod", None, "go test ./..."),
]
SUFFIX = {"solana-anchor": ".rs", "solana": ".rs", "cosmwasm": ".rs", "soroban": ".rs", "rust": ".rs", "bitcoin-rust": ".rs",
          "cosmos-sdk": ".go", "go": ".go", "bitcoin-go": ".go", "sui-move": ".move", "aptos-move": ".move", "move": ".move", "cairo": ".cairo"}
SKIP_PARTS = {"target", "vendor", "node_modules", "tests", "test", "testutil", "mocks", "mock", "build", ".git",
              ".scsi-audit", "simulation", "e2e", "interchaintest", "scripts", "docs"}
# Families that matter for these ecosystems beyond the protocol category.
FAMILIES = {
    "solana-anchor": ["solana-programs", "access-control", "signatures-and-proofs", "state-logic", "arithmetic-precision"],
    "solana": ["solana-programs", "access-control", "signatures-and-proofs", "state-logic", "arithmetic-precision"],
    "cairo": ["cairo-starknet", "access-control", "signatures-and-proofs", "arithmetic-precision", "state-logic"],
    "cosmwasm": ["cosmos-cosmwasm", "access-control", "state-logic", "arithmetic-precision", "dos-griefing"],
    "cosmos-sdk": ["cosmos-cosmwasm", "node-client-offchain", "dos-griefing", "state-logic", "arithmetic-precision",
                   "access-control"],
    "soroban": ["access-control", "external-calls", "dos-griefing", "state-logic", "arithmetic-precision"],
    "sui-move": ["move-sui-aptos", "access-control", "state-logic", "arithmetic-precision", "dos-griefing"],
    "aptos-move": ["move-sui-aptos", "access-control", "state-logic", "arithmetic-precision", "dos-griefing"],
    "move": ["move-sui-aptos", "access-control", "state-logic", "arithmetic-precision", "dos-griefing"],
    "bitcoin-rust": ["bitcoin-utxo", "signatures-and-proofs", "arithmetic-precision", "state-logic",
                     "node-client-offchain", "dos-griefing"],
    "bitcoin-go": ["bitcoin-utxo", "cross-chain", "node-client-offchain", "state-logic", "dos-griefing"],
    "go": ["node-client-offchain", "dos-griefing"],
    "rust": ["node-client-offchain", "arithmetic-precision"],
}

FN_RE = {
    ".rs": re.compile(r"^\s*(pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)", re.M),
    ".go": re.compile(r"^func\s+(?:\((\w+)\s+\*?(\w+)\)\s+)?(\w+)\s*\(", re.M),
    ".move": re.compile(r"^\s*(public(?:\([^)]*\))?\s+)?(entry\s+)?fun\s+(\w+)", re.M),
    ".cairo": re.compile(r"^\s*(?:pub\s+)?fn\s+(\w+)", re.M),
}
ANCHOR_IX_RE = re.compile(r"pub\s+fn\s+(\w+)\s*(?:<[^>]*>)?\s*\(\s*\w+\s*:\s*Context<")
COSMWASM_ENTRY_RE = re.compile(r"entry_point\s*\)?\]?\s*(?:#\[[^\]]*\]\s*)*pub\s+fn\s+(\w+)")
COSMOS_HOOKS = {"BeginBlocker", "EndBlocker", "PreBlocker", "InitGenesis", "ExportGenesis"}
CAIRO_EXTERNAL_RE = re.compile(r"#\[(?:external\(v0\)|abi\((?:embed_v0|per_item)\))\]")
SOROBAN_IMPL_RE = re.compile(r"#\[contractimpl(?:\([^)]*\))?\]")


def detect(project: Path) -> tuple[str, str | None]:
    """(ecosystem, test command); ("evm", None) when Solidity or Vyper sources exist."""
    for ecosystem, manifest, needle, command in ECOSYSTEMS:
        for path in [project / manifest, *sorted(project.glob(f"*/{manifest}"))[:20]]:
            if path.exists() and (needle is None or re.search(needle, path.read_text(errors="replace"))):
                return ecosystem, command
    return "unknown", None


def sources(project: Path, ecosystem: str) -> list[Path]:
    suffix = SUFFIX.get(ecosystem)
    if suffix is None:
        return []
    files = []
    for path in project.rglob(f"*{suffix}"):
        parts = set(path.relative_to(project).parts[:-1])
        name = path.name
        if parts & SKIP_PARTS or name.endswith(("_test.go", "_test.move")) or name.startswith("test_"):
            continue
        files.append(path)
    return sorted(files)


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _block(text: str, start: int) -> str:
    """The brace-delimited block that opens at or after `start`."""
    open_at, depth = text.find("{", start), 0
    for index in range(open_at, len(text)):
        depth += text[index] == "{"
        depth -= text[index] == "}"
        if depth == 0:
            return text[open_at:index]
    return text[open_at:]


def _entry_names(ecosystem: str, text: str) -> set[str]:
    if ecosystem == "solana-anchor":
        return set(ANCHOR_IX_RE.findall(text)) if "#[program]" in text else set()
    if ecosystem == "solana":
        return {"process_instruction"} & set(re.findall(r"fn\s+(\w+)", text))
    if ecosystem == "cosmwasm":
        return set(COSMWASM_ENTRY_RE.findall(text))
    if ecosystem == "cosmos-sdk":
        servers = re.findall(r"^func\s+\(\w+\s+\*?(?:msgServer|MsgServer|\w*[mM]sgServer\w*)\)\s+(\w+)\s*\(", text, re.M)
        hooks = set(re.findall(r"^func\s+(?:\([^)]*\)\s+)?(\w+)\s*\(", text, re.M)) & COSMOS_HOOKS
        return set(servers) | hooks
    if ecosystem == "soroban":  # pub fns of #[contractimpl] blocks; every fn of a trait impl
        names = set()
        for match in SOROBAN_IMPL_RE.finditer(text):
            header = text[match.end():text.find("{", match.end())]
            trait_impl = " for " in header
            for fn in FN_RE[".rs"].finditer(_block(text, match.end())):
                if trait_impl or fn.group(1):
                    names.add(fn.group(2))
        return names
    if ecosystem in {"sui-move", "aptos-move", "move"}:
        return {m.group(3) for m in FN_RE[".move"].finditer(text) if m.group(2)}
    if ecosystem == "cairo":
        names = set()
        for match in CAIRO_EXTERNAL_RE.finditer(text):
            header = text[match.end():text.find("{", match.end())]
            if "impl" in header:  # an embedded impl: every fn in it is external
                names |= set(FN_RE[".cairo"].findall(_block(text, match.end())))
            elif found := FN_RE[".cairo"].search(text, match.end()):
                names.add(found.group(1))
        return names
    return set()


def _functions(path: Path, rel: str, ecosystem: str) -> tuple[list[FunctionInfo], set[str]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    regex = FN_RE[path.suffix]
    entries = _entry_names(ecosystem, text)
    functions = []
    for match in regex.finditer(text):
        if path.suffix == ".go":
            name, public = match.group(3), match.group(3)[:1].isupper()
        elif path.suffix == ".move":
            name, public = match.group(3), bool(match.group(1))
        elif path.suffix == ".cairo":
            name, public = match.group(1), match.group(1) in entries
        else:
            name, public = match.group(2), bool(match.group(1))
        visibility = "pub" if public else "internal"
        functions.append(FunctionInfo(name=name, visibility=visibility, mutability="",
                                      modifiers=[], location=f"{rel}:{_line(text, match.start())}"))
    if ecosystem in {"rust", "go", "bitcoin-rust", "bitcoin-go"}:  # no framework convention: public functions are the surface
        entries = {f.name for f in functions if f.visibility == "pub"}
    return functions, entries


def map_sources(project: Path, ecosystem: str, files: list[Path]) -> list[ContractMap]:
    contracts = []
    for path in files:
        rel = str(path.relative_to(project))
        functions, entries = _functions(path, rel, ecosystem)
        if not functions:
            continue
        for function in functions:  # recon's entry_points property keys on "external"/"public"
            if function.name in entries:
                function.visibility = "external"
        contracts.append(ContractMap(name=path.stem, path=rel, kind="module", abstract=False, bases=[],
                                     state_variables=[], functions=functions))
    return contracts
