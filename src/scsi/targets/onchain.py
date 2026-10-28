"""
Deployed contracts for bug-bounty work: the fork harness every PoC runs in, and
bytecode-only targets.

Bounty platforms (Immunefi, Code4rena and Sherlock bounties, Cantina, HackenProof)
scope programs by deployed addresses and require a runnable PoC on a *local fork*:
testing against mainnet or a public testnet is a permanent ban. So every on-chain
target gets `fork-poc/`, a separate Foundry project (the cloned sources often pin an
old compiler, e.g. WETH9 is 0.4.19) with forge-std, an interface per audited
contract and `ScsiForkBase`, which forks the chain at the block pinned when the
target was fetched. Historical blocks need an archive RPC (`SCSI_RPC_<CHAIN>`, e.g.
a free Alchemy key); public RPCs serve only the last few minutes of state, so
without one the harness forks the latest block and each PoC logs the block it ran at.

A contract with no verified source (Sourcify/Etherscan) is still auditable from
its bytecode: `bytecode/` holds the runtime code, the function selectors resolved
to signatures where a public database knows them, the disassembly, the first
storage slots and, when `heimdall` is installed, its decompilation.
"""

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

# EIP-1967 slots: implementation, admin, beacon.
PROXY_SLOTS = {
    "implementation": "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
    "admin": "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103",
    "beacon": "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50",
}
SELECTOR = re.compile(r"^0x[0-9a-f]{8}$")
IDENTIFIER = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")


def rpc_env(chain: str) -> str:
    return f"SCSI_RPC_{chain.upper().replace('-', '_')}"


def rpc_url(chain: str) -> str | None:
    from scsi.targets.ingest import PUBLIC_RPC

    return os.environ.get(rpc_env(chain)) or PUBLIC_RPC.get(chain)


def archive_rpc(chain: str) -> bool:
    """A user-configured RPC is assumed to serve historical state; the public ones do not."""
    return bool(os.environ.get(rpc_env(chain)))


def _cast(args: list[str], timeout: int = 120) -> str:
    from scsi.targets.ingest import _run

    result = _run(["cast", *args], timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip()[-300:] or f"cast {args[0]} failed")
    return result.stdout.strip()


def pin_block(chain: str) -> int | None:
    rpc = rpc_url(chain)
    if not rpc:
        return None
    try:
        return int(_cast(["block-number", "--rpc-url", rpc], timeout=60))
    except (RuntimeError, ValueError):
        return None


# Bytecode-only targets ----------------------------------------------------

def parse_selectors(text: str) -> list[dict]:
    """Rows of `cast selectors --resolve`: selector, argument types, mutability, candidate signatures."""
    rows = []
    for line in text.splitlines():
        # Tab-separated columns; the argument column is blank for functions without arguments.
        columns = [c.strip() for c in line.split("\t")] + ["", "", ""]
        selector, args, mutability, names = columns[:4]
        if SELECTOR.match(selector):
            rows.append({"selector": selector, "args": args, "mutability": mutability or "nonpayable",
                         "signatures": [n for n in names.split("|") if n]})
    return rows


def interface_from_selectors(name: str, rows: list[dict]) -> str:
    """A Solidity interface for calling a contract we only have bytecode for. Return types are not in the
    bytecode, so functions are declared without them (decode results with abi.decode on a low-level call)."""
    lines = ["// SPDX-License-Identifier: UNLICENSED", "pragma solidity ^0.8.13;", "",
             "/// Recovered from bytecode by Onchain Guard AI: selectors resolved through a public signature",
             "/// database, so names can be wrong (collisions) and return types are unknown.",
             f"interface {name} {{"]
    for row in rows:
        signature = row["signatures"][0] if row["signatures"] else ""
        function, _, params = signature.partition("(")
        if not signature or not IDENTIFIER.match(function):
            lines.append(f"    // {row['selector']}({row['args']}) {row['mutability']}: signature unknown, "
                         "call with abi.encodeWithSelector")
            continue
        args = ", ".join(t for t in params.rstrip(")").split(",") if t)
        mutability = {"view": " view", "pure": " pure", "payable": " payable"}.get(row["mutability"], "")
        others = f" // also matches: {', '.join(row['signatures'][1:])}" if len(row["signatures"]) > 1 else ""
        lines.append(f"    function {function}({args}) external{mutability};{others}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def bytecode_dump(address: str, chain: str, dest: Path) -> dict:
    """Everything the auditors can read about an unverified contract, written to `dest`."""
    rpc = rpc_url(chain)
    if not rpc:
        raise RuntimeError(f"no RPC for {chain}: set {rpc_env(chain)}")
    dest.mkdir(parents=True, exist_ok=True)
    code = _cast(["code", address, "--rpc-url", rpc])
    if code in {"", "0x"}:
        raise RuntimeError(f"{address} has no code on {chain} (an EOA, or self-destructed)")
    (dest / "runtime.hex").write_text(code + "\n")
    try:
        selectors_text = _cast(["selectors", code, "--resolve"], timeout=300)
    except RuntimeError:  # the signature database is unreachable: selectors without names
        selectors_text = _cast(["selectors", code])
    rows = parse_selectors(selectors_text)
    (dest / "selectors.txt").write_text(selectors_text + "\n")
    (dest / "disassembly.txt").write_text(_cast(["disassemble", code], timeout=300) + "\n")
    storage = []
    for label, slot in [*((str(i), str(i)) for i in range(16)), *PROXY_SLOTS.items()]:
        try:
            storage.append(f"{label:>14}  {_cast(['storage', address, slot, '--rpc-url', rpc], timeout=60)}")
        except RuntimeError:
            break
    (dest / "storage.txt").write_text("slot            value (latest block)\n" + "\n".join(storage) + "\n")
    decompiled = _decompile(address, rpc, dest)
    return {"selectors": len(rows), "resolved": sum(bool(r["signatures"]) for r in rows),
            "decompiled": decompiled, "rows": rows, "bytes": (len(code) - 2) // 2}


def _decompile(address: str, rpc: str, dest: Path) -> bool:
    heimdall = shutil.which("heimdall")
    if not heimdall:
        return False
    try:
        result = subprocess.run([heimdall, "decompile", address, "--rpc-url", rpc, "--include-sol",
                                 "--output", str(dest / "decompiled")], capture_output=True, text=True, timeout=900)
    except subprocess.TimeoutExpired:
        return False
    return result.returncode == 0 and any((dest / "decompiled").rglob("*.sol"))


# Fork harness -------------------------------------------------------------

FOUNDRY_TOML = """[profile.default]
src = "src"
test = "test"
libs = ["lib"]
auto_detect_solc = true
evm_version = "cancun"
# PoCs only ever fork: never add a private key or --broadcast here.
"""


def _forge_std(target_folder: Path, dest: Path) -> bool:
    """Reuse a forge-std the clone already has; otherwise fetch it (a library, not the target's code)."""
    existing = next((p for p in target_folder.rglob("forge-std") if (p / "src" / "Test.sol").exists()
                     and "fork-poc" not in p.parts), None)
    if existing:
        shutil.copytree(existing, dest, ignore=shutil.ignore_patterns(".git"))
        return True
    from scsi.targets.ingest import _run

    clone = _run(["git", "clone", "--quiet", "--depth", "1", "--", "https://github.com/foundry-rs/forge-std", str(dest)],
                 timeout=600)
    return clone.returncode == 0


def _base_contract(chain: str, block: int | None, addresses: dict[str, str]) -> str:
    from scsi.targets.ingest import PUBLIC_RPC

    pinned = block if block and archive_rpc(chain) else 0
    constants = "\n".join(f"    address internal constant {name} = {_checksum(address)};"
                          for name, address in addresses.items())
    note = (f"forked at block {block} (pinned when the target was fetched)" if pinned else
            f"forks the latest block: the public RPC serves no history. Set {rpc_env(chain)} to an archive RPC to "
            f"pin block {block}" if block else "forks the latest block")
    return f"""// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {{Test, console2}} from "forge-std/Test.sol";

/// Generated by Onchain Guard AI. Bug-bounty PoCs run ONLY against a local fork: nothing here signs or
/// sends a transaction to {chain}. Default: {note}.
/// Override with SCSI_FORK_BLOCK (0 = latest) and {rpc_env(chain)}.
abstract contract ScsiForkBase is Test {{
    string internal constant CHAIN = "{chain}";
    uint256 internal constant PINNED_BLOCK = {pinned};
{constants}

    function setUp() public virtual {{
        string memory rpc = vm.envOr("{rpc_env(chain)}", string("{PUBLIC_RPC.get(chain, '')}"));
        uint256 blockNumber = vm.envOr("SCSI_FORK_BLOCK", PINNED_BLOCK);
        if (blockNumber == 0) vm.createSelectFork(rpc);
        else vm.createSelectFork(rpc, blockNumber);
        // The block the PoC ran at: report it with the submission so triagers can reproduce.
        console2.log("fork block", block.number);
    }}
}}
"""


def _checksum(address: str) -> str:
    try:
        return _cast(["to-check-sum-address", address], timeout=30)
    except RuntimeError:
        return address


def _smoke_test(addresses: dict[str, str]) -> str:
    checks = "\n".join(f"        assertGt({name}.code.length, 0, \"{name} has code\");" for name in addresses)
    return f"""// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {{ScsiForkBase}} from "./ScsiForkBase.sol";

/// Proves the harness works: the fork is reachable and the audited contracts exist on it.
contract ScsiForkSmokeTest is ScsiForkBase {{
    function test_scsi_fork_reaches_contracts() public view {{
{checks}
    }}
}}
"""


def write_fork_harness(target_folder: Path, chain: str, block: int | None, addresses: dict[str, str],
                       interfaces: dict[str, str]) -> Path:
    """Create `fork-poc/` beside the sources. `addresses`: constant name -> address; `interfaces`:
    file name -> Solidity source."""
    project = target_folder / "fork-poc"
    (project / "test").mkdir(parents=True, exist_ok=True)
    (project / "src" / "interfaces").mkdir(parents=True, exist_ok=True)
    (project / "foundry.toml").write_text(FOUNDRY_TOML)
    if not (project / "lib" / "forge-std").exists():
        (project / "lib").mkdir(exist_ok=True)
        if not _forge_std(target_folder, project / "lib" / "forge-std"):
            raise RuntimeError("could not get forge-std for the fork harness")
    (project / "remappings.txt").write_text("forge-std/=lib/forge-std/src/\n")
    for name, source in interfaces.items():
        (project / "src" / "interfaces" / name).write_text(source)
    (project / "test" / "ScsiForkBase.sol").write_text(_base_contract(chain, block, addresses))
    (project / "test" / "ScsiForkSmoke.t.sol").write_text(_smoke_test(addresses))
    (project / "fork.json").write_text(json.dumps({
        "chain": chain, "pinned_block": block, "archive_rpc": archive_rpc(chain), "rpc_env": rpc_env(chain),
        "addresses": addresses, "run": "forge test --root <this folder> --match-path test/<PoC>.t.sol -vvv",
    }, indent=1) + "\n")
    return project


def interfaces_from_artifacts(root: Path) -> dict[str, str]:
    """`I<Name>.sol` for every contract compiled from the cloned sources (not libraries/tests)."""
    found: dict[str, str] = {}
    for artifact in sorted((root / "out").glob("*.sol/*.json")):
        try:
            data = json.loads(artifact.read_text())
        except (OSError, ValueError):
            continue
        source = str((data.get("metadata") or {}).get("settings", {}).get("compilationTarget", {}) or "")
        if not data.get("abi") or "lib/" in source or "test/" in source or "script/" in source:
            continue
        name = f"I{artifact.stem}"
        if f"{name}.sol" in found or not IDENTIFIER.match(name):
            continue
        try:
            found[f"{name}.sol"] = _cast(["interface", str(artifact), "-n", name], timeout=60) + "\n"
        except RuntimeError:
            continue
    return found


def check_harness(project: Path) -> tuple[bool, str]:
    """Run the smoke test in the sandbox (network on: it must reach the RPC)."""
    from scsi.targets.ingest import _run

    result = _run(["forge", "test", "--root", str(project), "--match-path", "test/ScsiForkSmoke.t.sol"],
                  cwd=project, timeout=900, sandboxed=True)
    return result.returncode == 0, (result.stdout + result.stderr)[-1500:]
