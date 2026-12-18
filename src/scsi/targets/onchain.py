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

A contract with no verified source (Sourcify, Etherscan, Routescan) is still
auditable from its bytecode: `bytecode/` holds the runtime code, the function
selectors resolved to signatures where a public database knows them, the
disassembly, the first storage slots and, when heimdall-rs is installed, its
decompilation (Solidity-like code and an ABI) and control-flow graph.

A bug-bounty program usually scopes several contracts that call each other. A
scope target (`ingest.from_scope`) gets one harness for all of them: a constant
and an interface per contract, verified or decompiled, so a PoC can span them.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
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


def _split_types(params: str) -> list[str]:
    """Top-level comma split of an ABI parameter list: "(uint256,address)[],bytes" -> 2 types."""
    types, depth, current = [], 0, ""
    for char in params:
        depth += (char == "(") - (char == ")")
        if char == "," and depth == 0:
            types.append(current)
            current = ""
        else:
            current += char
    return [t.strip() for t in types + [current] if t.strip()]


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
        types = _split_types(params[:-1] if params.endswith(")") else params)
        if any(t.startswith("(") for t in types):
            lines.append(f"    // {row['selector']} {signature} {row['mutability']}: takes a struct (tuple), "
                         "call with abi.encodeWithSelector")
            continue
        # Dynamic types need a data location in an external function's parameters.
        args = ", ".join(f"{t} calldata" if t.endswith("]") or t in ("bytes", "string") else t for t in types)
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
    decompiled = decompile(dest)
    (dest / "README.md").write_text(bytecode_readme(address, chain, rows, decompiled))
    return {"selectors": len(rows), "resolved": sum(bool(r["signatures"]) for r in rows),
            "decompiled": decompiled["decompiled"], "cfg": decompiled["cfg"], "rows": rows, "bytes": (len(code) - 2) // 2}


def heimdall_binary() -> str | None:
    """heimdall-rs on PATH, or where its installer (bifrost) puts it: the server's PATH often lacks ~/.bifrost/bin."""
    found = shutil.which("heimdall")
    if found:
        return found
    for candidate in (Path.home() / ".bifrost" / "bin" / "heimdall", Path.home() / ".cargo" / "bin" / "heimdall"):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def decompile(dest: Path, timeout: int = 900) -> dict:
    """`heimdall decompile` (decompiled/decompiled.sol + abi.json) and `heimdall cfg` (cfg/cfg.dot) of
    dest/runtime.hex, in the sandbox like every other tool. heimdall writes its config and signature cache
    under $HOME, so it gets a throwaway one: the sandbox keeps the real home read-only."""
    result = {"decompiled": False, "cfg": False, "error": None}
    heimdall = heimdall_binary()
    if not heimdall:
        result["error"] = "heimdall not installed"
        return result
    from scsi import sandbox

    home = Path(tempfile.mkdtemp(prefix="scsi-heimdall-"))
    try:
        for step, args in (("decompiled", ["decompile", "--include-sol"]), ("cfg", ["cfg"])):
            command = [heimdall, *args, str(dest / "runtime.hex"), "--default", "--color", "never",
                       "--output", str(dest / step)]
            try:
                run = sandbox.run(command, cwd=dest, writable=[home], env={"HOME": str(home)}, timeout=timeout,
                                  capture_output=True, text=True)
            except (OSError, subprocess.TimeoutExpired) as exc:
                result["error"] = f"heimdall {args[0]}: {exc}"
                continue
            produced = any((dest / step).glob("*.sol" if step == "decompiled" else "*.dot"))
            result[step] = run.returncode == 0 and produced
            if not result[step]:
                result["error"] = f"heimdall {args[0]} failed: {(run.stderr or run.stdout).strip()[-300:]}"
    finally:
        shutil.rmtree(home, ignore_errors=True)
    return result


def bytecode_readme(address: str, chain: str, rows: list[dict], decompiled: dict) -> str:
    """What the dump holds and how far to trust it: hunters read this before the code."""
    resolved = sum(bool(r["signatures"]) for r in rows)
    lines = [f"# {address} on {chain}: bytecode only", "",
             "No verified source exists for this contract (Sourcify, Etherscan, Routescan). Everything here is",
             "recovered from its deployed runtime bytecode.", "",
             f"- `runtime.hex`: the runtime bytecode ({len(rows)} external functions, {resolved} with known names).",
             "- `selectors.txt`: selectors, argument types, mutability and candidate signatures from a public "
             "database. Names are guesses: several candidates mean a collision.",
             "- `disassembly.txt`: opcodes with offsets. Cite offsets and selectors instead of source lines.",
             "- `storage.txt`: slots 0-15 and the EIP-1967 proxy slots at the latest block."]
    if decompiled.get("decompiled"):
        lines += ["- `decompiled/decompiled.sol`, `decompiled/abi.json`: heimdall-rs decompilation. APPROXIMATE: "
                  "it is reconstructed from opcodes, may not compile, and can get types, return values, storage "
                  "names and branch conditions wrong (it typed WETH's decimals() as bool). Confirm every claim "
                  "against the disassembly or, better, with a fork test."]
    if decompiled.get("cfg"):
        lines += ["- `cfg/cfg.dot`: heimdall-rs control-flow graph (Graphviz)."]
    if not decompiled.get("decompiled"):
        lines += ["", "Not decompiled: " + (decompiled.get("error") or "heimdall not installed") +
                  ". Install heimdall-rs (https://heimdall.rs) for readable pseudo-code."]
    lines += ["", "Only a passing fork PoC makes a bytecode finding Medium or above."]
    return "\n".join(lines) + "\n"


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


# Scope targets: several contracts in one harness ----------------------------

RESERVED_CONSTANTS = {"CHAIN", "PINNED_BLOCK"}  # declared by ScsiForkBase itself


def constant_name(label: str, used: set[str]) -> str:
    """UPPER_SNAKE Solidity constant for a contract label ("LendingPool", "Smart Contract - Vault"), unique in `used`."""
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", label or "")
    snake = re.sub(r"[^A-Za-z0-9]+", "_", snake).strip("_").upper()[:40].rstrip("_") or "CONTRACT"
    if snake[0].isdigit():
        snake = f"C_{snake}"
    name, n = snake, 2
    while name in used or name in RESERVED_CONSTANTS:
        name, n = f"{snake}_{n}", n + 1
    return name


def pascal_name(constant: str) -> str:
    return "".join(part.capitalize() for part in constant.split("_") if part) or "Contract"


def clone_contract_name(clone: Path) -> str | None:
    """The deployed contract's name, recorded by `forge clone` (or our explorer clone) in .clone.meta."""
    try:
        name = json.loads((clone / ".clone.meta").read_text()).get("targetContract")
    except (OSError, ValueError, AttributeError):
        return None
    return name if isinstance(name, str) and IDENTIFIER.match(name) else None


EVM_ORDER = ["london", "paris", "shanghai", "cancun", "prague", "osaka"]


def adopt_compiler_settings(harness: Path, clones: list[Path]) -> list[str]:
    """Carry the verified builds' via_ir and newest evm_version into the harness foundry.toml: code deployed
    with via_ir often does not compile without it (stack too deep), and newer opcodes need the newer EVM."""
    configs = [(c / "foundry.toml").read_text(errors="replace") for c in clones if (c / "foundry.toml").is_file()]
    if not configs:
        return []
    toml = harness / "foundry.toml"
    text, changed = toml.read_text(), []
    if any(re.search(r"(?m)^\s*via_ir\s*=\s*true", c) for c in configs) and "via_ir" not in text:
        # Same optimizer setting as the deployed build: via_ir code that compiled without the optimizer can hit
        # stack too deep with it (Derive v3's VerifiableApp), and vice versa.
        optimizer = {m for c in configs for m in re.findall(r"(?m)^\s*optimizer\s*=\s*(true|false)", c)}
        flag = optimizer.pop() if len(optimizer) == 1 else "true"
        text = text.replace('auto_detect_solc = true\n', f'auto_detect_solc = true\nvia_ir = true\noptimizer = {flag}\n', 1)
        changed.append(f"via_ir = true, optimizer = {flag}")
    versions = [m for c in configs for m in re.findall(r'(?m)^\s*evm_version\s*=\s*"(\w+)"', c) if m in EVM_ORDER]
    current = re.search(r'evm_version = "(\w+)"', text)
    newest = max(versions, key=EVM_ORDER.index) if versions else None
    if newest and current and current.group(1) in EVM_ORDER and EVM_ORDER.index(newest) > EVM_ORDER.index(current.group(1)):
        text = text.replace(current.group(0), f'evm_version = "{newest}"', 1)
        changed.append(f"evm_version = {newest}")
    toml.write_text(text)
    return changed


def merge_clone(clone: Path, harness: Path, folder: str) -> list[str]:
    """Copy a verified clone's sources into the harness as src/<folder>/ and return its remappings with a
    context (`src/<folder>/:prefix=src/<folder>/...`), so two clones that both remap `@openzeppelin/` (to
    different versions) still resolve their own imports. The harness compiles every file with a solc its
    pragma allows (auto_detect_solc)."""
    dest = harness / "src" / folder
    if (clone / "src").is_dir():
        shutil.copytree(clone / "src", dest, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".git"))
    lines = []
    remappings = clone / "remappings.txt"
    for line in (remappings.read_text().splitlines() if remappings.is_file() else []):
        prefix, _, path = line.strip().partition("=")
        if ":" in prefix or not path:
            continue
        if not path.startswith("src/"):
            # Verified builds keep their libraries inside the sources (src/lib/...) while the remapping still
            # says lib/...; keep it when that is where the library sits, so imports such as
            # openzeppelin-contracts/ or @sp1-contracts/ resolve in the harness.
            if (clone / path).exists() or not (clone / "src" / path).exists():
                continue  # forge-std and other libraries come from the harness's own lib/
            path = f"src/{path}"
        lines.append(f"src/{folder}/:{prefix}=src/{folder}/{path.removeprefix('src/')}")
    return lines


def clone_interface(clone: Path, contract: str | None, name: str) -> str | None:
    """`cast interface` of the deployed contract's artifact in the clone's own build (compiled with its exact
    settings; built here in the sandbox if the clone was not compiled yet)."""
    if not contract:
        return None
    if not (clone / "out").is_dir():
        from scsi.targets.ingest import _run

        _run(["forge", "build", "--skip", "test", "--skip", "script"], cwd=clone, timeout=1800, sandboxed=True)
    artifact = next(iter(sorted((clone / "out").glob(f"*.sol/{contract}.json"))), None) if (clone / "out").is_dir() else None
    if artifact is None:
        return None
    try:
        return _cast(["interface", str(artifact), "-n", name], timeout=60) + "\n"
    except RuntimeError:
        return None


def scope_readme(name: str, chain: str, entries: list[dict], context: str = "") -> str:
    """fork-poc/README.md of a scope target: what each constant is, where its code is and how far to trust it.
    Recon and the auditor read the project README as documentation."""
    lines = [f"# {name}: {len(entries)} in-scope contracts on {chain}", "",
             "One fork harness for the whole program scope, so a PoC can call every contract. Each contract has a",
             "constant in `test/ScsiForkBase.sol` and an interface in `src/interfaces/`.", "",
             "| Constant | Address | Code | Interface |", "|---|---|---|---|"]
    for e in entries:
        if e["source"] == "verified":
            code = f"verified `{e.get('contract') or '?'}` in `{e.get('sources')}`"
        else:
            code = f"bytecode only, `{e.get('bytecode')}`" + (" (decompiled, approximate)" if e.get("decompiled") else "")
        proxy = f" (proxy; implementation `{e['implementation']}` as `{e['constant']}_IMPL`)" if e.get("implementation") else ""
        lines.append(f"| `{e['constant']}` | `{e['address']}`{proxy} | {code} | `{e.get('interface') or '-'}` |")
    if any(e["source"] == "bytecode" for e in entries):
        lines += ["", "Bytecode-only contracts: read `bytecode/<address>/README.md` first. Decompiled code (heimdall-rs) is",
                  "approximate: types, return values and conditions can be wrong. Cite selectors and offsets, and confirm",
                  "every claim with a fork test."]
    lines += ["", "Write PoCs as `test/<ID>.t.sol` inheriting `ScsiForkBase` (local fork only; never broadcast)."]
    if context.strip():
        lines += ["", "## Program scope and rules", "", context.strip()]
    return "\n".join(lines) + "\n"


def check_harness(project: Path) -> tuple[bool, str]:
    """Run the smoke test in the sandbox (network on: it must reach the RPC)."""
    from scsi.targets.ingest import _run

    result = _run(["forge", "test", "--root", str(project), "--match-path", "test/ScsiForkSmoke.t.sol"],
                  cwd=project, timeout=900, sandboxed=True)
    return result.returncode == 0, (result.stdout + result.stderr)[-1500:]
