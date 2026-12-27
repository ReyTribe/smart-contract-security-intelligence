"""
Bring an audit target into a local, forge-buildable workspace.

Three ways in, mirroring how auditors actually receive code:

    github   clone a repo at a branch/tag/commit (the usual audit handoff)
    chain    pull verified source for a deployed address with `forge clone`
             (Sourcify full or partial match, no key; Etherscan v2 first when
             ETHERSCAN_API_KEY is set; Routescan, keyless, for Avalanche and
             mainnet), and follow EIP-1967 proxies to their implementation.
             Without verified source anywhere, the bytecode (onchain.py).
    scope    several addresses of one bug-bounty program on one chain, with
             one fork harness for all of them (from_scope)
    upload   a zip of the project (extracted defensively)

Every target lands in data/targets/<id>/ with a target.json describing its
origin, so a report can always name exactly what was audited.
"""

import json
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.request
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from scsi.config import PROJECT_ROOT
from scsi.fileio import write_json


# Fetched targets live outside the repo (SCSI_HOME, default ~/.scsi): headless audits write
# into them, and Claude Code asks for approval on writes under a path segment with a trailing
# space (this repo sits in "engineering excel /"), which an unattended run cannot give.
SCSI_HOME = Path(os.environ.get("SCSI_HOME", Path.home() / ".scsi")).expanduser()
TARGETS_ROOT = SCSI_HOME / "targets"
# Targets fetched before the move stay readable where they are.
LEGACY_TARGETS_ROOT = PROJECT_ROOT / "data" / "targets"
ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
GITHUB_RE = re.compile(r"^https://(github\.com|gitlab\.com|bitbucket\.org)/[\w.-]+/[\w.-]+?(\.git)?/?$")
REF_RE = re.compile(r"^\w[\w./-]{0,99}$")  # never starts with "-" (git would read an option) or "."
ZERO_ADDRESS = "0x" + "0" * 40

# Public RPCs used only to read a proxy's implementation slot. Override with
# SCSI_RPC_<CHAIN> (e.g. SCSI_RPC_MAINNET) for reliability.
PUBLIC_RPC = {
    "mainnet": "https://ethereum-rpc.publicnode.com",
    "optimism": "https://optimism-rpc.publicnode.com",
    "arbitrum": "https://arbitrum-one-rpc.publicnode.com",
    "base": "https://base-rpc.publicnode.com",
    "polygon": "https://polygon-bor-rpc.publicnode.com",
    "bsc": "https://bsc-rpc.publicnode.com",
    "avalanche": "https://avalanche-c-chain-rpc.publicnode.com",
    "celo": "https://forno.celo.org",
    "gnosis": "https://gnosis-rpc.publicnode.com",
}


class TargetError(RuntimeError):
    pass


@dataclass
class Target:
    id: str
    kind: str
    origin: str
    root: str
    created_at: str
    ref: str | None = None
    commit: str | None = None
    chain: str | None = None
    implementation: str | None = None
    fork_block: int | None = None      # chain targets: block pinned for fork PoCs (onchain.py)
    source: str | None = None          # chain targets: "verified" or "bytecode" (no verified source anywhere)
    framework: str | None = None
    build_ok: bool | None = None
    build_log: str | None = None
    notes: list[str] = field(default_factory=list)

    def save(self) -> None:
        # Write then rename: the API lists targets while ingest jobs are still saving them.
        write_json(_folder(self.id) / "target.json", asdict(self))


# Every git call on untrusted repositories: symlinks are checked out as plain files (a link to ~/.zshrc
# could otherwise be written through), no `ext::` transport, no `file://` submodules (a submodule could
# otherwise pull local repositories in), no implicitly discovered bare repository.
GIT_SAFE = ["-c", "core.symlinks=false", "-c", "protocol.ext.allow=never", "-c", "protocol.file.allow=user",
            "-c", "safe.bareRepository=explicit"]


# Never imported from a target: someone else's audit results, and agent configuration (skills, agents,
# commands, MCP servers) that Claude Code would load from the audited folder as instructions.
# CLAUDE.md / AGENTS.md stay: they are project documentation the auditor reads as data.
SHIPPED_DROP = (".scsi-audit*", ".claude", ".mcp.json")


def _shipped_drop(name: str) -> bool:
    return name.startswith(".scsi-audit") or name in {".claude", ".mcp.json"}


def _drop_shipped_audits(src: Path) -> None:
    """A repository or zip may ship its own .scsi-audit folder or agent configuration; ours must start clean."""
    for found in sorted((f for pattern in SHIPPED_DROP for f in src.rglob(pattern)), reverse=True):
        if found.is_dir() and not found.is_symlink():
            shutil.rmtree(found, ignore_errors=True)
        else:
            found.unlink(missing_ok=True)


def _run(command: list[str], cwd: Path | None = None, timeout: int = 900,
         sandboxed: bool = False, env: dict | None = None) -> subprocess.CompletedProcess:
    """`sandboxed` for anything that executes the project's code (builds, installs): see scsi.sandbox."""
    if command[0] == "git":
        command = ["git", *GIT_SAFE, *command[1:]]
    try:
        if sandboxed and cwd is not None:
            from scsi import sandbox
            return sandbox.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
        return subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as exc:
        raise TargetError(f"{command[0]} is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise TargetError(f"{' '.join(command[:2])} timed out after {timeout}s") from exc


def _new_dir(target_id: str) -> Path:
    base = TARGETS_ROOT / target_id
    if base.exists():
        raise TargetError(f"target {target_id} already exists at {base}")
    base.mkdir(parents=True)
    return base


def _target_id(prefix: str, name: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40]
    return f"{prefix}-{slug}-{stamp}"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# GitHub -----------------------------------------------------------------

def from_github(url: str, ref: str | None = None, target_id: str | None = None) -> Target:
    if not GITHUB_RE.match(url):
        raise TargetError("expected https://github.com/<owner>/<repo> (also gitlab/bitbucket)")
    if ref and not REF_RE.match(ref):
        raise TargetError("invalid ref")
    name = url.rstrip("/").removesuffix(".git").rsplit("/", 1)[-1]
    base = _new_dir(target_id or _target_id("gh", name))
    src = base / "src"

    clone = _run(["git", "clone", "--recurse-submodules", "--", url, str(src)], timeout=1800)
    if clone.returncode != 0:
        raise TargetError(f"git clone failed: {clone.stderr[-800:]}")
    if ref:
        checkout = _run(["git", "checkout", "--quiet", ref], cwd=src)
        if checkout.returncode != 0:
            raise TargetError(f"git checkout {ref} failed: {checkout.stderr[-500:]}")
        _run(["git", "submodule", "update", "--init", "--recursive"], cwd=src, timeout=1800)
    commit = _run(["git", "rev-parse", "HEAD"], cwd=src).stdout.strip() or None
    _drop_shipped_audits(src)
    failed: list[str] = []
    repaired = repair_empty_submodules(src, failed=failed)

    root = find_project_root(src)
    target = Target(id=base.name, kind="github", origin=url, root=str(root), created_at=_now(),
                    ref=ref, commit=commit)
    if repaired:
        target.notes.append(f"re-cloned empty submodules: {', '.join(repaired)}")
    if failed:
        target.notes.append(f"could not fetch submodules (network or GitHub error): {', '.join(failed)}")
    prepare(target)
    return target


def git_head(repo: Path) -> str:
    return _run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip()


def move_checkout(repo: Path, ref: str = "") -> str:
    """Fetch and check out `ref` (default: the remote's default branch) in an existing
    clone, with its submodules. Returns the new HEAD commit."""
    fetch = _run(["git", "fetch", "--quiet", "--tags", "origin"], cwd=repo, timeout=1800)
    if fetch.returncode != 0:
        raise TargetError(f"git fetch failed: {fetch.stderr[-500:]}")
    if not ref:
        _run(["git", "remote", "set-head", "origin", "--auto"], cwd=repo)
        ref = "origin/HEAD"
    elif _run(["git", "rev-parse", "--verify", "--quiet", f"origin/{ref}"], cwd=repo).returncode == 0:
        ref = f"origin/{ref}"   # a branch name: use the fetched remote branch, not a stale local one
    checkout = _run(["git", "checkout", "--quiet", "--detach", ref], cwd=repo)
    if checkout.returncode != 0:
        raise TargetError(f"git checkout {ref} failed: {checkout.stderr[-500:]}")
    _run(["git", "submodule", "update", "--init", "--recursive"], cwd=repo, timeout=1800)
    return git_head(repo)


SUBMODULE_RE = re.compile(r'\[submodule "[^"]*"\]\s*path\s*=\s*(\S+)\s*url\s*=\s*(\S+)', re.MULTILINE)


def repair_empty_submodules(repo: Path, before: str | None = None, failed: list[str] | None = None,
                            pins: dict[str, str] | None = None) -> list[str]:
    """
    Submodules sometimes check out as a bare `.git` pointer with no files
    (seen in the Cap contest repo). Clone those directly from their URL.
    `before` (ISO date) is used when no commit is pinned: take the library as it
    was on that date rather than its current default branch. Paths that could
    not be fetched (after one retry) are appended to `failed`. `pins` maps a
    submodule path to its commit when the repo itself has no git history (a zip).
    """
    gitmodules = repo / ".gitmodules"
    if not gitmodules.exists():
        return []
    repaired = []
    for path, url in SUBMODULE_RE.findall(gitmodules.read_text(errors="replace")):
        folder = (repo / path).resolve()
        if repo.resolve() not in folder.parents or not GITHUB_RE.match(url.removesuffix(".git") + ".git"):
            continue
        contents = [p.name for p in folder.iterdir()] if folder.exists() else []
        if contents and contents != [".git"]:
            continue
        for _attempt in range(2):
            if folder.exists():
                shutil.rmtree(folder)
            if _clone_at_pinned_commit(repo, path, url, folder, before, (pins or {}).get(path)):
                repaired.append(path)
                break
        else:
            if failed is not None:
                failed.append(path)
    return repaired


def _pinned_commit(repo: Path, path: str) -> str | None:
    """The commit the superproject records for a submodule (its gitlink)."""
    result = _run(["git", "-C", str(repo), "ls-tree", "HEAD", "--", path])
    parts = result.stdout.split()
    return parts[2] if result.returncode == 0 and len(parts) >= 3 and parts[1] == "commit" else None


# Libraries whose default branch only compiles below Solidity 0.8; projects on 0.8 use this branch.
SOLC08_BRANCH = {"uniswap/v3-core": "0.8", "uniswap/v3-periphery": "0.8"}
PRAGMA_08_RE = re.compile(r"pragma\s+solidity\s+[^;]*0\.8\.")


def _uses_solc_08(repo: Path) -> bool:
    """Whether the project's own contracts target Solidity 0.8 (dependencies excluded)."""
    checked = 0
    for path in repo.rglob("*.sol"):
        if {"lib", "node_modules", "test", "tests"} & set(path.relative_to(repo).parts):
            continue
        if PRAGMA_08_RE.search(path.read_text(errors="replace")[:2000]):
            return True
        checked += 1
        if checked > 50:
            break
    return False


def _clone_at_pinned_commit(repo: Path, path: str, url: str, folder: Path, before: str | None = None,
                            commit: str | None = None) -> bool:
    """
    Check the submodule out at exactly the recorded commit: the library's
    default branch can have moved or reorganised files since (Covenant's
    OpenZeppelin did). With no recorded commit, take the last commit before
    `before` if given, else the default branch.
    """
    commit = commit or _pinned_commit(repo, path)
    slug = "/".join(url.removesuffix(".git").rstrip("/").split("/")[-2:]).lower()
    branch = ["-b", SOLC08_BRANCH[slug]] if commit is None and slug in SOLC08_BRANCH and _uses_solc_08(repo) else []
    if commit is None and before:
        if _run(["git", "clone", "-q", "--filter=blob:none", *branch, "--", url, str(folder)], timeout=3600).returncode != 0:
            return False
        # A chosen branch (Uniswap's 0.8) outranks release tags, which are cut from the old one.
        dated = ((None if branch else _release_before(folder, before))
                 or _run(["git", "rev-list", "-1", f"--before={before}", "HEAD"], cwd=folder).stdout.strip())
        return not dated or _run(["git", "checkout", "-q", dated], cwd=folder).returncode == 0
    if commit is None:
        return _run(["git", "clone", "--depth", "1", *branch, "--", url, str(folder)], timeout=1800).returncode == 0
    folder.mkdir(parents=True, exist_ok=True)
    steps = [["git", "init", "-q"], ["git", "remote", "add", "origin", url],
             ["git", "fetch", "-q", "--depth", "1", "origin", commit], ["git", "checkout", "-q", "FETCH_HEAD"]]
    if all(_run(step, cwd=folder, timeout=1800).returncode == 0 for step in steps):
        return True
    shutil.rmtree(folder, ignore_errors=True)  # server refused a by-commit fetch: full clone + checkout
    if _run(["git", "clone", "-q", "--", url, str(folder)], timeout=3600).returncode != 0:
        return False
    return _run(["git", "checkout", "-q", commit], cwd=folder).returncode == 0


STABLE_TAG_RE = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")


def _release_before(folder: Path, before: str) -> str | None:
    """
    The highest stable release tag (v5.7.0, not -rc) created before `before`. Projects pin
    releases, while a default branch between releases can already have renamed files
    (OpenZeppelin master in Nov 2026 said 5.7.0 but had dropped draft-IERC6093.sol).
    Highest version, not newest date: a 4.9.x backport tagged after 5.0 must not win.
    """
    try:
        cutoff = datetime.fromisoformat(before).replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None
    listing = _run(["git", "for-each-ref", "--format=%(refname:short) %(creatordate:unix)", "refs/tags"], cwd=folder).stdout
    best: tuple[tuple[int, ...], str] | None = None
    for line in listing.splitlines():
        tag, _, stamp = line.rpartition(" ")
        match = STABLE_TAG_RE.fullmatch(tag)
        if match and stamp.isdigit() and int(stamp) <= cutoff:
            candidate = (tuple(map(int, match.groups())), tag)
            best = max(best, candidate) if best else candidate
    return best[1] if best else None


def lockfile_pins(repo: Path, project: Path) -> dict[str, str]:
    """Exact library commits recorded by Foundry in foundry.lock (Foundry >= 1.0), keyed by the
    submodule path relative to `repo` (the folder holding .gitmodules)."""
    pins: dict[str, str] = {}
    for folder in dict.fromkeys([project, repo]):
        lock = folder / "foundry.lock"
        if not lock.is_file():
            continue
        try:
            entries = json.loads(lock.read_text())
        except (OSError, ValueError):
            continue
        for path, entry in (entries or {}).items():
            if not isinstance(entry, dict):
                continue
            rev = entry.get("rev") or next((v.get("rev") for v in entry.values() if isinstance(v, dict) and v.get("rev")), None)
            if not rev or not re.fullmatch(r"[0-9a-f]{7,40}", str(rev)):
                continue
            try:
                key = (folder / path).resolve().relative_to(repo.resolve()).as_posix()
            except ValueError:
                continue
            pins.setdefault(key, str(rev))
    return pins


# Libraries imported by name that projects often vendor via remappings without a .gitmodules
# entry (or whose entry was lost when the project was copied into a zip).
KNOWN_LIBRARIES = {
    "forge-std": "https://github.com/foundry-rs/forge-std",
    "ds-test": "https://github.com/dapphub/ds-test",
    "openzeppelin-contracts": "https://github.com/OpenZeppelin/openzeppelin-contracts",
    "openzeppelin-contracts-upgradeable": "https://github.com/OpenZeppelin/openzeppelin-contracts-upgradeable",
    "openzeppelin-foundry-upgrades": "https://github.com/OpenZeppelin/openzeppelin-foundry-upgrades",
    "solmate": "https://github.com/transmissions11/solmate",
    "solady": "https://github.com/Vectorized/solady",
    "permit2": "https://github.com/Uniswap/permit2",
    "v2-core": "https://github.com/Uniswap/v2-core",
    "v3-core": "https://github.com/Uniswap/v3-core",
    "v3-periphery": "https://github.com/Uniswap/v3-periphery",
    "v4-core": "https://github.com/Uniswap/v4-core",
    "v4-periphery": "https://github.com/Uniswap/v4-periphery",
    "prb-math": "https://github.com/PaulRBerg/prb-math",
    "erc4626-tests": "https://github.com/a16z/erc4626-tests",
    "halmos-cheatcodes": "https://github.com/a16z/halmos-cheatcodes",
    "chainlink-brownie-contracts": "https://github.com/smartcontractkit/chainlink-brownie-contracts",
}
LIB_REFERENCE_RE = re.compile(r"""(?:^|[=\s"'])(lib/[\w.-]+)""", re.MULTILINE)
# Import prefixes of well-known packages -> their lib/ folder, for projects whose remappings never name a
# library they import (Index Fun imported @openzeppelin/contracts-upgradeable with no remapping for it).
IMPORT_PACKAGES = {
    "@openzeppelin/contracts-upgradeable/": "openzeppelin-contracts-upgradeable",
    "@openzeppelin/contracts/": "openzeppelin-contracts",
    "@openzeppelin/foundry-upgrades/": "openzeppelin-foundry-upgrades",
    "forge-std/": "forge-std", "ds-test/": "ds-test", "solmate/": "solmate", "solady/": "solady",
    "permit2/": "permit2", "@uniswap/v2-core/": "v2-core", "@uniswap/v3-core/": "v3-core",
    "@uniswap/v3-periphery/": "v3-periphery", "@uniswap/v4-core/": "v4-core", "v4-core/": "v4-core",
    "@uniswap/v4-periphery/": "v4-periphery", "v4-periphery/": "v4-periphery", "@prb/math/": "prb-math",
    "@chainlink/contracts/": "chainlink-brownie-contracts",
}
IMPORT_RE = re.compile(r"""^\s*import\s[^;]*?["']([^"']+)["']""", re.MULTILINE)


def imported_libraries(project: Path) -> set[str]:
    """lib/<name> for every well-known package the project's own sources import."""
    found: set[str] = set()
    for source in project.rglob("*.sol"):
        if {"lib", "node_modules", "dependencies", "out", "cache"} & set(source.relative_to(project).parts):
            continue
        for target in IMPORT_RE.findall(source.read_text(errors="replace")):
            name = next((lib for prefix, lib in IMPORT_PACKAGES.items() if target.startswith(prefix)), None)
            if name:
                found.add(f"lib/{name}")
    return found


def fetch_known_libraries(project: Path, before: str | None, pins: dict[str, str] | None = None) -> list[str]:
    """Clone well-known libraries the project's remappings point at (lib/<name>) when that folder is
    missing or empty and no .gitmodules entry covers it. Returns the paths fetched."""
    referenced: set[str] = set()
    for config in ("remappings.txt", "foundry.toml"):
        if (project / config).is_file():
            referenced |= set(LIB_REFERENCE_RE.findall((project / config).read_text(errors="replace")))
    if (project / "lib").is_dir():
        referenced |= {f"lib/{d.name}" for d in (project / "lib").iterdir() if d.is_dir()}
    if not (project / "node_modules").is_dir():  # npm-installed packages already provide these imports
        referenced |= imported_libraries(project)
    fetched = []
    for path in sorted(referenced):
        url = KNOWN_LIBRARIES.get(path.split("/", 1)[1])
        folder = project / path
        if url is None or (folder.exists() and any(p.name != ".git" for p in folder.iterdir())):
            continue
        pin = (pins or {}).get(path) or _companion_release(project, path)
        for _attempt in range(2):  # a dropped connection mid-checkout leaves only .git: clear it and retry once
            shutil.rmtree(folder, ignore_errors=True)
            if _clone_at_pinned_commit(project, path, url, folder, before, pin):
                fetched.append(path)
                break
        else:
            shutil.rmtree(folder, ignore_errors=True)
    return fetched


# Libraries released in lockstep: one must be at the same release as the other. A date guess can land
# between releases (contracts-upgradeable's main had dropped ReentrancyGuardUpgradeable before 5.5).
COMPANIONS = {"lib/openzeppelin-contracts-upgradeable": "lib/openzeppelin-contracts",
              "lib/openzeppelin-contracts": "lib/openzeppelin-contracts-upgradeable"}


def _companion_release(project: Path, path: str) -> str | None:
    """The release tag (v5.4.0) of the companion library already in the project, if any."""
    companion = COMPANIONS.get(path)
    manifest = project / companion / "package.json" if companion else None
    if manifest is None or not manifest.is_file():
        return None
    try:
        version = json.loads(manifest.read_text()).get("version", "")
    except ValueError:
        return None
    return f"v{version}" if re.fullmatch(r"\d+\.\d+\.\d+(-[\w.]+)?", version) else None


def upstream_pins(root: Path, folder_name: str, before: str | None, workdir: Path) -> tuple[str, dict[str, str]] | None:
    """
    A GitHub "Download ZIP" has no submodule commits, but its folder is named
    <repo>-<branch> and its README usually links the repo. Find that link, read
    the repo's submodule commits as of the zip's date, and return (url, pins).
    """
    texts = [f.read_text(errors="replace") for f in [*root.glob("README*.md"), root / "package.json"] if f.is_file()]
    links = re.findall(r"github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?=[/)\]\s\"'#?]|$)", "\n".join(texts))
    for owner, name in dict.fromkeys(links):
        if not (folder_name == name or folder_name.startswith(name + "-")):
            continue
        url, branch = f"https://github.com/{owner}/{name}", folder_name[len(name) + 1:] or None
        clone = workdir / "upstream"
        shutil.rmtree(clone, ignore_errors=True)
        base = ["git", "clone", "-q", "--filter=blob:none", "--no-checkout"]
        if not ((branch and _run([*base, "-b", branch, "--", url, str(clone)], timeout=600).returncode == 0)
                or _run([*base, "--", url, str(clone)], timeout=600).returncode == 0):
            continue
        commit = (before and _run(["git", "rev-list", "-1", f"--before={before}", "HEAD"], cwd=clone).stdout.strip()) or "HEAD"
        tree = _run(["git", "ls-tree", "-r", commit], cwd=clone).stdout
        shutil.rmtree(clone, ignore_errors=True)
        pins = {parts[3]: parts[2] for line in tree.splitlines()
                if len(parts := line.split(None, 3)) == 4 and parts[1] == "commit"}
        if pins:
            return url, pins
    return None


# On-chain ---------------------------------------------------------------

def from_chain(address: str, chain: str = "mainnet", target_id: str | None = None,
               follow_proxy: bool = True) -> Target:
    if not ADDRESS_RE.match(address):
        raise TargetError("expected a 0x-prefixed 20-byte address")
    if not re.fullmatch(r"[a-z0-9-]{2,30}", chain):
        raise TargetError("invalid chain name")
    from scsi.targets import onchain

    base = _new_dir(target_id or _target_id(chain, address[:10]))
    target = Target(id=base.name, kind="chain", origin=address, chain=chain, root=str(base / "contract"),
                    created_at=_now())
    target.fork_block = onchain.pin_block(chain)

    implementation = proxy_implementation(address, chain) if follow_proxy else None
    addresses = {"TARGET": address}
    if implementation:
        target.implementation = implementation
        addresses["IMPLEMENTATION"] = implementation
        target.notes.append(f"{address} is an EIP-1967 proxy; implementation {implementation} cloned too")
        audited, main_dir = implementation, base / "implementation"
        _clone_or_bytecode(address, chain, base / "proxy", target, base)
    else:
        audited, main_dir = address, base / "contract"
    verified = _clone_or_bytecode(audited, chain, main_dir, target, base)
    target.source = "verified" if verified else "bytecode"
    if verified:
        target.root = str(main_dir)
        prepare(target)
    interfaces = onchain.interfaces_from_artifacts(main_dir) if verified else {}
    for name in (base / "fork-poc" / "src" / "interfaces").glob("*.sol") if not verified else []:
        interfaces[name.name] = name.read_text()  # recovered from bytecode by _clone_or_bytecode
    harness = onchain.write_fork_harness(base, chain, target.fork_block, addresses, interfaces)
    if not verified:
        target.root = str(harness)  # the harness, with the bytecode dump inside, is the project to audit
        prepare(target)
    ok, log = onchain.check_harness(harness)
    if not ok:
        target.notes.append(f"fork harness fork-poc/: smoke test FAILED, so PoCs need a working {chain} RPC: {log[-300:]}")
    elif onchain.archive_rpc(chain):
        target.notes.append(f"fork harness fork-poc/: smoke test passed; PoCs fork {chain} at block {target.fork_block}")
    else:
        target.notes.append(f"fork harness fork-poc/: smoke test passed; PoCs fork the latest {chain} block (public RPCs "
                            f"keep no history: set {onchain.rpc_env(chain)} to an archive RPC to pin block "
                            f"{target.fork_block})")
    target.save()
    return target


MAX_SCOPE_CONTRACTS = 25


def from_scope(contracts: list[tuple[str, str]], chain: str, name: str = "scope", target_id: str | None = None,
               follow_proxy: bool = True, context: str = "") -> Target:
    """
    Several deployed contracts of one program as one target: `contracts` is (address, label) pairs on
    `chain`. Each is cloned (or dumped from bytecode) under contracts/<address>/, verified sources are
    copied into the harness as fork-poc/src/<Name>/ (context remappings keep their imports apart), and
    fork-poc/ gets a constant and an interface per contract so one PoC can call all of them. The harness
    is the project to audit; `context` (the program's scope rules) goes into its README.
    """
    from scsi.targets import onchain

    if not re.fullmatch(r"[a-z0-9-]{2,30}", chain):
        raise TargetError("invalid chain name")
    unique: dict[str, str] = {}
    for address, label in contracts:
        if not ADDRESS_RE.match(address or ""):
            raise TargetError(f"not an address: {address!r}")
        unique.setdefault(address.lower(), label or "")
    if not unique:
        raise TargetError("no contract addresses to fetch")
    if len(unique) > MAX_SCOPE_CONTRACTS:
        raise TargetError(f"at most {MAX_SCOPE_CONTRACTS} contracts per scope target")

    base = _new_dir(target_id or _target_id("scope", name))
    harness = base / "fork-poc"
    target = Target(id=base.name, kind="chain", origin=",".join(unique), chain=chain, root=str(harness),
                    created_at=_now())
    target.fork_block = onchain.pin_block(chain)
    constants: dict[str, str] = {}
    interfaces: dict[str, str] = {}
    remappings: list[str] = []
    entries: list[dict] = []
    clones: list[Path] = []
    for address, label in unique.items():
        implementation = proxy_implementation(address, chain) if follow_proxy else None
        audited = implementation or address
        clone = base / "contracts" / audited
        provisional = onchain.constant_name(label or f"C_{address[2:8]}", set(constants))
        interface = "I" + onchain.pascal_name(provisional)
        verified = _clone_or_bytecode(audited, chain, clone, target, base, interface=interface)
        contract_name = onchain.clone_contract_name(clone) if verified else None
        constant = onchain.constant_name(label or contract_name or f"C_{address[2:8]}", set(constants))
        constants[constant] = address
        if implementation:
            constants[onchain.constant_name(f"{constant}_IMPL", set(constants))] = implementation
            target.notes.append(f"{address} is an EIP-1967 proxy; implementation {implementation} audited")
        entry = {"constant": constant, "address": address, "implementation": implementation, "label": label,
                 "contract": contract_name, "source": "verified" if verified else "bytecode"}
        if verified:
            folder = onchain.pascal_name(constant)
            clones.append(clone)
            remappings += onchain.merge_clone(clone, harness, folder)
            entry["sources"] = f"src/{folder}/"
            found = onchain.clone_interface(clone, contract_name, "I" + folder)
            if found:
                interfaces[f"I{folder}.sol"] = found
                entry["interface"] = f"src/interfaces/I{folder}.sol"
            else:
                target.notes.append(f"{address}: no ABI from the verified build, so no interface (call by selector)")
        else:
            dump = harness / "bytecode" / audited
            entry["bytecode"] = f"bytecode/{audited}/"
            entry["decompiled"] = (dump / "decompiled" / "decompiled.sol").exists()
            entry["interface"] = f"src/interfaces/{interface}.sol"
            interfaces[f"{interface}.sol"] = (harness / "src" / "interfaces" / f"{interface}.sol").read_text()
        entries.append(entry)

    sources = {e["source"] for e in entries}
    target.source = sources.pop() if len(sources) == 1 else "mixed"
    onchain.write_fork_harness(base, chain, target.fork_block, constants, interfaces)
    settings = onchain.adopt_compiler_settings(harness, clones)
    if settings:
        target.notes.append(f"harness compiler settings from the verified builds: {', '.join(settings)}")
    if remappings:
        with (harness / "remappings.txt").open("a") as out:
            out.write("".join(line + "\n" for line in remappings))
    (harness / "scope.json").write_text(json.dumps({"chain": chain, "contracts": entries}, indent=1) + "\n")
    (harness / "README.md").write_text(onchain.scope_readme(name, chain, entries, context))
    prepare(target)
    ok, log = onchain.check_harness(harness)
    target.notes.append(f"scope target: {len(unique)} contracts on {chain} in one fork harness "
                        f"({sum(e['source'] == 'verified' for e in entries)} verified, "
                        f"{sum(e['source'] == 'bytecode' for e in entries)} bytecode-only); see fork-poc/README.md")
    target.notes.append("fork harness fork-poc/: smoke test " + ("passed" if ok else f"FAILED: {log[-300:]}"))
    target.save()
    return target


def _clone_or_bytecode(address: str, chain: str, dest: Path, target: Target, base: Path,
                       interface: str | None = None) -> bool:
    """Verified source when Sourcify/Etherscan/Routescan has it; otherwise the bytecode dump, with a
    selector interface named `interface` in fork-poc/src/interfaces. True if verified."""
    from scsi.targets import onchain

    try:
        _forge_clone(address, chain, dest, target)
        return True
    except TargetError as exc:
        reason = str(exc)[-200:]
    try:
        _explorer_clone(address, chain, dest, target)
        return True
    except TargetError as exc:
        reason += f"; {str(exc)[-150:]}"
    shutil.rmtree(dest, ignore_errors=True)
    name = "TARGET" if address.lower() == target.origin.lower() else "IMPLEMENTATION"
    dump = base / "fork-poc" / "bytecode" / address.lower()
    try:
        info = onchain.bytecode_dump(address, chain, dump)
    except RuntimeError as exc:
        raise TargetError(f"{address}: no verified source ({reason}) and the bytecode could not be read: {exc}") from exc
    (base / "fork-poc" / "src" / "interfaces").mkdir(parents=True, exist_ok=True)
    interface = interface or f"I{name.title()}{address[2:8]}"
    (base / "fork-poc" / "src" / "interfaces" / f"{interface}.sol").write_text(
        onchain.interface_from_selectors(interface, info["rows"]))
    decompiler = ("decompiled with heimdall-rs into fork-poc/bytecode/" + address.lower() + "/decompiled/ (approximate "
                  "code: confirm against the disassembly and with fork tests)" if info["decompiled"] else
                  "not decompiled: install heimdall-rs for readable pseudo-code")
    target.notes.append(f"{address} has no verified source: auditing its bytecode ({info['bytes']} bytes, "
                        f"{info['selectors']} functions, {info['resolved']} with known names; {decompiler}), "
                        "in fork-poc/bytecode/")
    return False


def _forge_clone(address: str, chain: str, dest: Path, target: Target) -> None:
    """Etherscan v2 (when ETHERSCAN_API_KEY is set), then Sourcify (full and partial matches)."""
    key = os.environ.get("ETHERSCAN_API_KEY")
    errors = []
    for source in (["etherscan", "sourcify"] if key else ["sourcify"]):
        shutil.rmtree(dest, ignore_errors=True)
        command = ["forge", "clone", address, str(dest), "--chain", chain, "--no-git", "--keep-directory-structure",
                   "--source", source]  # with a key, forge reads ETHERSCAN_API_KEY (not visible in `ps`)
        result = _run(command, timeout=600)
        # forge clone compiles after downloading; a compile failure (often missing
        # remappings) still leaves usable sources, which prepare() can repair.
        downloaded = dest.exists() and any(dest.rglob("*.sol"))
        if result.returncode != 0 and downloaded:
            target.notes.append(f"forge clone of {address} downloaded sources but did not compile; repairing")
            return
        if result.returncode == 0:
            target.notes.append(f"cloned {address} via {source}")
            return
        errors.append(f"{source.title()}: {result.stderr.strip()[-300:]}")
    hint = "" if key else " Set ETHERSCAN_API_KEY to try Etherscan too."
    raise TargetError(f"forge clone failed for {address}: {' | '.join(errors)}{hint}")


# Etherscan-compatible explorers that answer without an API key. Routescan serves Snowtrace (Avalanche)
# and Ethereum; Etherscan v2's free tier stopped covering Avalanche, so this is how its verified code is
# reached without a paid key. Chain names as in PUBLIC_RPC.
KEYLESS_EXPLORERS = {
    "avalanche": "https://api.routescan.io/v2/network/mainnet/evm/43114/etherscan/api",
    "mainnet": "https://api.routescan.io/v2/network/mainnet/evm/1/etherscan/api",
}


def explorer_sources(source_code: str, contract_name: str) -> dict[str, str]:
    """Files of an Etherscan-style `getsourcecode` answer: standard JSON input (wrapped in {{ }}), a
    {path: {content}} map, or one flattened file."""
    text = source_code.strip()
    if text.startswith("{{") and text.endswith("}}"):
        text = text[1:-1]
    if text.startswith("{"):
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if isinstance(data, dict):
            files = data.get("sources", data)
            found = {path: entry.get("content", "") for path, entry in files.items()
                     if isinstance(entry, dict) and isinstance(entry.get("content"), str)}
            if found:
                return found
    name = contract_name if re.fullmatch(r"[A-Za-z_]\w{0,80}", contract_name or "") else "Contract"
    return {f"{name}.sol": source_code}


def _safe_relative(path: str) -> Path | None:
    """A source path from an explorer, kept inside the destination (no absolute paths, no "..")."""
    parts = [p for p in path.replace("\\", "/").split("/") if p not in {"", "."}]
    if not parts or any(p == ".." or p.startswith("-") for p in parts) or ":" in parts[0]:
        return None
    return Path(*parts)


def _explorer_clone(address: str, chain: str, dest: Path, target: Target) -> None:
    """Verified source from a keyless Etherscan-compatible explorer, laid out like `forge clone`:
    src/<original paths>, a remapping per top-level folder, the compiler settings in foundry.toml."""
    api = KEYLESS_EXPLORERS.get(chain)
    if api is None:
        raise TargetError(f"no keyless explorer for {chain}")
    url = f"{api}?module=contract&action=getsourcecode&address={address}"
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "scsi-ingest"})
        with urllib.request.urlopen(request, timeout=60) as response:
            data = json.loads(response.read(50 * 1024 * 1024))
    except (OSError, ValueError, urllib.error.URLError) as exc:
        raise TargetError(f"Routescan: {exc}") from exc
    entry = (data.get("result") or [{}])[0] if isinstance(data.get("result"), list) else {}
    if not entry.get("SourceCode"):
        raise TargetError("Routescan: not verified")
    files = explorer_sources(entry["SourceCode"], entry.get("ContractName", ""))
    shutil.rmtree(dest, ignore_errors=True)
    tops = set()
    for path, content in files.items():
        relative = _safe_relative(path)
        if relative is None:
            continue
        (dest / "src" / relative).parent.mkdir(parents=True, exist_ok=True)
        (dest / "src" / relative).write_text(content)
        if len(relative.parts) > 1:
            tops.add(relative.parts[0])
    version = re.search(r"\d+\.\d+\.\d+", entry.get("CompilerVersion", ""))
    lines = ["# Verified source from Routescan, cloned by SCSI.", "[profile.default]", 'src = "src"', 'out = "out"',
             'libs = ["lib"]', "auto_detect_remappings = false"]
    if version:
        lines.append(f'solc_version = "{version.group(0)}"')
    if entry.get("OptimizationUsed") == "1":
        lines += ["optimizer = true", f"optimizer_runs = {int(entry.get('Runs') or 200)}"]
    evm = str(entry.get("EVMVersion") or "").lower()
    if re.fullmatch(r"[a-z]+", evm) and evm != "default":
        lines.append(f'evm_version = "{evm}"')
    (dest / "foundry.toml").write_text("\n".join(lines) + "\n")
    (dest / "remappings.txt").write_text("".join(f"{top}/=src/{top}/\n" for top in sorted(tops)))
    (dest / ".clone.meta").write_text(json.dumps({"address": address.lower(), "targetContract": entry.get("ContractName"),
                                                  "source": "routescan", "chain": chain}))
    target.notes.append(f"cloned {address} via Routescan (keyless explorer)")


def proxy_implementation(address: str, chain: str) -> str | None:
    rpc = os.environ.get(f"SCSI_RPC_{chain.upper().replace('-', '_')}") or PUBLIC_RPC.get(chain)
    if not rpc:
        return None
    result = _run(["cast", "implementation", address, "--rpc-url", rpc], timeout=60)
    found = result.stdout.strip().lower() if result.returncode == 0 else ""
    if ADDRESS_RE.match(found) and found != ZERO_ADDRESS:
        return found
    return None


# Upload -----------------------------------------------------------------

MAX_UPLOAD_BYTES = 200 * 1024 * 1024
# Generated or re-fetchable folders: not extracted and not counted toward the size limit
# (Fluid's zip was 912 MB, 902 MB of it deployment records; dependencies come back via
# submodule repair or npm install, and builds are redone).
UPLOAD_SKIP_DIRS = {"node_modules", ".git", "deployments", "out", "cache", "cache_forge", "artifacts", "broadcast",
                    "typechain", "typechain-types", "coverage", "crytic-export", ".deps"}


def from_upload(zip_path: str | Path, name: str = "upload", target_id: str | None = None) -> Target:
    zip_path = Path(zip_path)
    base = _new_dir(target_id or _target_id("up", name))
    src = base / "src"
    src.mkdir()
    with zipfile.ZipFile(zip_path) as archive:
        total, skipped_bytes, kept = 0, 0, []
        skipped_dirs: set[str] = set()
        # GitHub's "Download ZIP" stamps every file with the last commit's date.
        newest = max((m.date_time for m in archive.infolist()), default=None)
        for member in archive.infolist():
            path = Path(member.filename)
            # Untrusted archive: no absolute paths, no "..", no symlinks.
            if path.is_absolute() or ".." in path.parts or (member.external_attr >> 16) & 0o170000 == 0o120000:
                raise TargetError(f"unsafe path in archive: {member.filename}")
            skip = next((part for part in path.parts[:-1] if part in UPLOAD_SKIP_DIRS), None)
            if skip is None and path.name == ".git":
                skip = ".git"  # a gitdir file would point git at attacker-chosen config
            if skip is None:
                skip = next((part for part in path.parts if _shipped_drop(part)), None)
            if skip:
                skipped_bytes += member.file_size
                skipped_dirs.add(skip)
                continue
            total += member.file_size
            if total > MAX_UPLOAD_BYTES:
                raise TargetError(f"archive too large when extracted (over {MAX_UPLOAD_BYTES // 2**20} MB of source "
                                  f"after skipping {', '.join(sorted(UPLOAD_SKIP_DIRS))})")
            kept.append(member)
        archive.extractall(src, members=kept)
    root = find_project_root(src)
    target = Target(id=base.name, kind="upload", origin=f"{name}.zip" if name != "upload" else zip_path.name, root=str(root), created_at=_now())
    if skipped_dirs:
        target.notes.append(f"skipped generated folders in the zip ({', '.join(sorted(skipped_dirs))}; "
                            f"{skipped_bytes / 2**20:.0f} MB)")
    # GitHub's "Download ZIP" leaves submodules (lib/forge-std, ...) as empty
    # folders. With no git history the pinned commits are unknown, so each
    # library is taken as it was on the zip's newest file date.
    before = "{:04d}-{:02d}-{:02d}T{:02d}:{:02d}:{:02d}".format(*newest) if newest else None
    failed: list[str] = []
    # The project (foundry.toml) can sit below the repository root that holds .gitmodules, whose
    # paths are then relative to that root (Fluid: fluid-contracts/lib/forge-std).
    repo = next((d for d in [root, *root.parents] if (d / ".gitmodules").exists() and (d == src or src in d.parents)), root)
    locked = lockfile_pins(repo, root)  # the project's own record of exact versions: trusted first
    upstream = upstream_pins(repo, repo.name, before, base) if (repo / ".gitmodules").exists() else None
    pins = {**(upstream[1] if upstream else {}), **locked}
    repaired = repair_empty_submodules(repo, before, failed, pins)
    if repaired:
        sources = {"foundry.lock": [p for p in repaired if p in locked],
                   f"the commits {upstream[0]} pinned" if upstream else "linked repo": [p for p in repaired if p not in locked and upstream and p in upstream[1]],
                   f"a date guess ({before or 'default branch'})": [p for p in repaired if p not in pins]}
        detail = "; ".join(f"from {how}: {', '.join(paths)}" for how, paths in sources.items() if paths)
        target.notes.append(f"fetched empty submodules ({detail})")
    prefix = "" if root == repo else root.relative_to(repo).as_posix() + "/"
    project_pins = {k.removeprefix(prefix): v for k, v in pins.items()}  # keyed like lib/forge-std
    known = fetch_known_libraries(root, before, project_pins)
    if known:
        target.notes.append(f"fetched libraries the remappings use but no submodule declares: {', '.join(known)}")
    if failed:
        target.notes.append(f"could not fetch submodules (network or GitHub error): {', '.join(failed)}; "
                            "fetch again, or audit from the GitHub link, which pins exact library versions")
    prepare(target)
    return target


# Preparing a buildable project ----------------------------------------

NATIVE_MANIFESTS = ("Cargo.toml", "go.mod", "Move.toml", "Scarb.toml", "Anchor.toml")
TEST_PARTS = {"test", "tests", "testdata", "test_contracts", "test-contracts", "integration_tests", "fixtures",
              "examples", "mocks", "node_modules"}


def native_with_test_solidity(src: Path) -> bool:
    """A Rust, Go, Move or Cairo project at the repo root whose only Solidity build is a test fixture
    (conflux-rust ships tests/test_contracts with a hardhat config, plus interface-only .sol files for its
    built-in contracts): the project is the native code, not those contracts."""
    if not any((src / name).exists() for name in NATIVE_MANIFESTS):
        return False
    markers = [p for name in ("foundry.toml", "hardhat.config.ts", "hardhat.config.js", "truffle-config.js")
               for p in src.rglob(name) if "node_modules" not in p.parts]
    return all(TEST_PARTS & set(p.relative_to(src).parts[:-1]) for p in markers)


def find_project_root(src: Path) -> Path:
    """The shallowest folder holding foundry.toml / hardhat config, else src. A native project whose only
    Solidity is test fixtures keeps src as its root."""
    if native_with_test_solidity(src):
        return src
    markers = ("foundry.toml", "hardhat.config.ts", "hardhat.config.js", "truffle-config.js")
    candidates = [path.parent for marker in markers for path in src.rglob(marker)
                  if "node_modules" not in path.parts and "lib" not in path.relative_to(src).parts[:-1]]
    return min(candidates, key=lambda p: len(p.parts)) if candidates else src


def detect_framework(root: Path) -> str:
    if (root / "foundry.toml").exists():
        return "foundry"
    if any((root / name).exists() for name in ("hardhat.config.ts", "hardhat.config.js")):
        return "hardhat"
    return "plain"


def hardhat_solc(root: Path) -> tuple[str | None, bool]:
    config = next((root / n for n in ("hardhat.config.ts", "hardhat.config.js") if (root / n).exists()), None)
    text = config.read_text(errors="replace") if config else ""
    version = re.search(r"version\s*:\s*[\"'](\d+\.\d+\.\d+)[\"']", text)
    return (version.group(1) if version else None), bool(re.search(r"viaIR\s*:\s*true", text))


def write_foundry_config(root: Path) -> None:
    """Forge config for a Hardhat/plain project so recon and PoCs work. A nested Foundry layout without its
    own foundry.toml (contracts/src, contracts/test, contracts/script) keeps tests and scripts out of src."""
    nested = root / "contracts" / "src"
    if nested.is_dir():
        sources = "contracts/src"
        tests = "contracts/test" if (root / "contracts" / "test").is_dir() else "test-foundry"
    else:
        sources = "contracts" if (root / "contracts").is_dir() else "src" if (root / "src").is_dir() else "."
        tests = "test-foundry"
    version, via_ir = hardhat_solc(root)
    lines = ["# Added by SCSI: build this project with forge.", "[profile.default]",
             f'src = "{sources}"', f'test = "{tests}"', 'out = "out"', 'libs = ["node_modules", "lib"]',
             "optimizer = true"]
    if nested.is_dir() and (root / "contracts" / "script").is_dir():
        lines.append('script = "contracts/script"')
    if version:
        lines.append(f'solc_version = "{version}"')
    if via_ir:
        lines.append("via_ir = true")
    (root / "foundry.toml").write_text("\n".join(lines) + "\n")


def prepare(target: Target, install: bool = True) -> Target:
    # Every ingest path ends here; libraries fetched since the clone (submodules, companions, installs)
    # can ship agent configuration too.
    folder = _folder(target.id)
    _drop_shipped_audits(folder if folder.is_dir() else Path(target.root))
    try:
        return _prepare(target, install)
    finally:
        _drop_shipped_audits(folder if folder.is_dir() else Path(target.root))


def _prepare(target: Target, install: bool) -> Target:
    root = Path(target.root)
    no_evm = not any(p for p in root.rglob("*.sol") if "node_modules" not in p.parts) and not any(root.rglob("*.vy"))
    if no_evm or native_with_test_solidity(root):
        from scsi.audit.native import detect

        ecosystem, test_command = detect(root)
        target.framework = ecosystem
        target.notes.append(f"non-EVM project ({ecosystem}): not built with forge; the audit builds and tests "
                            f"it with `{test_command}`" if test_command else "no smart-contract sources recognised")
        target.save()
        return target
    target.framework = detect_framework(root)
    if target.framework != "foundry":
        write_foundry_config(root)
        target.notes.append(f"{target.framework} project: generated foundry.toml")
    # Foundry projects import from node_modules too (e.g. OpenZeppelin via npm).
    if install and (root / "package.json").exists() and not (root / "node_modules").exists():
        install_js_dependencies(root, target)
    install_soldeer_dependencies(root, target)
    known: list[str] = []
    if install:
        # Projects that import well-known libraries but declare neither submodules nor packages (a GitLab
        # repo with no lib/ and no package.json): clone them as they were at the audited commit's date.
        known = fetch_known_libraries(root, _commit_date(root))
        if known:
            target.notes.append(f"fetched libraries the sources import but the repo does not include: {', '.join(known)}")
    build = _build_with_inferred_remappings(root, target)
    if build.returncode != 0 and known:
        build = _step_back_fetched_libraries(root, target, known, build)
    target.build_ok = build.returncode == 0
    target.build_log = (build.stdout + build.stderr)[-3000:]
    if not target.build_ok:
        sources_only = _run(["forge", "build", "--skip", "test", "--skip", "script"], cwd=root, timeout=1800, sandboxed=True)
        target.notes.append("the contracts compile; only the project's own tests or scripts fail to build"
                            if sources_only.returncode == 0 else
                            "the contracts themselves do not compile (not only the tests): see the build log")
    target.save()
    return target


LIB_ERROR_RE = re.compile(r"-->\s*(lib/[\w.-]+)/")


def _step_back_fetched_libraries(root: Path, target: Target, fetched: list[str],
                                 build: subprocess.CompletedProcess, tries: int = 6) -> subprocess.CompletedProcess:
    """A library we guessed by date can be newer than the code (OpenZeppelin 5.5 made DOMAIN_SEPARATOR
    non-virtual; a token written for 5.4 overrides it). When compile errors point into a library we fetched,
    check out its earlier stable releases, newest first, until the project builds."""
    for _ in range(len(fetched)):
        culprits = [lib for lib in dict.fromkeys(LIB_ERROR_RE.findall(build.stdout + build.stderr)) if lib in fetched]
        if not culprits:
            return build
        folder = root / culprits[0]
        current = _run(["git", "describe", "--tags", "--abbrev=0"], cwd=folder).stdout.strip()
        tags = [t for t in _run(["git", "tag", "--sort=-v:refname"], cwd=folder).stdout.split()
                if STABLE_TAG_RE.fullmatch(t)]
        older = tags[tags.index(current) + 1:] if current in tags else []
        for tag in older[:tries]:
            if _run(["git", "checkout", "-q", tag], cwd=folder).returncode != 0:
                continue
            build = _run(["forge", "build"], cwd=root, timeout=1800, sandboxed=True)
            culprit_still = culprits[0] in LIB_ERROR_RE.findall(build.stdout + build.stderr)
            if build.returncode == 0 or not culprit_still:
                target.notes.append(f"{culprits[0]} {current} did not compile with this code; using {tag}")
                break
        else:
            return build
        if build.returncode == 0:
            return build
    return build


def _commit_date(root: Path) -> str | None:
    """ISO date of the checked-out commit, so fetched libraries match the code's era; None without git."""
    found = _run(["git", "-C", str(root), "log", "-1", "--format=%cI"], cwd=root, timeout=30)
    return found.stdout.strip() or None if found.returncode == 0 else None


MISSING_SOURCE_RE = re.compile(r'Source "([^"]+)" not found')


GENERIC_PREFIXES = {"lib", "src", "contracts", "test", "node_modules", "."}


def infer_remapping(root: Path, missing_import: str) -> str | None:
    """
    Verified-source clones (Sourcify especially) keep the original folder
    layout but not always the remappings. For an unresolved import like
    "openzeppelin-contracts/contracts/x.sol", find the folder that actually
    contains the rest of the path and map the import prefix to it.
    """
    parts = missing_import.split("/")
    depth = 2 if parts[0].startswith("@") and len(parts) > 2 else 1
    prefix, rest = "/".join(parts[:depth]), "/".join(parts[depth:])
    if prefix in GENERIC_PREFIXES:
        return None  # "lib/" or "src/" would shadow every library folder
    skip = {"out", "cache", ".git"}
    for candidate in sorted(root.rglob(parts[depth - 1]), key=lambda p: len(p.parts)):
        if not candidate.is_dir() or skip & set(candidate.relative_to(root).parts):
            continue
        if (candidate / rest).exists():
            return f"{prefix}/={candidate.relative_to(root).as_posix()}/"
    return None


def _build_with_inferred_remappings(root: Path, target: Target, attempts: int = 6) -> subprocess.CompletedProcess:
    build = _run(["forge", "build"], cwd=root, timeout=1800, sandboxed=True)
    for _ in range(attempts):
        if build.returncode == 0:
            break
        missing = MISSING_SOURCE_RE.findall(build.stdout + build.stderr)
        existing = set((root / "remappings.txt").read_text().splitlines()) if (root / "remappings.txt").exists() else set()
        added = [m for m in dict.fromkeys(infer_remapping(root, path) for path in missing) if m and m not in existing]
        if not added:
            break  # nothing new to try: stop instead of appending the same lines again
        with (root / "remappings.txt").open("a") as handle:
            handle.write("\n".join(added) + "\n")
        target.notes.append(f"inferred remappings: {', '.join(added)}")
        build = _run(["forge", "build"], cwd=root, timeout=1800, sandboxed=True)
    return build


def install_soldeer_dependencies(root: Path, target: Target) -> None:
    """Foundry's Soldeer package manager keeps dependencies in dependencies/ (not in git)."""
    config = (root / "foundry.toml").read_text(errors="replace") if (root / "foundry.toml").is_file() else ""
    uses_soldeer = (root / "soldeer.lock").is_file() or re.search(r"^\[(dependencies|soldeer)\]", config, re.M)
    if not uses_soldeer or ((root / "dependencies").is_dir() and any((root / "dependencies").iterdir())):
        return
    result = _run(["forge", "soldeer", "install"], cwd=root, timeout=1800, sandboxed=True)
    target.notes.append("soldeer install ok" if result.returncode == 0
                        else f"soldeer install failed: {(result.stderr or result.stdout)[-300:]}")


# packageManager pins (corepack's field): Yarn 2+ and pnpm workspaces use the "workspace:" protocol, which npm
# rejects (Relay: EUNSUPPORTEDPROTOCOL), so the pinned tool runs through npx without being installed.
PACKAGE_MANAGER_RE = re.compile(r"^(yarn|pnpm)@(\d+)\.\d+\.\d+")


def _pinned_install(root: Path) -> tuple[list[str], dict] | None:
    try:
        pinned = json.loads((root / "package.json").read_text()).get("packageManager") or ""
    except (OSError, ValueError, AttributeError):
        return None
    match = PACKAGE_MANAGER_RE.match(str(pinned))
    if not match or not shutil.which("npx"):
        return None
    tool, major = match.group(1), int(match.group(2))
    spec = pinned.split("+", 1)[0]  # drop the "+sha512..." integrity suffix
    if tool == "pnpm":
        return ["npx", "--yes", spec, "install", "--ignore-scripts", "--frozen-lockfile"], {}
    if major >= 2:  # Berry: no scripts, and a node_modules folder (not Plug'n'Play) so solc finds imports
        return (["npx", "--yes", spec, "install", "--mode=skip-build"],
                {"YARN_NODE_LINKER": "node-modules", "YARN_ENABLE_GLOBAL_CACHE": "false"})
    return ["npx", "--yes", spec, "install", "--ignore-scripts", "--frozen-lockfile", "--ignore-engines"], {}


def install_js_dependencies(root: Path, target: Target) -> None:
    """Install without running package scripts (the code is untrusted)."""
    pinned = _pinned_install(root)
    if pinned:
        command, env = pinned
        result = _run(command, cwd=root, timeout=1800, sandboxed=True, env=env)
        if result.returncode == 0:
            target.notes.append(f"{command[2]} install ok")
            return
        target.notes.append(f"{command[2]} install failed: {(result.stderr or result.stdout)[-300:]}")
    if (root / "yarn.lock").exists() and shutil.which("yarn"):
        command = ["yarn", "install", "--ignore-scripts", "--frozen-lockfile", "--ignore-engines"]
    elif shutil.which("npm"):
        command = ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund"]
    else:
        target.notes.append("package.json present but neither yarn nor npm is installed")
        return
    result = _run(command, cwd=root, timeout=1800, sandboxed=True)
    if result.returncode != 0 and command[0] == "yarn":
        command = ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund"]
        result = _run(command, cwd=root, timeout=1800, sandboxed=True)
    target.notes.append(f"{command[0]} install ok" if result.returncode == 0
                        else f"{command[0]} install failed: {result.stderr[-300:]}")


def _folder(target_id: str) -> Path:
    legacy = LEGACY_TARGETS_ROOT / target_id
    return legacy if (legacy / "target.json").exists() and not (TARGETS_ROOT / target_id).exists() else TARGETS_ROOT / target_id


def load(target_id: str) -> Target:
    if not re.fullmatch(r"\w[\w.-]*", target_id):  # no "..", no hidden names
        raise FileNotFoundError(target_id)
    data = json.loads((_folder(target_id) / "target.json").read_text())
    return Target(**data)


def list_targets() -> list[Target]:
    paths = [p for root in (TARGETS_ROOT, LEGACY_TARGETS_ROOT) if root.exists() for p in root.glob("*/target.json")]
    targets = []
    for path in sorted(paths, key=lambda p: p.parent.name):
        try:
            targets.append(load(path.parent.name))
        except (OSError, ValueError, TypeError):
            continue  # unreadable or older-schema target.json: skip it rather than fail the whole list
    return targets
