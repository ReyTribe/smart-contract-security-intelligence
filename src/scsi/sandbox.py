"""
Run untrusted project code (builds, tests, PoCs, fuzzers, analyzers) in a sandbox.

The project's own code runs whenever we build or test it: Solidity tests with
FFI, Rust build scripts, Go tests, npm-free Hardhat configs. On macOS this
wraps the command in Seatbelt (`sandbox-exec`, the mechanism Claude Code's own
sandbox uses):

- writes only inside the given folders, temp space and toolchain caches;
- no reads of credentials and private data (SSH/cloud keys, keychains, browser
  profiles, Claude credentials, shell history) or of sealed evaluation answers;
- a scrubbed environment: API keys and webhooks of the server are not passed on;
- network on by default (fork tests need RPC); `network=False` denies it.

Without sandbox-exec (Linux, or SCSI_SANDBOX=off) commands run unsandboxed and
`status()` says so; the Settings page shows it.
"""

import os
import shutil
import stat
import subprocess
import threading
from pathlib import Path
from typing import Callable

from scsi.config import PROJECT_ROOT

HOME = Path.home()
# Read-protected: credentials and private data. Toolchains never need these.
SECRET_PATHS = [
    HOME / ".ssh", HOME / ".aws", HOME / ".gnupg", HOME / ".config" / "gh", HOME / ".config" / "gcloud",
    HOME / ".netrc", HOME / ".docker", HOME / ".kube", HOME / ".npmrc", HOME / ".pypirc",
    HOME / "Library" / "Keychains", HOME / "Library" / "Cookies", HOME / "Library" / "Mail", HOME / "Library" / "Messages",
    HOME / "Library" / "Application Support" / "Google", HOME / "Library" / "Application Support" / "BraveSoftware",
    HOME / "Library" / "Application Support" / "Firefox", HOME / "Library" / "Safari",
    HOME / ".claude", HOME / ".claude.json", HOME / ".zsh_history", HOME / ".bash_history",
    HOME / ".scsi" / "settings.json", HOME / ".scsi" / "programs", HOME / ".scsi" / "secrets.env",
    # wallets and chain CLIs, other credentials, shell start-up files (they often export keys), more browsers
    HOME / ".foundry" / "keystores", HOME / ".ethereum", HOME / ".sui", HOME / ".aptos", HOME / ".config",
    HOME / ".git-credentials", HOME / ".zshrc", HOME / ".zprofile", HOME / ".bashrc", HOME / ".bash_profile",
    HOME / "Library" / "Application Support" / "Microsoft Edge", HOME / "Library" / "Application Support" / "Arc",
    HOME / "Library" / "Application Support" / "Chromium",
]
SECRET_PATTERNS = [str(PROJECT_ROOT / "data" / "eval") + "/[^/]+/grading"]  # sealed evaluation answers
# Writable besides the caller's folders: temp space and toolchain caches (solc downloads, crates, modules).
# Only cache folders: never a bin/ folder or a file that runs outside the sandbox later (forge itself,
# ~/.cargo/env sourced by shells), or a sandboxed build could plant code the user's shell runs.
CACHE_PATHS = [HOME / ".foundry" / "cache", HOME / ".svm", HOME / ".cargo" / "registry", HOME / ".cargo" / "git",
               HOME / ".rustup" / "toolchains", HOME / ".rustup" / "downloads", HOME / ".rustup" / "tmp",
               HOME / "go" / "pkg", HOME / "Library" / "Caches", HOME / ".cache", HOME / ".npm" / "_cacache",
               HOME / ".echidna", HOME / ".halmos"]
# Ways out of a Seatbelt profile that starts from (allow default): ask launchd/LaunchServices or another
# app to run something on our behalf. And the local API/UI, which must not be driven from inside.
ESCAPE_DENIES = ['(deny process-exec (literal "/usr/bin/open") (literal "/usr/bin/osascript") '
                 '(literal "/bin/launchctl") (literal "/usr/bin/osacompile"))',
                 "(deny appleevent-send)",
                 '(deny mach-lookup (global-name "com.apple.coreservices.launchservicesd"))']
LOCAL_SERVICES = ["localhost:8000", "localhost:3000"]
# Environment passed through; everything else (API keys, webhooks, tokens) is dropped.
TEMP_PATHS = [Path("/private/tmp"), Path("/private/var/folders"), Path("/dev")]
ENV_KEEP = {"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TERM", "TMPDIR", "SHELL",
            "FOUNDRY_PROFILE", "FOUNDRY_TEST", "FOUNDRY_OFFLINE", "RUSTUP_HOME", "CARGO_HOME", "GOPATH", "GOFLAGS",
            "CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS", "SCSI_FORK_BLOCK"}
ENV_KEEP_PREFIXES = ("SCSI_RPC_", "ETH_RPC_URL")


def available() -> bool:
    return os.environ.get("SCSI_SANDBOX", "on") != "off" and shutil.which("sandbox-exec") is not None


def status() -> dict:
    return {"enabled": available(), "mechanism": "macOS Seatbelt (sandbox-exec)" if available() else None,
            "reason": None if available() else ("SCSI_SANDBOX=off" if os.environ.get("SCSI_SANDBOX") == "off"
                                                else "sandbox-exec not found: commands run unsandboxed"),
            "protected_reads": [str(p) for p in SECRET_PATHS] + SECRET_PATTERNS,
            "writable_caches": [str(p) for p in CACHE_PATHS]}


def _quote(path: Path | str) -> str:
    escaped = str(path).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _real(path: Path) -> Path:
    """Seatbelt matches resolved paths (/var -> /private/var, /tmp -> /private/tmp)."""
    try:
        return path.resolve()
    except OSError:
        return path


def _ensure_caches() -> None:
    """Create the writable cache folders up front: inside the sandbox a tool may write in ~/go/pkg but not
    create ~/go itself. Only for toolchains that are installed (a cache of an absent tool is left alone)."""
    owners = {HOME / "go" / "pkg": "go", HOME / ".npm" / "_cacache": "npm", HOME / ".foundry" / "cache": "forge",
              HOME / ".cargo" / "registry": "cargo", HOME / ".cargo" / "git": "cargo"}
    for path, tool in owners.items():
        if not path.exists() and shutil.which(tool):
            path.mkdir(parents=True, exist_ok=True)


def profile(writable: list[Path], network: bool = True) -> str:
    lines = ["(version 1)", "(allow default)", "(deny file-write*)"]
    allowed = [*writable, *TEMP_PATHS, *CACHE_PATHS]
    lines += [f"(allow file-write* (subpath {_quote(_real(p))}))" for p in allowed]
    lines += [f"(deny file-read* file-write* (subpath {_quote(_real(p))}))" for p in SECRET_PATHS]
    lines += [f"(deny file-read* file-write* (regex #\"^{pattern}\"))" for pattern in SECRET_PATTERNS]
    if not network:
        # Outbound denied except Unix sockets and localhost (a local anvil fork stays reachable).
        lines += ["(deny network-outbound)", "(allow network-outbound (remote unix-socket))",
                  '(allow network-outbound (remote ip "localhost:*"))']
    lines += ESCAPE_DENIES  # last, so they win over the allows above
    lines += [f'(deny network-outbound (remote ip "{service}"))' for service in LOCAL_SERVICES]
    return "\n".join(lines) + "\n"


def scrubbed_env(extra: dict | None = None) -> dict:
    env = {k: v for k, v in os.environ.items() if k in ENV_KEEP or k.startswith(ENV_KEEP_PREFIXES)}
    return env | (extra or {})


def default_network() -> bool:
    """The Settings page decides whether sandboxed code may reach the internet (fork tests need RPC)."""
    try:
        from scsi.web import settings
        return bool(settings.load().get("sandbox_network", True))
    except Exception:  # settings unreadable: keep fork tests working
        return True


def wrap(command: list[str], writable: list[Path], network: bool | None = None) -> list[str]:
    if not available():
        return command
    return ["sandbox-exec", "-p", profile(writable, default_network() if network is None else network),
            _real_program(command[0]), *command[1:]]


def _real_program(name: str) -> str:
    """A bare tool name resolved past the agents' wrapper folders (shim_dir; they hold profile.sb). In a
    headless audit `forge` on PATH is a wrapper that starts sandbox-exec itself, and sandbox-exec inside
    sandbox-exec fails (`sandbox_apply: Operation not permitted`): every recon build failed that way."""
    if os.sep in name:
        return name
    search = os.pathsep.join(p for p in os.environ.get("PATH", "").split(os.pathsep)
                             if p and not (Path(p) / "profile.sb").exists())
    return shutil.which(name, path=search) or name


# Per thread: the web app's job runner sets on_spawn in each job thread, and run() hands it every process it
# starts, so cancelling a job can stop the tool it is waiting on. Those processes get their own session, so
# the whole tool tree can be signalled. Other threads (the CLI, tests) keep plain subprocess.run.
spawns = threading.local()


def run(command: list[str], cwd: Path, writable: list[Path] | None = None, network: bool | None = None,
        timeout: int | None = None, env: dict | None = None, **kwargs) -> subprocess.CompletedProcess:
    """subprocess.run inside the sandbox; cwd is always writable."""
    folders = [Path(cwd), *(writable or [])]
    _ensure_caches()
    on_spawn = getattr(spawns, "on_spawn", None)
    if on_spawn is None:
        return subprocess.run(wrap(command, folders, network), cwd=cwd, timeout=timeout,
                              env=scrubbed_env(env), **kwargs)
    return _run_reported(wrap(command, folders, network), on_spawn, cwd=cwd, timeout=timeout,
                         env=scrubbed_env(env), **kwargs)


def _run_reported(args: list[str], on_spawn: Callable[[subprocess.Popen], None], timeout: int | None = None,
                  input=None, check: bool = False, capture_output: bool = False, **kwargs) -> subprocess.CompletedProcess:
    """subprocess.run's semantics, with the process handed to on_spawn before waiting on it."""
    if capture_output:
        kwargs.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if input is not None:
        kwargs["stdin"] = subprocess.PIPE
    with subprocess.Popen(args, start_new_session=True, **kwargs) as process:
        on_spawn(process)
        try:
            stdout, stderr = process.communicate(input, timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise
    result = subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
    if check:
        result.check_returncode()
    return result


SHIMMED = ["forge", "cast", "anvil", "echidna", "halmos", "slither", "aderyn", "cargo", "go", "npx", "node",
           "scarb", "snforge", "sui", "aptos", "anchor"]


def _shim_script(real: str, profile_path: Path | None) -> str:
    """Drop every environment variable not on the keep-list (API keys, tokens, webhooks), then exec
    the real tool inside the sandbox profile."""
    keep = "|".join(sorted(ENV_KEEP)) + "|" + "|".join(f"{prefix}*" for prefix in ENV_KEEP_PREFIXES)
    run = f'sandbox-exec -f "{profile_path}" "{real}"' if profile_path else f'"{real}"'
    return ("#!/bin/sh\n"
            "for name in $(env | sed -n 's/^\\([A-Za-z_][A-Za-z0-9_]*\\)=.*/\\1/p'); do\n"
            f"  case \"$name\" in {keep}) ;; *) unset \"$name\" 2>/dev/null ;; esac\n"
            "done\n"
            f'exec {run} "$@"\n')


def shim_dir(writable: list[Path], network: bool | None = None, root: Path | None = None) -> Path:
    """
    A folder of wrappers that run each tool sandboxed, to put first on an agent's PATH:
    agents call `forge test ...` as usual and get the sandboxed forge. The wrappers call
    the real binaries by absolute path, so they cannot recurse into themselves.
    """
    # Outside every writable folder and outside the agents' working directories, so neither the
    # sandboxed code nor an agent's file tools can rewrite a wrapper.
    from scsi.targets import ingest

    folder = root or (ingest.SCSI_HOME / "sandbox" / "shims")
    folder.mkdir(parents=True, exist_ok=True)
    _ensure_caches()
    profile_path = folder / "profile.sb"
    profile_path.write_text(profile(writable, default_network() if network is None else network))
    shim_parent = str(folder.resolve())
    search = os.pathsep.join(p for p in os.environ.get("PATH", "").split(os.pathsep) if Path(p).resolve() != Path(shim_parent))
    venv_bin = PROJECT_ROOT / ".venv" / "bin"
    for name in SHIMMED:
        real = str(venv_bin / name) if (venv_bin / name).exists() else shutil.which(name, path=search)
        script = folder / name
        if not real:
            script.unlink(missing_ok=True)
            continue
        script.write_text(_shim_script(real, profile_path if available() else None))
        script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return folder
