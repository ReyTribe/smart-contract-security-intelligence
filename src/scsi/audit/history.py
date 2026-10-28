"""
Fix history: what the project's own commits say it got wrong.

A codebase that has been audited and patched tells you where its bugs live.
Each recent security fix is three leads: the same mistake in a sibling path the
fix did not touch (variant analysis), an incomplete fix, and a fix that only
applies behind a feature/fork gate that may not be active yet. It is also the
known-issue list: a report of a bug a commit already fixed is a duplicate.

`compute` reads `git log` of the project's repository, keeps commits whose
message looks like a security fix, records the files and functions each touched
(from the diff hunk headers) and the gates it added, and groups them by theme.
`write` produces `history.json` and `history.md` in the audit folder.
"""

import json
import re
import subprocess
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path

FIX_RE = re.compile(
    r"\b(fix(es|ed)?|secur\w*|vuln\w*|exploit|audit|overflow|underflow|dos|panic|crash|bound(s|ed)?|limit|charge[sd]?|"
    r"meter\w*|gas|bypass|replay|reject\w*|enforce\w*|validat\w*|verif\w*|auth\w*|permission|race|mutex|deadlock|"
    r"determinis\w*|leak|guard|refuse\w*|saturat\w*|restore|cve-\d+|ghsa-[\w-]+)\b", re.IGNORECASE)
NOT_A_FIX_RE = re.compile(r"^(docs|doc|chore\(deps\)|ci|style|build)(\(|:)", re.IGNORECASE)
TICKET_RE = re.compile(r"\b(?:[A-Z][A-Z0-9]{1,9}-\d+|GHSA(?:-[a-z0-9]{4}){3}|CVE-\d{4}-\d+)\b")
TEST_PATH_RE = re.compile(r"(_test\.go$|/tests?/|/testdata/|\.t\.sol$|/mocks?/|integrationTest/|_test\.rs$|\.spec\.)")
HUNK_FUNC_RE = re.compile(r"^@@ [^@]+ @@ ?(.*)$")
FUNC_NAME_RE = re.compile(r"\b(?:func\s+(?:\([^)]*\)\s*)?|function\s+|fn\s+|def\s+)([A-Za-z_]\w*)")
GATE_RE = re.compile(r"^\+\s*([A-Z][A-Za-z0-9]*(?:EnableEpoch|Epoch|Flag|Enabled))\b")
# Files that declare fork / feature gates, and a declared gate inside them (Go struct field, YAML key, constant).
GATE_FILES = [":(glob,icase)**/*enable*epoch*", ":(glob,icase)**/*feature*flag*", ":(glob,icase)**/fork*.go",
              ":(glob,icase)**/*hardfork*"]
GATE_DECL_RE = re.compile(r"^\+\s*([A-Za-z][A-Za-z0-9]{3,})\s*(?:u?int\d*\b|bool\b|:\s*\d+\s*$|=\s*\d+)")

# Theme -> words in the commit message. A commit can have several themes.
THEMES = {
    "gas / metering / resource limits": r"gas|meter|charge|bill|cost|budget|bound|limit|cap|exhaust|quota|throttl|size",
    "input validation and parsing": r"validat|malformed|reject|parse|decode|width|nil|empty|zero",
    "access control, pause and transfer rules": r"pause|permission|auth|owner|limittransfer|frozen|freeze|stop|role",
    "consensus, blocks and sync": r"consensus|block|header|epoch|commit|fork|sync|bootstrap|quorum|slot|shard",
    "value accounting (fees, royalties, staking, supply)": r"fee|royalt|stak|deleg|claim|apr|supply|mint|burn|pay|price|reward",
    "VM / execution semantics": r"\bvm\b|kvm|vmhook|executor|wasm|nested|call value|transfer-and-execute|managed",
    "concurrency and determinism": r"mutex|race|concurren|determinis|goroutine|immutable|order",
    "crashes and recovery": r"panic|crash|recover|abort|timeout|interrupt",
    "cryptography and signatures": r"sign|bls|secp|ed25519|proof|multisig|hash|key",
    "API and node interface": r"\bapi\b|route|swagger|http|websocket|endpoint|page",
}


@dataclass
class FixCommit:
    commit: str
    date: str
    subject: str
    tickets: list[str] = field(default_factory=list)
    themes: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)          # non-test files changed
    functions: list[str] = field(default_factory=list)      # path:function touched
    gates: list[str] = field(default_factory=list)          # feature/fork flags the commit added
    tests_added: int = 0


@dataclass
class History:
    repository: str
    since: str
    head: str
    commits_scanned: int
    fixes: list[FixCommit] = field(default_factory=list)
    gates: list[dict] = field(default_factory=list)  # every gate added in the window: {gate, commit, date, subject}


def _git(repo: Path, *args: str) -> str:
    out = subprocess.run(["git", "-c", "core.quotepath=off", "-C", str(repo), *args], capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:2])}: {out.stderr.strip()[:300]}")
    return out.stdout


def is_fix(subject: str) -> bool:
    return bool(FIX_RE.search(subject)) and not NOT_A_FIX_RE.match(subject)


def themes_of(text: str) -> list[str]:
    return [theme for theme, words in THEMES.items() if re.search(words, text, re.IGNORECASE)] or ["other"]


def _touched(repo: Path, commit: str) -> tuple[list[str], list[str], list[str], int]:
    """Non-test files, path:function pairs and added gates of one commit, plus how many test files it touched."""
    files, functions, gates, tests = [], [], [], 0
    current = None
    for line in _git(repo, "show", "-U0", "--format=", "--no-color", commit).splitlines():
        if line.startswith("+++ "):
            path = line[4:].removeprefix("b/")
            current = None if path == "/dev/null" else path
            if current and TEST_PATH_RE.search(current):
                tests, current = tests + 1, None
            elif current:
                files.append(current)
        elif current and line.startswith("@@"):
            match = HUNK_FUNC_RE.match(line)
            name = FUNC_NAME_RE.search(match.group(1)) if match else None
            if name:
                functions.append(f"{current}:{name.group(1)}")
        elif current and line.startswith("+"):
            gate = GATE_RE.match(line)
            if gate:
                gates.append(gate.group(1))
    return files, list(dict.fromkeys(functions)), list(dict.fromkeys(gates)), tests


def compute(project: Path, since: str = "6 months ago", limit: int = 300) -> History:
    repo = Path(_git(project, "rev-parse", "--show-toplevel").strip())
    head = _git(repo, "rev-parse", "HEAD").strip()
    log = _git(repo, "log", f"--since={since}", "--no-merges", "--format=%H%x1f%cs%x1f%s%x1f%b%x1e")
    entries = [e.strip("\n") for e in log.split("\x1e") if e.strip()]
    history = History(repository=str(repo), since=since, head=head, commits_scanned=len(entries))
    for entry in entries:
        commit, date, subject, body = (entry.split("\x1f") + ["", "", "", ""])[:4]
        if not is_fix(subject) or len(history.fixes) >= limit:
            continue
        files, functions, gates, tests = _touched(repo, commit)
        if not files:
            continue  # test-only or docs-only change
        history.fixes.append(FixCommit(
            commit=commit[:12], date=date, subject=subject.strip(),
            tickets=list(dict.fromkeys(TICKET_RE.findall(subject + " " + body))),
            themes=themes_of(subject + " " + body[:500]), files=files, functions=functions, gates=gates,
            tests_added=tests))
    history.gates = _gates_added(repo, since)
    return history


def _gates_added(repo: Path, since: str) -> list[dict]:
    """Fork/feature gates declared in the window, whatever the commit was labelled ("feat(fork): wire ...")."""
    out = _git(repo, "log", f"--since={since}", "--no-merges", "-p", "-U0", "--format=%x1e%h%x1f%cs%x1f%s",
               "--", *GATE_FILES)
    gates: dict[str, dict] = {}
    for entry in out.split("\x1e"):
        head, _, patch = entry.partition("\n")
        parts = head.split("\x1f")
        if len(parts) < 3:
            continue
        for line in patch.splitlines():
            match = GATE_DECL_RE.match(line)
            name = match.group(1) if match else ""
            if match and not line.startswith("+++") and re.search(r"[A-Z]", name) and name.lower() not in gates:
                gates[name.lower()] = {"gate": name, "commit": parts[0], "date": parts[1],
                                                  "subject": parts[2]}
    return list(gates.values())


MAX_DIFF_BYTES = 200_000


def write(audit_dir: Path, history: History) -> None:
    """history.json, history.md and history/<commit>.diff (the fix without its test files), so agents
    can read each fix with their file tools instead of running git."""
    audit_dir.mkdir(parents=True, exist_ok=True)
    diffs = audit_dir / "history"
    diffs.mkdir(exist_ok=True)
    repo = Path(history.repository)
    for fix in history.fixes:
        text = _git(repo, "show", "--no-color", "--stat", "-p", fix.commit, "--", *fix.files)
        if len(text) > MAX_DIFF_BYTES:
            text = text[:MAX_DIFF_BYTES] + "\n... (truncated)\n"
        (diffs / f"{fix.commit}.diff").write_text(text, encoding="utf-8")
    (audit_dir / "history.json").write_text(json.dumps(asdict(history), indent=1) + "\n", encoding="utf-8")
    (audit_dir / "history.md").write_text(render(history), encoding="utf-8")


def render(history: History) -> str:
    fixes = history.fixes
    by_theme: dict[str, list[FixCommit]] = defaultdict(list)
    for fix in fixes:
        for theme in fix.themes:
            by_theme[theme].append(fix)
    folders = Counter("/".join(f.split("/")[:2]) for fix in fixes for f in fix.files)
    gates = [(fix, gate) for fix in fixes for gate in fix.gates]
    declared = history.gates
    lines = [
        "# Fix history", "",
        f"{len(fixes)} security-looking fixes in {history.commits_scanned} commits since {history.since} "
        f"(HEAD {history.head[:12]}). Use them three ways:", "",
        "1. **Variants**: the same mistake in a sibling path the fix did not touch (another builtin, hook, "
        "handler or settlement mode). This is where most new findings in a patched codebase are.",
        "2. **Incomplete or gated fixes**: re-read each fix; is every path covered, and is the gate it added "
        "active on the deployed network? A bug whose fix sits behind an inactive gate is live but already known.",
        "3. **Known issues**: never report a bug one of these commits already fixed; it is a duplicate.", "",
        "Each fix's diff (without test files) is in `history/<commit>.diff` next to this file.", "",
        "## Where the fixes landed", "",
        *[f"- `{folder}`: {count} files" for folder, count in folders.most_common(12)], "",
    ]
    if declared or gates:
        lines += ["## Fork / feature gates added (check whether each is active on the deployed network)", "",
                  "The repository's default config may enable every gate from the start; the deployed network's "
                  "schedule decides whether a fix is live.", "",
                  *[f"- `{g['gate']}` ({g['commit']}, {g['date']}): {g['subject']}" for g in declared],
                  *[f"- `{gate}` ({fix.commit}, {fix.date}): {fix.subject}" for fix, gate in gates
                    if gate.lower() not in {g["gate"].lower() for g in declared}], ""]
    for theme, items in sorted(by_theme.items(), key=lambda kv: -len(kv[1])):
        lines += [f"## {theme} ({len(items)})", ""]
        for fix in items:
            touched = ", ".join(f"`{f}`" for f in fix.functions[:6]) or ", ".join(f"`{f}`" for f in fix.files[:4])
            more = " ..." if len(fix.functions) > 6 else ""
            lines.append(f"- {fix.date} `{fix.commit}` {fix.subject}  ")
            lines.append(f"  touched: {touched}{more}")
        lines.append("")
    return "\n".join(lines)
