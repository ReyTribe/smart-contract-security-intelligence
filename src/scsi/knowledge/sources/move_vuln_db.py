"""
The Move Vulnerability Database (github.com/MoveMaverick/move-vulnerability-database): an mdBook that
groups findings from public Sui and Aptos audit reports by pattern and severity, each entry linked to
its original report. No licence is declared; every finding keeps the original report's URL.

Layout: `src/vuln_patterns_v3/<pattern>/<pattern>_<crit|high|med|low>.md`, one entry per finding:

    ## Incorrect Permission Check in collect_position_reward
    **Severity:** High
    **Ecosystem:** Sui
    **Protocol:** Cetus DLMM
    **Auditor:** MoveBit
    **Report:** [https://movebit.xyz/reports/...pdf](https://movebit.xyz/reports/...pdf)
    **Report Date:** Sep 2025
    **Description:** ...
    **Recommendation:** ...              (rare; also **Code:** / **Code Snippet:**)
    ---

(The repository's data/vulnerabilities.jsonl holds one record per file, not per entry, so it is not used.)

The whole book is one document (its version is a hash of the entry files' git blob shas, so an unchanged
book is not refetched, and a changed one only downloads the files whose sha changed). Parsing groups the
entries into one report per original report, so a report counts once even when its findings sit under
several patterns: by report URL when the link names one report, by auditor plus protocol when it points
at an index page (OtterSec's Notion list, a Drive folder) or is missing.

The database is secondary data. An entry is skipped when its report already reaches the bank through
another source with findings (Zellic, OtterSec via audit-archive, Pashov, Code4rena, MoveBit via the
`movebit` source, which owns MoveBit reports and is synced first): same report URL, or same auditor with a
matching protocol name. Held-out projects are skipped. Fetching is sequential, about one request per
second. The markdown is parsed as text, never executed.
"""

import hashlib
import json
import re
import threading
import time
from collections import Counter
from pathlib import PurePosixPath

from scsi.knowledge.http import Http, raw_url
from scsi.knowledge.markdown import ParsedFinding
from scsi.knowledge.sources.base import DocRef, ParsedDocument, ParsedReport, held_out, held_out_text
from scsi.knowledge.taxonomy import infer_categories


REPO = "MoveMaverick/move-vulnerability-database"
BRANCH = "main"
ROOT = "src/vuln_patterns_v3/"
SITE = f"https://github.com/{REPO}"
MIN_INTERVAL = 1.0
MAX_BODY = 20000
FILE_RE = re.compile(r"_(crit|high|med|low|info)\.md$")
FILE_MARK = "<!-- scsi:file "
FIELD_RE = re.compile(r"\*\*([A-Z][A-Za-z ]{1,25}?)\s*:\s*\*\*")
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]*)\)")
URL_RE = re.compile(r"https?://[^\s)\]]+")
SEVERITY_WORDS = {"critical": "Critical", "crit": "Critical", "high": "High", "medium": "Medium", "med": "Medium",
                  "low": "Low", "informational": "Informational", "info": "Informational", "major": "High",
                  "minor": "Low"}
FILE_SEVERITY = {"crit": "Critical", "high": "High", "med": "Medium", "low": "Low", "info": "Informational"}
MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov",
                                      "dec"), start=1)}
CHAIN_WORDS = (("sui", "sui"), ("aptos", "aptos"), ("iota", "iota"), ("supra", "supra"), ("initia", "initia"),
               ("movement", "movement"))
# Database patterns that are also bank finding tags.
PATTERN_TAGS = {"access_control": "access-control", "oracle_issues": "oracle", "front_running": "front-running",
                "dos": "dos", "looping_issues": "dos", "centralization_risk": "centralization",
                "signature_replay": "signature-replay", "inflation_attacks": "share-inflation"}

# Firm names as the bank writes them (keys are lower-case database spellings).
FIRM_ALIASES = {"cetora": "Certora", "pashov": "Pashov Audit Group", "code4arena contest srs": "Code4rena",
                "code4arena contest security researchers": "Code4rena", "cantina contest srs": "Cantina",
                "hackenproof contest srs": "HackenProof"}
PROTOCOL_STOPWORDS = {"smart", "contract", "contracts", "protocol", "audit", "report", "final", "finance", "labs",
                      "the", "sui", "aptos", "network", "core", "and", "of", "xyz", "corporation", "security",
                      "review", "module", "modules", "v1", "v2", "v3"}

# Words that name a kind of protocol, not a protocol: a match on them alone proves nothing.
GENERIC_TOKENS = {"dex", "bridge", "swap", "token", "tokens", "lending", "staking", "liquid", "pool", "pools", "vault",
                  "vaults", "market", "markets", "oracle", "nft", "governance", "dao", "farm", "farming", "perp",
                  "perps", "launchpad", "stablecoin", "wallet", "router", "lsd", "amm", "clmm", "move", "ai"}


# Entries ------------------------------------------------------------------------------------------------


def normalise_severity(raw: str | None, fallback: str = "Informational") -> str:
    """"High" -> "High"; another word keeps the original in brackets ("Major" -> "High (Major)")."""
    word = (raw or "").strip().strip("*: ")
    key = word.lower().split()[0] if word else ""
    if key not in SEVERITY_WORDS:
        return fallback
    name = SEVERITY_WORDS[key]
    return name if word.lower() == name.lower() else f"{name} ({word})"


def report_url(field: str | None) -> str | None:
    """The original report link of a `**Report:**` field (`[]()` and blanks give None)."""
    text = (field or "").strip()
    links = [url for url in LINK_RE.findall(text) if url]
    url = links[0] if links else (URL_RE.search(text).group(0) if URL_RE.search(text) else None)
    if not url:
        return None
    return url.split("](")[0].rstrip(".,;")


def is_index_url(url: str | None) -> bool:
    """Links that name a list of reports rather than one report (grouped by auditor + protocol instead)."""
    if not url:
        return True
    lowered = url.lower()
    return ("notion.so" in lowered or "notion.site" in lowered or "drive.google.com/drive" in lowered
            or "/folders/" in lowered)


def month_date(text: str | None) -> str | None:
    """"Sep 2025" / "July 2025" -> "2025-09-01"."""
    match = re.search(r"\b([A-Za-z]{3})[a-z]*\.?\s+(20\d\d)\b", text or "")
    if not match or match.group(1).lower() not in MONTHS:
        return None
    return f"{match.group(2)}-{MONTHS[match.group(1).lower()]:02d}-01"


def chains_of(ecosystem: str | None, text: str = "") -> list[str]:
    lowered = (ecosystem or "").lower()
    chains = [chain for word, chain in CHAIN_WORDS if re.search(rf"\b{word}\b", lowered)]
    if not chains:
        for word, chain in (("sui", "sui"), ("aptos", "aptos")):
            if len(re.findall(rf"\b{word}\b", text, re.IGNORECASE)) >= 2:
                chains.append(chain)
    return chains


def canonical_firm(name: str | None) -> str | None:
    name = re.sub(r"\s+", " ", (name or "").strip())
    if not name or name.lower() in ("unknown", "n/a"):
        return None
    return FIRM_ALIASES.get(name.lower(), name)


def firm_keys(name: str | None) -> set[str]:
    """"Cantina / Spearbit" -> {"cantina", "spearbit"}; "Pashov Audit Group" -> {"pashov"}."""
    keys = set()
    for part in re.split(r"[/&,]", canonical_firm(name) or ""):
        words = re.findall(r"[a-z0-9]+", part.lower())
        if words:
            keys.add(words[0])
    return keys


def protocol_tokens(name: str | None) -> frozenset[str]:
    words = re.findall(r"[a-z0-9]+", (name or "").lower())
    return frozenset(word for word in words if word not in PROTOCOL_STOPWORDS and not re.fullmatch(r"v?\d+", word))


def parse_entries(path: str, text: str) -> list[dict]:
    """The findings of one pattern file, in file order."""
    pattern = PurePosixPath(path).parent.name
    suffix = FILE_RE.search(path)
    file_severity = FILE_SEVERITY[suffix.group(1)] if suffix else "Informational"
    entries = []
    for chunk in re.split(r"^##\s+", text, flags=re.M)[1:]:
        title, _, rest = chunk.partition("\n")
        title = re.sub(r"\s+", " ", title).strip().strip("#").strip()
        rest = re.split(r"^#\s", rest, flags=re.M)[0]  # never run into a following top-level heading
        marks = list(FIELD_RE.finditer(rest))
        if not title or not marks:
            continue
        fields: dict[str, str] = {}
        for index, mark in enumerate(marks):
            end = marks[index + 1].start() if index + 1 < len(marks) else len(rest)
            value = re.sub(r"\n-{3,}\s*$", "", rest[mark.end():end].strip()).strip().strip("-").strip()
            fields.setdefault(mark.group(1).strip().lower(), value)
        if "severity" not in fields and "description" not in fields:
            continue
        severity_raw = fields.get("severity") or file_severity
        code = fields.get("code snippet") or fields.get("code")
        entries.append({
            "title": title[:300],
            "severity_raw": severity_raw,
            "severity": normalise_severity(severity_raw, file_severity),
            "ecosystem": fields.get("ecosystem") or "",
            "protocol": re.sub(r"\s+", " ", fields.get("protocol") or "").strip() or None,
            "firm": canonical_firm(fields.get("auditor")),
            "contest": "contest" in (fields.get("auditor") or "").lower(),
            "url": report_url(fields.get("report")),
            "date_raw": fields.get("report date") or "",
            "description": fields.get("description") or None,
            "recommendation": fields.get("recommendation") or fields.get("recommendations") or None,
            "code": code or None,
            "pattern": pattern,
            "path": path,
        })
    return entries


def group_key(entry: dict) -> tuple:
    from scsi.knowledge.sources.audit_archive import url_key

    firm = min(firm_keys(entry["firm"]) or {"unknown"})
    if not is_index_url(entry["url"]):
        return ("url", url_key(entry["url"]), firm)
    return ("name", firm, " ".join(sorted(protocol_tokens(entry["protocol"]))) or (entry["protocol"] or "").lower())


# What the bank already holds ------------------------------------------------------------------------------


class BankIndex:
    """Reports with findings in other sources: URL keys, and protocol token sets per firm key."""

    def __init__(self, rows: list[tuple]):
        """rows: (url, firm, protocol[, language, chains json]). Names are only matched among Move reports."""
        from scsi.knowledge.sources.audit_archive import url_key

        self.urls: set[str] = set()
        self.names: dict[str, list[frozenset[str]]] = {}
        for url, firm, protocol, *label in rows:
            if url:
                self.urls.add(url_key(url))
            language, chains = (label + [None, None])[:2]
            if label and language != "move" and not re.search(r"\b(?:sui|aptos)\b", chains or ""):
                continue  # an EVM "Aave" or a Solana "Mayan" report is not the Move one
            tokens = protocol_tokens(protocol)
            if tokens:
                for key in firm_keys(firm):
                    self.names.setdefault(key, []).append(tokens)

    @classmethod
    def load(cls, source: str) -> "BankIndex":
        import sqlite3

        from scsi.config import kb_path

        try:
            path = kb_path()
            if not path.exists():
                return cls([])
            conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            try:
                rows = conn.execute(
                    "SELECT DISTINCT coalesce(f.url, d.url), r.firm, r.protocol, r.language, r.chains FROM findings f "
                    "JOIN reports r ON r.id = f.report_id JOIN documents d ON d.id = r.document_id "
                    "WHERE d.source != ?", (source,)).fetchall()
            finally:
                conn.close()
        except Exception:
            return cls([])
        return cls(rows)

    def holds(self, entry: dict) -> str | None:
        """Why the entry's report is already in the bank, or None."""
        from scsi.knowledge.sources.audit_archive import url_key

        if entry["url"] and not is_index_url(entry["url"]) and url_key(entry["url"]) in self.urls:
            return "same report URL"
        tokens = protocol_tokens(entry["protocol"])
        if tokens:
            for key in firm_keys(entry["firm"]):
                for known in self.names.get(key, []):
                    smaller = tokens if len(tokens) <= len(known) else known
                    if (tokens <= known or known <= tokens) and smaller - GENERIC_TOKENS:
                        return "same auditor and protocol"
        return None


# Source ---------------------------------------------------------------------------------------------------


class MoveVulnDbSource:
    name = "move-vuln-db"
    licence = "none-declared (secondary index of public audit reports; original report URL kept)"
    version = "1"
    workers = 1

    _lock = threading.Lock()
    _last = 0.0

    def __init__(self, bank: BankIndex | None = None):
        self._bank = bank
        self.skipped: Counter = Counter()

    def bank(self) -> BankIndex:
        if self._bank is None:
            self._bank = BankIndex.load(self.name)
        return self._bank

    def _get(self, http: Http, url: str) -> str | None:
        with self._lock:
            wait = MIN_INTERVAL - (time.monotonic() - MoveVulnDbSource._last)
            if wait > 0:
                time.sleep(wait)
            try:
                return http.text(url)
            finally:
                MoveVulnDbSource._last = time.monotonic()

    def discover(self, http: Http):
        files = sorted([item["path"], item["sha"]] for item in http.github_tree(REPO, BRANCH)
                       if item["path"].startswith(ROOT) and FILE_RE.search(item["path"]))
        if not files:
            print(f"  [{self.name}] no pattern files found")
            return
        version = hashlib.sha256(json.dumps(files).encode()).hexdigest()[:20]
        print(f"  [{self.name}] {len(files)} pattern files")
        yield DocRef(external_id="move-vulnerability-database", fetch_url=SITE, url=SITE,
                     title="Move Vulnerability Database", version=version, extra={"files": files})

    def fetch(self, http: Http, ref: DocRef) -> str | None:
        from scsi.config import kb_raw_root

        cache = kb_raw_root() / self.name / "files"
        cache.mkdir(parents=True, exist_ok=True)
        parts = []
        for path, sha in ref.extra.get("files") or []:
            cached = cache / f"{sha}.md"
            if cached.exists():  # a file whose git blob sha has not changed is not refetched
                text = cached.read_text(encoding="utf-8")
            else:
                text = self._get(http, raw_url(REPO, BRANCH, path))
                if text is None:
                    continue
                cached.write_text(text, encoding="utf-8")
            parts.append(f"{FILE_MARK}{path} -->\n{text}")
        return "\n".join(parts) if parts else None

    def parse(self, ref: DocRef, content: str) -> ParsedDocument:
        self.skipped = Counter()
        entries: list[dict] = []
        for chunk in content.split(FILE_MARK)[1:]:
            path, _, text = chunk.partition(" -->\n")
            entries.extend(parse_entries(path.strip(), text))

        bank = self.bank()
        groups: dict[tuple, list[dict]] = {}
        seen: set[tuple] = set()
        for entry in entries:
            text = f"{entry['title']}\n{entry['description'] or ''}"
            # Held-out names are matched on the protocol only: some are common words ("cap", "sequence").
            if held_out(entry["protocol"]) or held_out_text(text):
                self.skipped["held-out"] += 1
                continue
            reason = bank.holds(entry)
            if reason:
                self.skipped[f"already in bank ({reason})"] += 1
                continue
            key = group_key(entry)
            fingerprint = (key, entry["title"].lower(), (entry["description"] or "")[:200].lower())
            if fingerprint in seen:
                self.skipped["repeated under another pattern"] += 1
                continue
            seen.add(fingerprint)
            groups.setdefault(key, []).append(entry)

        reports = [self._report(items) for items in groups.values()]
        kept = sum(len(items) for items in groups.values())
        detail = ", ".join(f"{reason} {count}" for reason, count in sorted(self.skipped.items())) or "none"
        print(f"  [{self.name}] {len(entries)} entries: {kept} kept in {len(reports)} reports; "
              f"skipped {sum(self.skipped.values())} ({detail})")
        return ParsedDocument(reports=reports)

    def _report(self, items: list[dict]) -> ParsedReport:
        first = items[0]
        protocol = Counter(item["protocol"] for item in items if item["protocol"]).most_common(1)
        dates = [d for d in (month_date(item["date_raw"]) for item in items) if d]
        chains = list(dict.fromkeys(c for item in items
                                    for c in chains_of(item["ecosystem"], item["description"] or "")))
        findings = []
        for index, item in enumerate(items, start=1):
            header = [f"Severity (as listed): {item['severity_raw']}", f"Ecosystem: {item['ecosystem'] or '-'}",
                      f"Protocol: {item['protocol'] or '-'}", f"Auditor: {item['firm'] or '-'}",
                      f"Report: {item['url'] or '-'}", f"Report date: {item['date_raw'] or '-'}",
                      f"Pattern: {item['pattern']}"]
            sections = [item["description"] or ""]
            if item["recommendation"]:
                sections.append(f"Recommendation: {item['recommendation']}")
            if item["code"]:
                sections.append(item["code"])
            body = "\n".join([f"# {item['title']}", *header, "", *sections]).strip()
            tags = [f"move-pattern:{item['pattern']}"]
            if item["pattern"] in PATTERN_TAGS:
                tags.append(PATTERN_TAGS[item["pattern"]])
            findings.append(ParsedFinding(
                local_id=f"MVD-{index}",
                severity_original=item["severity"],
                title=item["title"],
                body=body[:MAX_BODY],
                url=item["url"] or SITE,
                description=item["description"],
                recommendation=item["recommendation"],
                source_tags=tags,
            ))
        text = "\n".join(f"{item['title']}\n{item['description'] or ''}" for item in items)
        categories = infer_categories(f"{protocol[0][0] if protocol else ''}\n{text}")
        return ParsedReport(
            firm=first["firm"],
            protocol=protocol[0][0] if protocol else None,
            findings=findings,
            categories=categories,
            category_method="keyword-v1" if categories else None,
            chains=chains,
            language="move",
            audit_type="contest" if first["contest"] else "private",
            report_date=min(dates) if dates else None,
            date_method="entry-month" if dates else None,
            validity="valid",
        )
