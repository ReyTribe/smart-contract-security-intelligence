"""
Markdown audit-report parsing shared by every markdown source.

Three finding-heading styles cover Pashov, Shieldify, Sherlock and
Code4rena. The full finding block is always kept as `body`, so content
in sections we do not recognise is never lost; named sections are an
index into it, not a replacement for it.
"""

import re
from dataclasses import dataclass, field


PARSER_VERSION = "md-2026.10.17"


@dataclass
class ParsedFinding:
    local_id: str
    severity_original: str
    title: str
    body: str
    url: str | None = None
    description: str | None = None
    impact: str | None = None
    likelihood: str | None = None
    recommendation: str | None = None
    poc: str | None = None
    team_response: str | None = None
    location: str | None = None
    finders: list[str] = field(default_factory=list)
    # Set by sources that publish structured labels (e.g. x23).
    status: str | None = None
    source_tags: list[str] = field(default_factory=list)


@dataclass
class ReportMeta:
    protocol: str | None = None
    summary: str | None = None
    audited_commit: str | None = None
    scope_repo: str | None = None
    report_date: str | None = None
    date_method: str | None = None
    front_matter: dict[str, str] = field(default_factory=dict)


# `# [M-01] Title` (Pashov, Shieldify). Up to three leading hashes.
BRACKET_RE = re.compile(r"^#{1,3}\s+\[([A-Z]{1,2})-(\d+)\]\s+(.+?)\s*$", re.MULTILINE)

# `# Issue H-1: Title` (Sherlock judging README).
SHERLOCK_RE = re.compile(r"^#\s+Issue\s+([CHMLI])-(\d+):\s*(.+?)\s*$", re.MULTILINE)

# `## [[H-01] Title](https://github.com/.../issues/123)` (Code4rena report.md).
C4_RE = re.compile(r"^##\s+\[\[([A-Z])-(\d+)\]\s*(.+?)\]\((\S+?)\)\s*$", re.MULTILINE)

SUBHEADING_RE = re.compile(r"^(#{2,6})\s+(.+?)\s*$", re.MULTILINE)
INLINE_FIELD_RE = re.compile(
    r"^\s*(?:#+\s*)?\**(Impact|Likelihood|Severity)\**\s*:\**\s*([^\n]+)",
    re.IGNORECASE | re.MULTILINE,
)

INLINE_RECOMMENDATION_RE = re.compile(
    r"^\s*(?:\*\*)?(?:Recommend|We recommend|It is recommended|Recommendation|Consider|Mitigation)\b",
    re.MULTILINE,
)

SECTION_PREFIXES: list[tuple[str, tuple[str, ...]]] = [
    ("poc", ("proof of concept", "poc", "foundry poc", "coded poc", "appendix: poc", "exploit scenario")),
    ("recommendation", ("recommend", "remediation", "mitigation", "fix", "suggested fix")),
    ("impact", ("impact",)),
    ("likelihood", ("likelihood",)),
    ("team_response", ("team response", "client response", "response", "resolution", "status", "discussion")),
    ("location", ("location", "code snippet", "lines of code", "affected", "context", "vulnerable code")),
    ("description", ("description", "summary", "vulnerability detail", "details", "root cause", "issue", "finding description")),
    ("severity", ("severity",)),
    ("finders", ("found by",)),
]


# An opening fence owns its whole line; "```code```" on one line is inline code.
FENCE_RE = re.compile(r"^(```|~~~)[^`\n]*\n.*?^\1[^\n]*$", re.MULTILINE | re.DOTALL)


def _headings(pattern: re.Pattern[str], text: str) -> list[re.Match[str]]:
    """Matches of `pattern` that are not inside fenced code blocks."""
    fences = [match.span() for match in FENCE_RE.finditer(text)]
    return [
        match
        for match in pattern.finditer(text)
        if not any(start <= match.start() < end for start, end in fences)
    ]


def _cut_at(pattern: re.Pattern[str], text: str) -> str:
    matches = _headings(pattern, text)
    return text[: matches[0].start()] if matches else text


def _section_name(heading: str) -> str | None:
    name = re.sub(r"[*_`:]", "", heading).strip().lower()
    name = re.sub(r"^\d+(\.\d+)*\s*", "", name)
    for section, prefixes in SECTION_PREFIXES:
        if any(name.startswith(prefix) for prefix in prefixes):
            return section
    if name.endswith(" team") or name.endswith(" comment") or name.endswith(" comments"):
        return "team_response"
    return None


def _split_sections(block: str) -> tuple[str, dict[str, str]]:
    """Return (preamble before the first subheading, {section: text})."""
    matches = _headings(SUBHEADING_RE, block)
    preamble = block[: matches[0].start()].strip() if matches else block.strip()
    sections: dict[str, list[str]] = {}

    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(block)
        text = block[match.end(): end].strip()
        name = _section_name(match.group(2))
        if name and text:
            sections.setdefault(name, []).append(text)

    return preamble, {name: "\n\n".join(parts) for name, parts in sections.items()}


def _strip_inline_fields(text: str) -> str:
    return INLINE_FIELD_RE.sub("", text).strip()


def _build(local_id: str, severity: str, title: str, block: str, url: str | None) -> ParsedFinding:
    preamble, sections = _split_sections(block)
    inline = {m.group(1).lower(): m.group(2).strip(" *") for m in INLINE_FIELD_RE.finditer(block)}

    description = sections.get("description")
    preamble_text = _strip_inline_fields(preamble)
    if preamble_text and (not description or len(preamble_text) > 80):
        description = f"{preamble_text}\n\n{description}" if description else preamble_text

    recommendation = sections.get("recommendation")
    if not recommendation and description:
        # Older/shorter write-ups put the fix in a paragraph, not a section.
        inline_fix = INLINE_RECOMMENDATION_RE.search(description, 1)
        if inline_fix:
            description, recommendation = description[: inline_fix.start()].strip(), description[inline_fix.start():].strip()

    finders = []
    if "finders" in sections:
        finders = [name.strip() for name in re.split(r",|\n", sections["finders"]) if name.strip()][:50]

    return ParsedFinding(
        local_id=local_id,
        severity_original=severity,
        title=title,
        body=block.strip(),
        url=url,
        description=description,
        impact=sections.get("impact") or inline.get("impact"),
        likelihood=sections.get("likelihood") or inline.get("likelihood"),
        recommendation=recommendation,
        poc=sections.get("poc"),
        team_response=sections.get("team_response"),
        location=sections.get("location"),
        finders=finders,
    )


NON_FINDING_TOP_LEVEL_RE = re.compile(r"^#\s+(?!\[|Issue\s)", re.MULTILINE)


def _blocks(markdown: str, pattern: re.Pattern[str]):
    # Finding headings are distinctive enough that they are matched even
    # inside fences: reports with an unclosed fence would otherwise lose
    # every finding after it.
    matches = list(pattern.finditer(markdown))
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(markdown)
        yield match, markdown[match.end(): end]


def parse_bracket_findings(markdown: str) -> list[ParsedFinding]:
    findings = []
    for match, block in _blocks(markdown, BRACKET_RE):
        letter, number, title = match.groups()
        block = _trim_trailing_top_level(block, match.group(0))
        findings.append(_build(f"{letter}-{number}", letter, title, block, None))
    return findings


def _trim_trailing_top_level(block: str, heading_line: str) -> str:
    """
    In bracket-style reports a finding heading may be `#` or `##`. Cut the
    block at the next heading of the same or higher level that is not a
    finding, so report appendices don't get glued onto the last finding.
    """
    level = len(heading_line) - len(heading_line.lstrip("#"))
    return _cut_at(re.compile(rf"^#{{1,{level}}}\s+(?!\[)", re.MULTILINE), block)


def parse_sherlock_findings(markdown: str) -> list[ParsedFinding]:
    findings = []
    for match, block in _blocks(markdown, SHERLOCK_RE):
        letter, number, title = match.groups()
        block = _cut_at(NON_FINDING_TOP_LEVEL_RE, block)
        url = None
        source = re.match(r"\s*Source:\s*(\S+)", block)
        if source:
            url = source.group(1)
            block = block[source.end():]
        findings.append(_build(f"{letter}-{number}", letter, title, block, url))
    return findings


# Cyfrin reports_md: `## Medium Risk` sections holding `### Title` findings, whose parts are
# bold inline labels (`**Description:** ...`, `**Recommended Mitigation:** ...`, `**Cyfrin:** Verified.`).
SEVERITY_SECTION_RE = re.compile(r"^##\s+(Critical|High|Medium|Low|Informational|Info|Gas[\w ]*)(?:\s+Risk)?\s*$",
                                 re.MULTILINE | re.IGNORECASE)
H3_RE = re.compile(r"^###\s+(.+?)\s*$", re.MULTILINE)
BOLD_LABEL_RE = re.compile(r"^\*\*([A-Z][\w &/'-]{1,40}?):\*\*\s*", re.MULTILINE)
SEVERITY_LETTER = {"critical": "C", "high": "H", "medium": "M", "low": "L", "informational": "I", "info": "I"}


def parse_severity_section_findings(markdown: str) -> list[ParsedFinding]:
    findings = []
    sections = list(SEVERITY_SECTION_RE.finditer(markdown))
    for index, section in enumerate(sections):
        end = sections[index + 1].start() if index + 1 < len(sections) else len(markdown)
        name = section.group(1).lower()
        letter = SEVERITY_LETTER.get(name, "G" if name.startswith("gas") else "I")
        body = _cut_at(re.compile(r"^#{1,2}\s+", re.MULTILINE), markdown[section.end(): end])
        for number, (match, block) in enumerate(_blocks(body, H3_RE), start=1):
            # Bold labels become subheadings so the shared section splitter sees them.
            block = BOLD_LABEL_RE.sub(lambda m: f"#### {'Team response' if m.group(1).lower() == 'cyfrin' else m.group(1)}\n", block)
            findings.append(_build(f"{letter}-{number:02d}", letter, match.group(1).strip(), block, None))
    return findings


# "*Submitted by [alice](...), also found by [bob](...), carol ([1](...), [2](...))*"
C4_CREDITS_RE = re.compile(r"\A\s*[*_]+\s*Submitted by\b.*?(?:\n\s*\n|\Z)", re.DOTALL | re.IGNORECASE)
MD_LINK_RE = re.compile(r"\[([^\]]*)\]\([^)]*\)")


def _c4_finders(credits: str) -> list[str]:
    text = MD_LINK_RE.sub(r"\1", credits)
    text = re.sub(r"\(\s*[\d,\s]+\)", "", text)  # "Trust (1, 2)" -> "Trust"
    text = re.sub(r"(?i)submitted by|also found by|and \d+ others?|[*_]", ",", text)
    names = [name.strip().strip(".,").strip() for name in re.split(r",|\band\b", text)]
    return [name for name in dict.fromkeys(names) if name and not name.isdigit()][:100]


C4_SECTION_RE = re.compile(r"^#\s+(High|Medium|Low)\s+Risk\b", re.MULTILINE | re.IGNORECASE)


def parse_c4_findings(markdown: str) -> list[ParsedFinding]:
    findings = []
    sections = [(m.start(), m.group(1)[0].upper()) for m in C4_SECTION_RE.finditer(markdown)]
    for match, block in _blocks(markdown, C4_RE):
        letter, number, title, url = match.groups()
        if letter not in "HML":
            # Some reports keep the submission id ("F-50"); the section heading carries the severity.
            letter = next((sev for start, sev in reversed(sections) if start < match.start()), letter)
        block = _cut_at(NON_FINDING_TOP_LEVEL_RE, block)
        block = re.split(r"^\*{3,}\s*$|^---\s*$", block, maxsplit=1, flags=re.MULTILINE)[0]
        # Warden credits are not part of the issue; keep them as finders only.
        credits = C4_CREDITS_RE.match(block)
        finders = _c4_finders(credits.group(0)) if credits else []
        if credits:
            block = block[credits.end():]
        finding = _build(f"{match.group(1)}-{number}", letter, title, block, url)
        finding.finders = finders
        findings.append(finding)
    return findings


# Report-level metadata.

FRONT_MATTER_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*\n", re.DOTALL)
ABOUT_RE = re.compile(r"^#{1,3}\s+(?:\d+\.\s*)?About\s+(.+?)\s*$", re.MULTILINE | re.IGNORECASE)
COMMIT_URL_RE = re.compile(r"https://github\.com/([\w.-]+/[\w.-]+)/(?:tree|commit|blob)/([0-9a-f]{40})")
# Digit lookarounds, not \b: "review_2025-03-01" has a word character before the year.
ISO_DATE_RE = re.compile(r"(?<!\d)(20\d\d)[-_.](0[1-9]|1[0-2])[-_.](0[1-9]|[12]\d|3[01])(?!\d)")
MONTHS = "january february march april may june july august september october november december".split()
LONG_DATE_RE = re.compile(
    r"\b(" + "|".join(MONTHS) + r")\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(20\d\d)\b",
    re.IGNORECASE,
)
FIRM_NAMES = ("pashov", "shieldify", "c4", "code4rena", "sherlock", "us", "the audit", "the auditor", "the team")


def parse_front_matter(markdown: str) -> dict[str, str]:
    match = FRONT_MATTER_RE.match(markdown)
    if not match:
        return {}
    meta = {}
    for line in match.group(1).splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            meta[key.strip()] = value.strip().strip('"')
    return meta


def find_date(*texts: str | None) -> str | None:
    for text in texts:
        if not text:
            continue
        iso = ISO_DATE_RE.search(text)
        if iso:
            return "-".join(iso.groups())
        long = LONG_DATE_RE.search(text)
        if long:
            month = MONTHS.index(long.group(1).lower()) + 1
            return f"{long.group(3)}-{month:02d}-{int(long.group(2)):02d}"
    return None


def parse_report_meta(markdown: str) -> ReportMeta:
    meta = ReportMeta(front_matter=parse_front_matter(markdown))

    for match in ABOUT_RE.finditer(markdown):
        name = match.group(1).strip(" *")
        if any(name.lower().startswith(firm) for firm in FIRM_NAMES):
            continue
        meta.protocol = name
        following = markdown[match.end():]
        next_heading = re.search(r"^#{1,3}\s", following, re.MULTILINE)
        meta.summary = following[: next_heading.start() if next_heading else 3000].strip()[:3000]
        break

    commit = COMMIT_URL_RE.search(markdown)
    if commit:
        meta.scope_repo, meta.audited_commit = commit.group(1), commit.group(2)

    return meta
