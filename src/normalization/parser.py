import re
from dataclasses import dataclass


FINDING_HEADING_RE = re.compile(
    r"^#\s+\[([A-Z]+)-(\d+)\]\s+(.+?)\s*$",
    re.MULTILINE,
)


SECTION_HEADING_RE = re.compile(
    r"^(#{2,5})\s+(.+?)\s*$",
    re.MULTILINE,
)


@dataclass
class ParsedFinding:
    external_finding_id: str
    severity: str
    title: str
    description: str | None = None
    impact: str | None = None
    likelihood: str | None = None
    recommendation: str | None = None
    poc: str | None = None
    attack_path: str | None = None
    code_location: str | None = None
    raw_text: str | None = None


def clean_heading(text: str) -> str:
    """
    Normalize Markdown heading text.

    Examples:

        **Impact:** High
        Description:
        Proof of Concept
        Appendix: PoC

    become easier to classify.
    """

    text = text.strip()

    # Remove Markdown emphasis.
    text = text.replace("**", "")
    text = text.replace("__", "")

    # Remove trailing colon.
    text = re.sub(r":\s*$", "", text)

    # Normalize whitespace.
    text = re.sub(r"\s+", " ", text)

    return text.strip()


def normalize_section_name(section_name: str) -> str | None:
    """
    Convert many Pashov section variants into
    our internal normalized names.
    """

    name = clean_heading(section_name).lower()

    # Description
    if name == "description":
        return "description"

    # Recommendation / remediation / fixes
    if name in {
        "recommendation",
        "recommendations",
        "remediation",
        "fix",
        "fixes",
    }:
        return "recommendation"

    # Proof of concept
    if name in {
        "proof of concept",
        "proof of concept (poc)",
        "poc",
        "proof of concept/poc",
        "appendix: poc",
    }:
        return "poc"

    # Impact
    if name == "impact":
        return "impact"

    # Likelihood
    if name == "likelihood":
        return "likelihood"

    # Code / affected files
    if name in {
        "affected files",
        "affected file",
        "affected contracts",
        "affected contract",
        "code location",
        "code locations",
        "vulnerable code",
    }:
        return "code_location"

    # Attack path / flow / scenario
    if name in {
        "attack path",
        "attack paths",
        "attack flow",
        "attack flow example",
        "attack scenario",
        "attack scenarios",
        "vulnerability path",
    }:
        return "attack_path"

    return None


def extract_heading_sections(block: str) -> list[tuple[str, str]]:
    """
    Extract Markdown sections from ## through ##### headings.

    Returns:

        [
            ("description", "..."),
            ("recommendation", "..."),
            ("poc", "...")
        ]
    """

    matches = list(SECTION_HEADING_RE.finditer(block))
    sections: list[tuple[str, str]] = []

    for index, match in enumerate(matches):
        heading = match.group(2)

        start = match.end()

        end = (
            matches[index + 1].start()
            if index + 1 < len(matches)
            else len(block)
        )

        body = block[start:end].strip()

        normalized = normalize_section_name(heading)

        if normalized and body:
            sections.append((normalized, body))

    return sections


def extract_section(block: str, target: str) -> str | None:
    """
    Extract a normalized Markdown section.

    Supports ##, ###, #### and ##### headings.
    """

    sections = extract_heading_sections(block)

    values = [
        body
        for name, body in sections
        if name == target
    ]

    if not values:
        return None

    return "\n\n".join(values)


def extract_inline_metadata(
    block: str,
) -> tuple[str | None, str | None]:
    """
    Extract Impact and Likelihood when they are written inline.

    Examples:

        **Impact:** High
        **Likelihood:** High

    or:

        ## **Impact:** High
    """

    impact_match = re.search(
        r"(?:^|\n)\s*(?:#+\s*)?"
        r"\**Impact\**\s*:\s*([^\n]+)",
        block,
        re.IGNORECASE,
    )

    likelihood_match = re.search(
        r"(?:^|\n)\s*(?:#+\s*)?"
        r"\**Likelihood\**\s*:\s*([^\n]+)",
        block,
        re.IGNORECASE,
    )

    impact = (
        impact_match.group(1).strip()
        if impact_match
        else None
    )

    likelihood = (
        likelihood_match.group(1).strip()
        if likelihood_match
        else None
    )

    return impact, likelihood


def parse_report(markdown: str) -> list[ParsedFinding]:
    """
    Parse all vulnerability findings from one Markdown audit report.
    """

    matches = list(FINDING_HEADING_RE.finditer(markdown))

    findings: list[ParsedFinding] = []

    for index, match in enumerate(matches):
        severity = match.group(1)
        number = match.group(2)
        title = match.group(3).strip()

        start = match.start()

        end = (
            matches[index + 1].start()
            if index + 1 < len(matches)
            else len(markdown)
        )

        block = markdown[start:end].strip()

        impact, likelihood = extract_inline_metadata(block)

        section_impact = extract_section(
            block,
            "impact",
        )

        section_likelihood = extract_section(
            block,
            "likelihood",
        )

        finding = ParsedFinding(
            external_finding_id=f"{severity}-{number}",
            severity=severity,
            title=title,
            description=extract_section(
                block,
                "description",
            ),
            impact=section_impact or impact,
            likelihood=section_likelihood or likelihood,
            recommendation=extract_section(
                block,
                "recommendation",
            ),
            poc=extract_section(
                block,
                "poc",
            ),
            attack_path=extract_section(
                block,
                "attack_path",
            ),
            code_location=extract_section(
                block,
                "code_location",
            ),
            raw_text=block,
        )

        findings.append(finding)

    return findings