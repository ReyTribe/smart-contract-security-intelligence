"""
What each bug-bounty platform requires of a submission, from its published rules
(checked 2026-10-28; platforms change them, so each profile links its source):
the lowest severity it pays, whether a runnable PoC is mandatory, its severity
scale, the report layout its triagers expect and the conduct rules that get
researchers banned. `bounty.render_submission` writes the report in that layout and
`readiness` lists what still blocks a submission.
"""

from dataclasses import dataclass, field

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]

# Immunefi Vulnerability Severity Classification System v2.3, smart contracts.
IMMUNEFI_IMPACTS = {
    "critical": [
        "Manipulation of governance voting result deviating from voted outcome",
        "Direct theft of any user funds, whether at-rest or in-motion, other than unclaimed yield",
        "Direct theft of any user NFTs, whether at-rest or in-motion, other than unclaimed royalties",
        "Permanent freezing of funds",
        "Permanent freezing of NFTs",
        "Unauthorized minting of NFTs",
        "Predictable or manipulable RNG that results in abuse of the principal or NFT",
        "Unintended alteration of what the NFT represents (e.g. token URI, payload, artistic content)",
        "Protocol insolvency",
    ],
    "high": [
        "Theft of unclaimed yield",
        "Theft of unclaimed royalties",
        "Permanent freezing of unclaimed yield",
        "Permanent freezing of unclaimed royalties",
        "Temporary freezing of funds",
        "Temporary freezing NFTs",
    ],
    "medium": [
        "Smart contract unable to operate due to lack of token funds",
        "Block stuffing",
        "Griefing (e.g. no profit motive for an attacker, but damage to the users or the protocol)",
        "Theft of gas",
        "Unbounded gas consumption",
    ],
    "low": ["Contract fails to deliver promised returns, but doesn't lose value"],
}
# Words in a finding's impact text -> the v2.3 impact it most likely is (first match wins).
IMPACT_HINTS = [
    ("governance", "Manipulation of governance voting result deviating from voted outcome"),
    ("insolven", "Protocol insolvency"),
    ("unclaimed yield", "Theft of unclaimed yield"),
    ("royalt", "Theft of unclaimed royalties"),
    ("mint", "Unauthorized minting of NFTs"),
    ("nft", "Direct theft of any user NFTs, whether at-rest or in-motion, other than unclaimed royalties"),
    ("permanent", "Permanent freezing of funds"),
    ("stuck", "Permanent freezing of funds"),
    ("frozen", "Temporary freezing of funds"),
    ("freez", "Temporary freezing of funds"),
    ("dos", "Temporary freezing of funds"),
    ("theft", "Direct theft of any user funds, whether at-rest or in-motion, other than unclaimed yield"),
    ("steal", "Direct theft of any user funds, whether at-rest or in-motion, other than unclaimed yield"),
    ("drain", "Direct theft of any user funds, whether at-rest or in-motion, other than unclaimed yield"),
    ("grief", "Griefing (e.g. no profit motive for an attacker, but damage to the users or the protocol)"),
    ("gas", "Unbounded gas consumption"),
]


@dataclass
class Platform:
    name: str
    min_severity: str              # lowest severity the platform pays by default (programs can differ)
    poc_required: str              # "all" | "high+" | "recommended"
    scale: str
    layout: str                    # report layout used by render_submission
    source: str
    rules: list[str] = field(default_factory=list)


COMMON_RULES = [
    "PoCs run only on a local fork or local chain: testing against mainnet or a public testnet is a ban.",
    "Submit only through the platform; never contact the project or disclose publicly before it is fixed and paid.",
    "Claim only the in-scope assets and impacts that apply: misrepresenting scope, impact or severity is a ban.",
]

PLATFORMS: dict[str, Platform] = {
    "immunefi": Platform(
        "Immunefi", "low", "all", "Immunefi Severity Classification System v2.3 (impact-based)", "immunefi",
        "https://immunefi.com/rules/",
        COMMON_RULES + [
            "A runnable PoC is required for smart-contract reports; reports without one are not paid.",
            "AI-generated or scanner reports that lack the required information are banned: every claim must be "
            "checked and the PoC must run.",
            "Choose exactly the v2.3 impact the PoC demonstrates; Primacy of Impact programs accept in-scope impacts on "
            "out-of-scope assets, Primacy of Rules programs do not.",
            "English only, one bug per report, KYC is needed before payment.",
        ]),
    "code4rena": Platform(
        "Code4rena bounty", "high", "all", "Critical / High (bounty repos may allow lower)", "generic",
        "https://docs.code4rena.com/bounties",
        COMMON_RULES + ["Only Critical and High are accepted unless the bounty says otherwise.",
                        "A coded, runnable PoC is required; each submission needs a 25 USDC deposit."]),
    "sherlock": Platform(
        "Sherlock", "medium", "high+", "Sherlock High / Medium criteria", "sherlock",
        "https://docs.sherlock.xyz/bug-bounties/post-launch-bounty/platform-rules",
        COMMON_RULES + ["High/Critical submissions can require staking; follow the program's validity criteria."]),
    "cantina": Platform(
        "Cantina", "low", "high+", "Cantina Critical / High / Medium / Low", "cantina",
        "https://docs.cantina.xyz/researchers/participation",
        COMMON_RULES + ["Describe the bug in under ~150 words, state assumptions, keep the PoC minimal."]),
    "hackenproof": Platform(
        "HackenProof", "low", "recommended", "set by the program", "hackenproof",
        "https://docs.hackenproof.com/bug-bounty/bug-bounty-process",
        COMMON_RULES + ["Report within 24 hours of discovery; severity is decided by the client."]),
}
DEFAULT = Platform("Bounty platform", "low", "high+", "set by the program", "generic", "",
                   COMMON_RULES + ["Read the program's own rules: they override these defaults."])


def profile(platform: str) -> Platform:
    return PLATFORMS.get(platform, DEFAULT)


def suggest_impact(severity: str, impact_text: str) -> str:
    """The Immunefi v2.3 impact that best fits a finding, within its severity when possible."""
    text = (impact_text or "").lower()
    allowed = IMMUNEFI_IMPACTS.get(severity, [])
    hinted = [impact for word, impact in IMPACT_HINTS if word in text]
    return next((i for i in hinted if i in allowed), hinted[0] if hinted else (allowed[0] if allowed else ""))


def impact_severity(impact: str) -> str | None:
    return next((s for s, impacts in IMMUNEFI_IMPACTS.items() if impact in impacts), None)


def readiness(platform: str, severity: str, poc_status: str | None, impact: str = "") -> list[str]:
    """What still blocks submitting this report on the platform (empty = nothing known)."""
    p = profile(platform)
    blockers = []
    if SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index(p.min_severity):
        blockers.append(f"{p.name} pays {p.min_severity} and above; this is {severity}")
    needs_poc = p.poc_required == "all" or (p.poc_required == "high+" and severity in {"high", "critical"})
    if needs_poc and poc_status != "confirmed":
        blockers.append(f"{p.name} requires a runnable PoC for this report and none has passed yet")
    if platform == "immunefi":
        if not impact:
            blockers.append("choose the Immunefi v2.3 impact this PoC demonstrates")
        elif impact_severity(impact) not in {None, severity}:
            blockers.append(f"the impact '{impact}' is {impact_severity(impact)} on the v2.3 scale, not {severity}")
    return blockers
