from scsi.knowledge.sources import SOURCES
from scsi.knowledge.sources.audit_archive import (FIRMS, AuditArchiveSource, clean_title, parse_chainsecurity,
                                                  parse_halborn, parse_mixbytes, parse_ottersec, parse_peckshield,
                                                  protocol_name, report_language, url_key)
from scsi.knowledge.sources.base import DocRef
from scsi.knowledge.pdftext import single_letter_ratio


PECKSHIELD = """\
3.1 Accommodation of Non-ERC20-Compliant Tokens . . . . . . . . . . . 12
11/34 PeckShield Audit Report #: 2021-248
Public
3 | Detailed Results
3.1 Proper Initialization of secondsInsideInitial in
_stakeToken()
• ID: PVE-001
• Severity: Low
• Likelihood: Low
• Impact: Low
• Target: UniswapV3Staker
• Category: Coding Practices [4]
Description
The staker records the initial secondsInside only when liquidity is large.
12/34 PeckShield Audit Report #: 2021-248
Public
As a result, it may calculate an unexpected amount of vested tokens.
Recommendation Properly record the initial secondsInside for the newStake.
Status The issue has been fixed by this commit: af5bd83.
3.2 T rust Issue of Admin Keys
• ID: PVE-002
• Severity: Medium
• Likelihood: Medium
• Impact: Medium
• Target: Multiple Contracts
Description
The owner can configure protocol parameters.
RecommendationTransfer the privileges to a multi-sig.
StatusThe issue has been mitigated.
4 | Conclusion
In this audit we analyzed the design.
"""

CHAINSECURITY = """\
5.1 Unredeemable Troves Can Pay Minimum
Interest Rate
Design
Medium
Version 1
Code Partially Corrected
CS-BOLD-005
A trove that has less than MIN_DEBT is marked as unredeemable and can pay the minimum rate.
Liquity - Bold - ChainSecurity - © Decentralized Security AG
17
Code partially corrected:
Unredeemable troves have been renamed to zombie troves.
6 Resolved Findings
Here, we list findings that have been resolved.
7.1 LzToken Is Not Set After Initialization
Note
Version 1
When the L1GovernanceRelay is initialized, the lzToken address is not set, so reclaiming reverts.
#002 Manager Can Steal Bridged Assets via Deliberate Non-Fill
Trust High Version 1 Code Corrected ✓
The refund address is decoded from caller-supplied extra data and is never restricted to the safe.
Code Corrected
The refund address is now set to the calling safe.
"""

OTTERSEC = """\
OS-BKT-ADV-00 [crit] | Improper Conversion . . . . . . . . . . . . 6
Bucket Protocol Audit 04 | Vulnerabilities
OS-BKT-ADV-00 [crit] | Improper Conversion
Description
record_repay_capped does not adjust the amount to the collateral decimals.
Remediation
Correctly convert the amount based on the decimals of the collateral token.
Patch
Fixed in 2b68221.
© 2023 Otter Audits LLC. All Rights Reserved. 6 / 19
Lulo Audit 04 — Vulnerabilities
Failure to Segregate Referral Supply Across Allocations CRITICALCRITICAL OS-LUO-ADV -
02
Description
The referral supply of withdraw_allwithdraw_all is shared across allocations.
Remediation
Track the supply per allocation.
Bucket Protocol Audit 05 | General Findings
OS-BKT-SUG-00 |Unnecessary Extra Reference
Description
The code takes a mutable reference twice.
Remediation
Take the reference once.
A— Vulnerability Rating Scale
We rated our findings according to the following scale.
"""

HALBORN = """\
FINDINGS & TECH
DETAILS
4.1 (HAL-01)
CURVEPOOL.EXCHANGEUNDERLYING() CALL
COULD CONSTANTLY REVERT - HIGH
(7.5)
Commit IDs affected:
- 90285107de8a6754954c303cd69d97b5fdb4e248
Description:
In the LybraConfigurator contract, distributeRewards() calls exchange_underlying().
21
Risk Level:
Likelihood - 3
Recommendation:
Wrap the call in a try/catch.
Remediation Plan:
SOLVED: The Lybra team added a try/catch.
3.2 (HAL-02) FLOATING PRAGMA - LOW
Description:
Contracts use the floating pragma ^0.8.0.
Recommendations:
Lock the pragma version.
Remediation Plan:
ACKNOWLEDGED: The team will lock it later.
5 AUTOMATED TESTING
Slither output.
"""

MIXBYTES = """\
2.3 WARNING
WRN-1 Potential front running attack or losing of allowance
File ERC20Permit.sol
Severity Warning
Status Acknowledged
DESCRIPTION
The _approve method replaces the allowance.
RECOMMENDATION
We suggest to add permitIncrease and permitDecrease methods.
2.4 Low
L-1 Inconsistent PriceStorage bounds can block all new price
updates
Severity Low Status Fixed in a7f20d7c
Description
setMinPrice() does not check the last price.
14
Recommendation
We recommend enforcing consistency with the last price.
Client's Commentary:
Fixed. 13fadf8
3. About MixBytes
MixBytes is a leading provider of audits.
"""


def test_peckshield():
    findings = parse_peckshield(PECKSHIELD, "https://example.org/r.pdf")
    assert [(f.local_id, f.severity_original) for f in findings] == [("PVE-001", "Low"), ("PVE-002", "Medium")]
    first, second = findings
    assert first.title == "Proper Initialization of secondsInsideInitial in _stakeToken()"
    assert "unexpected amount" in first.description and "PeckShield Audit Report" not in first.description
    assert first.recommendation.startswith("Properly record")
    assert "af5bd83" in first.team_response and first.location == "UniswapV3Staker"
    assert second.title == "Trust Issue of Admin Keys"
    assert second.recommendation == "Transfer the privileges to a multi-sig."
    assert "Conclusion" not in second.body


def test_chainsecurity():
    findings = parse_chainsecurity(CHAINSECURITY, None)
    assert [(f.local_id, f.severity_original, f.title) for f in findings] == [
        ("CS-BOLD-005", "Medium", "Unredeemable Troves Can Pay Minimum Interest Rate"),
        ("CS-02", "Note", "LzToken Is Not Set After Initialization"),
        ("CS-03", "High", "Manager Can Steal Bridged Assets via Deliberate Non-Fill"),
    ]
    first = findings[0]
    assert "MIN_DEBT" in first.description and "Decentralized Security AG" not in first.description
    assert first.team_response.startswith("Code partially corrected: Unredeemable")
    assert "Resolved Findings" not in first.body
    assert findings[2].team_response.startswith("Code corrected")


def test_ottersec():
    findings = parse_ottersec(OTTERSEC, None)
    assert [(f.local_id, f.severity_original, f.title) for f in findings] == [
        ("OS-BKT-ADV-00", "Critical", "Improper Conversion"),
        ("OS-LUO-ADV-02", "Critical", "Failure to Segregate Referral Supply Across Allocations"),
        ("OS-BKT-SUG-00", "Informational", "Unnecessary Extra Reference"),
    ]
    assert findings[0].recommendation.startswith("Correctly convert") and findings[0].team_response == "Fixed in 2b68221."
    assert "withdraw_all " in findings[1].description  # code drawn twice is read once
    assert "Rating Scale" not in findings[2].body


def test_halborn():
    findings = parse_halborn(HALBORN, None)
    assert [(f.local_id, f.severity_original, f.title) for f in findings] == [
        ("HAL-01", "High", "Curvepool.exchangeunderlying() call could constantly revert"),
        ("HAL-02", "Low", "Floating pragma"),
    ]
    assert findings[0].description.startswith("In the LybraConfigurator")
    assert findings[0].recommendation == "Wrap the call in a try/catch." and findings[0].team_response.startswith("SOLVED")
    assert "Slither" not in findings[1].body and findings[1].recommendation == "Lock the pragma version."


def test_mixbytes():
    findings = parse_mixbytes(MIXBYTES, None)
    assert [(f.local_id, f.severity_original, f.title) for f in findings] == [
        ("WRN-1", "Medium (Warning)", "Potential front running attack or losing of allowance"),
        ("L-1", "Low", "Inconsistent PriceStorage bounds can block all new price updates"),
    ]
    assert findings[0].location == "ERC20Permit.sol" and "permitIncrease" in findings[0].recommendation
    assert findings[1].team_response.startswith("Fixed. 13fadf8") and "About MixBytes" not in findings[1].body


def test_severity_scale_normalises():
    from scsi.knowledge.taxonomy import normalize_severity

    assert normalize_severity("Medium (Warning)") == "medium"
    assert normalize_severity("Informational (Comment)") == "info"
    assert normalize_severity("Note") == "info"


def test_helpers():
    assert clean_title("Improved Signature Validation in NativeMetaT ransaction") == \
        "Improved Signature Validation in NativeMetaTransaction"
    assert url_key("https://github.com/trailofbits/publications/blob/master/reviews/X%20Y.pdf") == \
        url_key("https://github.com/trailofbits/publications/blob/0ab1c2d/reviews/X Y.pdf")
    assert protocol_name("PeckShield Audit Report Stone v1.0", "") == "Stone"
    assert protocol_name("Lido v3", "") == "Lido v3"
    assert protocol_name("View PDF", "Caldera\nSecurity Assessment\n") == "Caldera"
    assert report_language("use anchor_lang; Solana Solana Solana fn a( fn b( pub fn c() lib.rs x.rs") == "solana"
    assert single_letter_ratio("C o n s t e l l a t i o n") > 0.9


def test_registered_and_parse_by_firm():
    assert "audit-archive" in SOURCES
    names = list(SOURCES)
    assert names.index("audit-archive") == names.index("informal") + 1
    assert "omniscia" not in FIRMS
    ref = DocRef(external_id="reports/peckshield/x.pdf", fetch_url="", url="https://example.org/x.pdf",
                 title="PeckShield Audit Report Handle v1.0", extra={"firm": "peckshield", "date": "2021",
                                                                     "project": "PeckShield  Handle"})
    report = AuditArchiveSource().parse(ref, "October 11, 2021\n" + PECKSHIELD).reports[0]
    assert report.firm == "PeckShield" and report.protocol == "Handle" and len(report.findings) == 2
    assert report.report_date == "2021-10-11"
    disabled = DocRef(external_id="reports/omniscia/x.html", fetch_url="", url="u", title="t", extra={"firm": "omniscia"})
    assert AuditArchiveSource().parse(disabled, "anything").reports == []
