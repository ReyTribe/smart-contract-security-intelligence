from scsi.knowledge.sources import SOURCES
from scsi.knowledge.sources.audit_archive import (FIRMS, AuditArchiveSource, already_reported, clean_title,
                                                  first_sentence_title, parse_abdk, parse_bailsec, parse_cantina,
                                                  parse_certora, parse_chainsecurity, parse_dedaub, parse_halborn,
                                                  parse_mixbytes, parse_nethermind, parse_openzeppelin,
                                                  parse_ottersec, parse_peckshield, protocol_name, report_language,
                                                  report_tokens, url_key)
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


ABDK = """\
CVF-4. FIXED ................................... 10
6 Major Issues
CVF-4 FIXED
• Category Suboptimal • Source BatchExecutor.sol
Description Ignoring operation results could make it harder to investigate errors.Proceed-
ing after a failed operation could cause problems.
Recommendation Consider emitting events with operation results.
Client Comment We added a flag to toggle on/off partial failures.
 
39 // We purposely ignore success and return values since the
 
10
7 Moderate Issues
CVF-1 INFO
• Category Flaw • Source QuarkWallet.sol
Recommendation Consider wrapping the revert reasons of a called script into a named error.
 
308 revert EmptyCode();
 
3.5 CVF-5
• Severity Critical • Status Fixed
• Category Flaw • Source ECDSA.sol
Description The ECDSA recover precompile signals error by returning empty output, rather than by reverting, so this check does not make much sense for any input.
Listing 5:
12 require(signer != address(0));
"""

ABDK_OLD = """\
2.5 Major Flaws
This section lists major flaws, which were found in the token smart contract.
1. Line 157 : tranches[i].price should be checked against zero to prevent
division by zero in the future sale. Otherwise any sale in this tranche will fail.
2. Line 160 : the sale can be finalized twice.
3. Our Recommendations
1. Fix the major flaw.
"""

NETHERMIND = """\
7.1 [Critical] Unauthorized user can update and retract offers . . . . . . . . . . . 9
NM-0162 - MANGROVE - SECURITY REVIEW
7 Issues
7.1 [Critical] Unauthorized user can update and retract offers within a
bundle
File(s): MangroveAmplifier.sol
Description: In the updateBundle(...) function, the bundle is identified using a bundleId.
9
NM-0162 - MANGROVE - SECURITY REVIEW
The outbound token is set by the caller and can be manipulated.
Recommendation(s): Consider validating the outbound_token input.
Status: Fixed.
Update from the client: Offer bundles are now mapped uniquely to their bundleId.
7.2 [Best Practices] Unused imports
File(s): MangroveOrder.sol
Description: The contract imports a library it never uses.
Recommendation(s): Remove the import.
Status: Fixed.
8 Documentation Evaluation
Software documentation refers to the written information.
"""

CANTINA = """\
3.1.1 Out-of-sync pot data . . . . . . . . . . . . 4
3 Findings
3.1 Medium Risk
3.1.1 Out-of-sync DSRAuthOracle's pot data leads to
conversion factor jumps
Severity: Medium Risk
Context: DSRAuthOracle.sol#L68, DSROracleBase.sol#L49
Description: The DSRAuthOracle uses the cached pot data to extrapolate the conversion rate.
Recommendation: Consider enforcing that pot data updates arrive in order.
Spark: Fixed in PR 23.
Cantina Managed: Verified.
3.2 Gas Optimization
3.2.1 Cache the storage read
Severity: Gas Optimization
Context: ProxyStorage.sol#L7-L10
The state variable is read twice from storage in the same function.
Recommendation: Cache it in memory.
CpiContext: :new_with_signer(
Brink: Fixed in commit 3afeaf1.
Spearbit: Resolved.
4 Appendix
"""

BAILSEC = """\
bailsec.io 7
Issue_03 Chainlink gas price feed is deemed unsuitable to use
Severity High
Description As per Chainlink team, the Gas Oracle is considered as unsuitable to
use.
Bailsec.io
- 13 -
In the worst case scenario, users could drain the protocol.
Recommendations Consider incorporating a reliable gas oracle.
Comments /
Resolution
Acknowledged.
Bailsec.io
- 14 -
LiquidationRewardsManager
The LiquidationRewardsManager contract is an externally deployed contract.
Privileged Functions
- transferOwnership
Issue General Governance Privileges can result in a full loss of funds
Severity Governance
Description The full architecture assumes that the governance body is trusted.
Recommendations Consider incorporating a multisig as owner.
Comments / Resolution Resolved.
"""

DEDAUB = """\
LOW SEVERITY\u200b
L1\u200bThe Harvester contract creates frontrunning opportunities\u200b
L1The Harvester contract creates frontrunning opportunitiesLOWacknowledgedAcknowledged*Accepted by the team.*The `autoCompound` function charges a fee only when asked.
Anyone can call it with `chargeFee == true`.
OTHER / ADVISORY ISSUES\u200b
A1\u200bCompiler bugs\u200b
A1Compiler bugsADVISORYinfoThe code is compiled with Solidity `0.8.24`, which has no known bugs.
DISCLAIMER\u200b
The audited contracts have been analyzed using automated techniques.
"""

OPENZEPPELIN_IDS = """\
Critical severity
[C01] Users can steal funds
Whenever users deposit assets into a reserve, they choose whether the assets can be used as collateral.
Consider preventing users from setting the flag to false when deposits secure a loan.
**Update**: *Fixed in MR#38.*
Low severity
[L01] Erroneous docstrings
Several docstrings were found to be erroneous and should be fixed, as listed below in detail.
Conclusion
Originally, 6 critical issues were found.
"""

OPENZEPPELIN = """\
Medium Severity
Potential Denial-of-Service While Iterating Hooks
Low Severity
Possible Initialization of an Unusable Account

Medium Severity
Potential Denial-of-Service While Iterating Hooks
Using `EnumerableSet.values()` within state-changing functions is risky because it can exceed the gas limit.
Consider documenting that owners should limit the number of hooks.
***Update:** Partially resolved in pull request #372.*

 591f7aad-689a-44c2-a02f-d5d2d5914bde 
Front-Running Scenarios During Key Registration
The contract utilizes two mappings for key registration, which lets an attacker pre-empt a legitimate user.
***Update:** Acknowledged, not resolved.*
Low severity title in sentence case after the update
The `initialize` function performs no validation of its array arguments, so accounts can be unusable.
Consider adding a validation check.
Conclusion
The audit identified multiple medium-severity findings.
"""

CERTORA = """\
I-01. Inconsistent naming of access control functions. ........................ 7
Informational Severity Issues
H-02 Incorrect Asset Unstaking Logic Leads to
Over-Unstaking
Severity: High Impact: High Likelihood: Medium
Files: Status: Fixed
Description : The function incorrectly assumes that a zero value always means completion.
Recommendation: Track the operators that were processed.
Customer’s response : PR150 fixes this.
Fix review: The vulnerability appears properly remediated.
Draft
List of Main Issues Discovered
Severity: High
Issue: Loss of assets
Description: Amounts confused for BentoBox shares in multiple places
Mitigation/Fix: Removed wrong conversions between amounts and shares
Disclaimer
The Certora Prover takes as input a contract and a specification.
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



def test_abdk():
    findings = parse_abdk(ABDK, None)
    assert [(f.local_id, f.severity_original, f.title) for f in findings] == [
        ("CVF-4", "High (Major)", "Ignoring operation results could make it harder to investigate errors"),
        ("CVF-1", "Medium (Moderate)", "Consider wrapping the revert reasons of a called script into a named error"),
        ("CVF-5", "Critical",
         "The ECDSA recover precompile signals error by returning empty output, rather than by reverting, so this check"),
    ]
    first = findings[0]
    assert first.location == "BatchExecutor.sol" and first.recommendation.startswith("Consider emitting")
    assert first.team_response == "We added a flag to toggle on/off partial failures."  # the code listing is cut
    assert "purposely" not in first.body and "Moderate Issues" not in first.body
    assert "require(signer" not in findings[2].description
    assert first_sentence_title("This loop shouldn’t run when “x” equals “type(uint256).max”.") == \
        "This loop shouldn’t run when “x” equals “type(uint256).max”"
    old = parse_abdk(ABDK_OLD, None)
    assert [(f.local_id, f.severity_original, f.location) for f in old] == [
        ("2.5.1", "High (Major)", "Line 157"), ("2.5.2", "High (Major)", "Line 160")]
    assert old[0].title == "Tranches[i].price should be checked against zero to prevent division by zero in the future sale"
    assert "Our Recommendations" not in old[1].body


def test_nethermind():
    findings = parse_nethermind(NETHERMIND, None)
    assert [(f.local_id, f.severity_original, f.title) for f in findings] == [
        ("7.1", "Critical", "Unauthorized user can update and retract offers within a bundle"),
        ("7.2", "Informational (Best Practices)", "Unused imports"),
    ]
    first = findings[0]
    assert first.location == "MangroveAmplifier.sol" and "SECURITY REVIEW" not in first.description
    assert "manipulated" in first.description and first.recommendation.startswith("Consider validating")
    assert first.team_response.startswith("Fixed.") and "mapped uniquely" in first.team_response
    assert "Documentation Evaluation" not in findings[1].body


def test_cantina():
    findings = parse_cantina(CANTINA, None)
    assert [(f.local_id, f.severity_original, f.title) for f in findings] == [
        ("3.1.1", "Medium Risk", "Out-of-sync DSRAuthOracle's pot data leads to conversion factor jumps"),
        ("3.2.1", "Gas Optimization", "Cache the storage read"),
    ]
    first, second = findings
    assert first.location == "DSRAuthOracle.sol#L68, DSROracleBase.sol#L49"
    assert first.recommendation.startswith("Consider enforcing")
    assert first.team_response == "Spark: Fixed in PR 23.\nCantina Managed: Verified."
    assert second.description.startswith("The state variable is read twice")  # no `Description:` label
    assert "CpiContext" in second.recommendation and second.team_response.startswith("Brink: Fixed")
    assert "Appendix" not in second.body


def test_bailsec():
    findings = parse_bailsec(BAILSEC, None)
    assert [(f.local_id, f.severity_original, f.title) for f in findings] == [
        ("Issue_03", "High", "Chainlink gas price feed is deemed unsuitable to use"),
        ("Issue_02", "Informational (Governance)", "General Governance Privileges can result in a full loss of funds"),
    ]
    first = findings[0]
    assert "drain the protocol" in first.description and "13" not in first.description
    assert first.recommendation == "Consider incorporating a reliable gas oracle."
    assert first.team_response == "Acknowledged."  # the next contract's overview is not part of it
    assert findings[1].team_response == "Resolved."


def test_dedaub():
    findings = parse_dedaub(DEDAUB, None)
    assert [(f.local_id, f.severity_original, f.title) for f in findings] == [
        ("L1", "Low", "The Harvester contract creates frontrunning opportunities"),
        ("A1", "Informational (Advisory)", "Compiler bugs"),
    ]
    first = findings[0]
    assert first.description.startswith("The `autoCompound` function") and "chargeFee == true" in first.description
    assert first.team_response == "Acknowledged: Accepted by the team."
    assert "DISCLAIMER" not in findings[1].body and findings[1].description.startswith("The code is compiled")


def test_openzeppelin():
    findings = parse_openzeppelin(OPENZEPPELIN_IDS, None)
    assert [(f.local_id, f.severity_original, f.title) for f in findings] == [
        ("C01", "Critical", "Users can steal funds"), ("L01", "Low", "Erroneous docstrings")]
    assert findings[0].recommendation.startswith("Consider preventing") and findings[0].team_response == "Fixed in MR#38."
    assert "Conclusion" not in findings[1].body
    findings = parse_openzeppelin(OPENZEPPELIN, None)  # the table of contents yields nothing
    assert [(f.local_id, f.severity_original, f.title) for f in findings] == [
        ("M01", "Medium", "Potential Denial-of-Service While Iterating Hooks"),
        ("M02", "Medium", "Front-Running Scenarios During Key Registration"),
        ("M03", "Medium", "Low severity title in sentence case after the update"),
    ]
    assert findings[0].recommendation.startswith("Consider documenting")
    assert findings[0].team_response == "Partially resolved in pull request #372."
    assert "591f7aad" not in findings[0].body and findings[1].recommendation is None
    assert "Conclusion" not in findings[2].body


def test_certora():
    findings = parse_certora(CERTORA, None)
    assert [(f.local_id, f.severity_original, f.title) for f in findings] == [
        ("H-02", "High", "Incorrect Asset Unstaking Logic Leads to Over-Unstaking"),
        ("Issue-02", "High", "Loss of assets"),
    ]
    first, second = findings
    assert first.description.startswith("The function incorrectly") and first.recommendation.startswith("Track")
    assert first.team_response == "PR150 fixes this.\nThe vulnerability appears properly remediated."
    assert "List of Main Issues" not in first.body and "Draft" not in first.body
    assert second.recommendation.startswith("Removed wrong") and "Disclaimer" not in second.body


def test_already_reported_matches_firm_day_and_project():
    reports = [("cantinaspearbit", "2025-04-30", report_tokens("2025-04-30-horizen-migration-smart-contract-audit"))]
    entry = {"project": "Horizen", "title": "Horizen migration", "date": "2025-04-30"}
    assert already_reported("Cantina", entry, reports)
    assert not already_reported("Cantina", {**entry, "date": "2025-05-01"}, reports)
    assert not already_reported("OpenZeppelin", entry, reports)
    assert not already_reported("Cantina", {**entry, "project": "Morpho", "title": "Morpho Blue"}, reports)
    assert not already_reported("Cantina", {**entry, "date": "2025"}, reports)


def test_severity_scale_normalises():
    from scsi.knowledge.taxonomy import normalize_severity

    assert normalize_severity("Medium (Warning)") == "medium"
    assert normalize_severity("Informational (Comment)") == "info"
    assert normalize_severity("Note") == "info"
    for word, level in (("High (Major)", "high"), ("Low (Minor)", "low"), ("Medium Risk", "medium"),
                        ("Gas Optimization", "gas"), ("Informational (Governance)", "info"),
                        ("Informational (Best Practices)", "info"), ("Critical Risk", "critical")):
        assert normalize_severity(word) == level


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
    assert "omniscia" not in FIRMS and "quantstamp" not in FIRMS and "runtimeverification" not in FIRMS
    assert {"abdk", "nethermind", "bailsec", "certora", "dedaub", "cantina", "openzeppelin"} <= set(FIRMS)
    ref = DocRef(external_id="reports/peckshield/x.pdf", fetch_url="", url="https://example.org/x.pdf",
                 title="PeckShield Audit Report Handle v1.0", extra={"firm": "peckshield", "date": "2021",
                                                                     "project": "PeckShield  Handle"})
    report = AuditArchiveSource().parse(ref, "October 11, 2021\n" + PECKSHIELD).reports[0]
    assert report.firm == "PeckShield" and report.protocol == "Handle" and len(report.findings) == 2
    assert report.report_date == "2021-10-11"
    disabled = DocRef(external_id="reports/omniscia/x.html", fetch_url="", url="u", title="t", extra={"firm": "omniscia"})
    assert AuditArchiveSource().parse(disabled, "anything").reports == []


def test_abdk_scope_notes_are_dropped_and_code_titles_trimmed():
    from scsi.knowledge.sources.audit_archive import ABDK_NOT_FINDING_RE, _abdk_clean_title

    assert ABDK_NOT_FINDING_RE.search(_abdk_clean_title("W e didn’t review these files"))
    assert ABDK_NOT_FINDING_RE.search(_abdk_clean_title("We didn't review this file"))
    assert _abdk_clean_title("This could be simplified as: function f(uint256 x) internal pure returns (uint128") \
        == "This could be simplified as"
    assert not ABDK_NOT_FINDING_RE.search(_abdk_clean_title("Overflow is possible here"))
