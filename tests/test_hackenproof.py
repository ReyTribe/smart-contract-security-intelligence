from scsi.knowledge.sources import SOURCES, hackenproof
from scsi.knowledge.sources.base import DocRef

README = """
| # | Company Name | Completion Date | Audit Type | Report |
|---|--------------|-----------------|------------|--------|
| 1 | DarkSwap | 29.10.2026 | Curated Private Audit | [📄 Report](audits/Final%20Report%20for%20DarkSwap.pdf) |
| 2 | EverValue | 16.10.2026 | DualDefense Audit | [Audit Page](https://hackenproof.com/audit-programs) |
| 6 | HOODHOUSE | 02.10.2026 | Curated Private Audit | 🔒 NDA |
| 8 | Hsuite | 28.09.2026 | Curated Private Pentest | [📄 Report](audits/Hsuite%20Final%20Report.pdf) |
| 9 | Europeum | 17.09.2026 | DualDefense Audit: API | [Audit Page](https://hackenproof.com/audit-programs/europeum-api) |
| 36 | 0xMarkets (General Tensor) | 08.07.2026 | Audit Contest | [📄 0xMarkets](audits/0xMarkets%20Final%20Report.pdf)<br>[📄 Cartha Vault](audits/Cartha%20Vault%20Final%20Report.pdf) |
| 40 | Tare | 01.06.2026 | Audit Contest | [📄 Report](audits/Tare.pdf) |
| 111 | Kinetic | 20.02.2025 | Audit Contest | [📄 Report](audits/Kinetic%20Final%20Report.pdf) |
"""

TREE = [{"path": f"audits/{name}.pdf", "sha": f"sha-{n}", "type": "blob"} for n, name in enumerate(
    ["Final Report for DarkSwap", "Hsuite Final Report", "0xMarkets Final Report", "Cartha Vault Final Report",
     "Tare", "Kinetic Final Report", "Unlisted"])]

# Newer template, list only: severity group headers, statuses fused onto titles, a page number, kerning in an ID.
SUMMARY = """Final Report
Audit Contest
for 0xMarkets
Audit Type
Solidity
Table of Contents
Findings list 4-8
Audit Summary
3 2 1
Total Findings Resolved Informative
Findings list
Critical
ZEROMARK-174
ResolvedFunding fee claims can create bad debt and freeze unrelated collateral
HIGH Resolved
ZEROMARK-8
Successful request execution omits execution-fee payout, stranding residual WNT in~
0xMarkets vaults
ZEROMARK- 7 3
ResolvedA C onfig Keeper C an Flip Any Oracle Price
4Resolved
Resolved
None
ZEROMARK-14
InformativeMissing events in `setFee`
About Project
0xMarkets is a perpetuals exchange.
""".replace("~", " ")  # "~" marks a trailing space: the line wrapped at a word gap

# Newer template with detail blocks opened by "Report ID:".
REPORT_ID = """Final Report
Private Security Audit
FINDINGS LIST
ID Report name Severity Status
CUS-1 Untaxed relayer payments in `transact()` let note holders bypass the withdrawal f...
 Medium Resolved
CUS-2 Zero-value proofs can exhaust Merkle capacity
 Low Informative
Private Security Audit
FINDING DETAILS
Untaxed relayer payments in `transact()` let note holders
bypass the withdrawal fee
Report ID: CUS-1
Status: Resolved
Severity:
 Medium
TARGET
https://github.com/acme/pool
VULNERABILITY DETAILS
Description
The pool charges the withdrawal fee on extAmount only.
Impact
Any note holder can avoid the withdrawal fee.
Recommendation
Compute the fee on the net value leaving the notes.
VALIDATION STEPS
1. Run forge test.
3
Private Security Audit
FINDING DETAILS
Zero-value proofs can exhaust Merkle capacity
Report ID: CUS-2
Status: Informative
Severity:
 Low
Description
Two leaves are inserted per deposit.
HackenProof Disclaimer
This report does not provide any warranty.
"""

# Newer template with "Vulnerability Details" blocks opened by "ID Title / SEVERITY"; title rows before IDs.
VULN_DETAILS = """REPORT
Private Security Audit
Findings list
ID Report name Severity Status
Recipients can accept commitments that have never been~
proven redeemable on chainROZOSCA-7 Medium Resolved
ROZOSCA-2 Refunded channels retain unpaid claims Low Resolved
Vulnerability Details
ROZOSCA-7 Recipients can accept commitments that have~
never been proven redeemable on chain
MEDIUM
Target https://github.com/acme/channel
Status: Resolved
Severity: MEDIUM
Vulnerability details
Summary: The recipient never checks redeemability.
Impact: Recipients accept worthless commitments.
Possible fix / mitigation:
Check the channel balance before accepting.
S teps to r ep r od u ce / Po C :
Run the test.
Vulnerability Details
ROZOSCA-2 Refunded channels retain unpaid claims LOW
Target https://github.com/acme/channel
Status: Resolved
Severity: LOW
Description: A refund leaves claims behind.
About Project
Rozo builds payment channels.
""".replace("~", " ")

# Older contest template: narrow columns, "Severity date status" lines, interleaved finding text.
CONTEST = """Summary Report
Kinetic Audit Contest
Smart Contracts code language
Solidity
Valid Reports Statistics
2
Critical - 0
High - 1
Low - 0
Informative - 1
Findings list
KINETIAC-166
Borrowing donated tokens~
to grief and then steal all~
the tokens in the protocol
High 18.02.2025 Disclosed
Summary
Donations inflate the exchange rate.
Recommended Fix
Track balances internally.
Tools Used
Manual review
KINETIAC-161
LeaderViewChangeMess
age is not checked
Informative 18.02.2025
Security researchers
Top hackers
alice 5 $100 1
""".replace("~", " ")

HIDDEN = """Findings list
Content is hidden High 24.02.2024
Content is hidden Low 29.02.2024
Security researchers
"""


class FakeResponse:
    def __init__(self, content):
        self.content = content


class FakeHttp:
    def __init__(self, content):
        self.content = content
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((url, kwargs))
        return FakeResponse(self.content)


def test_registered_and_sequential():
    assert SOURCES["hackenproof"] is hackenproof.HackenProofSource
    assert hackenproof.HackenProofSource.workers == 1


def test_readme_table_parsing():
    rows = {row.number: row for row in hackenproof.parse_readme(README)}
    assert rows["1"].company == "DarkSwap" and rows["1"].date == "2026-10-29"
    assert rows["1"].audit_type == "Curated Private Audit"
    assert rows["1"].links == [("Report", "audits/Final%20Report%20for%20DarkSwap.pdf")]
    assert rows["6"].nda and not rows["1"].nda
    assert [label for label, _ in rows["36"].links] == ["0xMarkets", "Cartha Vault"]
    assert rows["111"].date == "2025-02-20"


def test_scope_skips_and_versions():
    known = {hackenproof.url_key(hackenproof.blob_url(hackenproof.REPO, "main", "audits/Kinetic Final Report.pdf"))}
    result = hackenproof.plan(README, TREE, known)
    assert [ref.external_id for ref in result.refs] == [
        "audits/Final Report for DarkSwap.pdf", "audits/0xMarkets Final Report.pdf",
        "audits/Cartha Vault Final Report.pdf"]
    darkswap, _, cartha = result.refs
    assert darkswap.version == "sha-0" and darkswap.extra["date"] == "2026-10-29"
    assert darkswap.url.startswith("https://github.com/hackenproof-public/portfolio/blob/main/audits/")
    assert cartha.extra["protocol"] == "Cartha Vault"
    reasons = dict(result.skipped)
    assert reasons["#2 EverValue (DualDefense Audit)"].startswith("audit-program page only")
    assert reasons["#6 HOODHOUSE (Curated Private Audit)"] == "NDA"
    assert reasons["#8 Hsuite (Curated Private Pentest)"] == "pentest"
    assert reasons["#9 Europeum (DualDefense Audit: API)"] == "Web2/API engagement"
    assert reasons["#40 Tare (Audit Contest) audits/Tare.pdf"] == "held-out project"
    assert reasons["#111 Kinetic (Audit Contest) audits/Kinetic Final Report.pdf"] == "already held by another source"
    assert reasons["audits/Unlisted.pdf"].startswith("not in the README table")


def test_summary_list_parsing():
    findings = hackenproof.parse_hackenproof(SUMMARY, "u")
    assert [(f.local_id, f.severity_original, f.status) for f in findings] == [
        ("ZEROMARK-174", "Critical", "Resolved"), ("ZEROMARK-8", "High", None),
        ("ZEROMARK-73", "High", "Resolved"), ("ZEROMARK-14", "Informational (None)", "Informative")]
    assert findings[0].title == "Funding fee claims can create bad debt and freeze unrelated collateral"
    assert findings[1].title == ("Successful request execution omits execution-fee payout, stranding residual WNT "
                                 "in 0xMarkets vaults")
    assert findings[2].title == "A Config Keeper Can Flip Any Oracle Price"
    assert findings[0].source_tags == ["list-only"] and findings[0].description is None


def test_report_id_details():
    first, second = hackenproof.parse_hackenproof(REPORT_ID, "u")
    assert first.local_id == "CUS-1" and first.severity_original == "Medium" and first.status == "Resolved"
    assert first.title == "Untaxed relayer payments in `transact()` let note holders bypass the withdrawal fee"
    assert first.description == "The pool charges the withdrawal fee on extAmount only."
    assert first.impact == "Any note holder can avoid the withdrawal fee."
    assert first.recommendation == "Compute the fee on the net value leaving the notes."
    assert first.poc == "1. Run forge test."
    assert first.location == "https://github.com/acme/pool"
    assert second.severity_original == "Low" and second.status == "Informative"
    assert second.description == "Two leaves are inserted per deposit."  # stops at the disclaimer
    assert first.source_tags == []


def test_vulnerability_details_blocks():
    first, second = hackenproof.parse_hackenproof(VULN_DETAILS, "u")
    assert (first.local_id, first.severity_original) == ("ROZOSCA-7", "Medium")
    assert first.title == "Recipients can accept commitments that have never been proven redeemable on chain"
    assert first.description == "The recipient never checks redeemability."
    assert first.impact == "Recipients accept worthless commitments."
    assert first.recommendation == "Check the channel balance before accepting."
    assert first.poc == "Run the test."
    assert first.location == "https://github.com/acme/channel"
    assert (second.local_id, second.severity_original, second.title) == (
        "ROZOSCA-2", "Low", "Refunded channels retain unpaid claims")
    assert second.description == "A refund leaves claims behind."  # stops at "About Project"


def test_contest_template():
    first, second = hackenproof.parse_hackenproof(CONTEST, "u")
    assert (first.local_id, first.severity_original, first.status) == ("KINETIAC-166", "High", "Disclosed")
    assert first.title == "Borrowing donated tokens to grief and then steal all the tokens in the protocol"
    assert first.description == "Donations inflate the exchange rate."
    assert first.recommendation == "Track balances internally."  # "Tools Used" is its own section
    assert (second.severity_original, second.title) == ("Informational (Informative)",
                                                        "LeaderViewChangeMessage is not checked")
    assert second.finders == []  # reports name researchers per report, never per finding


def test_hidden_findings_yield_nothing():
    assert hackenproof.parse_hackenproof(HIDDEN, "u") == []


def test_fetch_parse_and_skip_markers(monkeypatch):
    monkeypatch.setattr(hackenproof, "PAUSE", 0)
    source = hackenproof.HackenProofSource()
    ref = DocRef("audits/0xMarkets Final Report.pdf", "https://raw/x.pdf", "https://github.com/x", "t", "sha",
                 extra={"protocol": "0xMarkets", "date": "2026-07-08", "audit_type": "Audit Contest"})
    monkeypatch.setattr(hackenproof, "pdf_text", lambda data: SUMMARY)
    http = FakeHttp(b"%PDF-1.7 ...")
    content = source.fetch(http, ref)
    assert http.calls[0][1]["timeout"] is hackenproof.TIMEOUT
    report = source.parse(ref, content).reports[0]
    assert report.firm == "HackenProof" and report.protocol == "0xMarkets"
    assert report.audit_type == "contest" and report.report_date == "2026-07-08"
    assert report.language == "solidity"  # the cover page states it
    assert len(report.findings) == 4

    monkeypatch.setattr(hackenproof, "pdf_text", lambda data: "  ")
    content = source.fetch(FakeHttp(b"%PDF-1.7"), ref)
    assert content.startswith(hackenproof.SKIP_MARK) and source.parse(ref, content).reports == []
    assert source.fetch(FakeHttp(b"<html>"), ref).startswith(hackenproof.SKIP_MARK)
