"""
The Move finding sources: movebit (MoveBit's sampled PDF reports) and move-vuln-db (the MoveMaverick Move
Vulnerability Database). Inline fixtures, no network.

movebit quality gate (2026-11-28, all 29 PDFs): 24 of 29 reports yield findings (82.8%), 281 findings. The
other five (three Starcoin reports, MoveDID, Transit Finance) are image-only PDFs with no text layer. Ten
spot-checked findings had the right title, severity and section boundaries.
"""

from scsi.knowledge.sources import SOURCES
from scsi.knowledge.sources.base import DocRef
from scsi.knowledge.sources.move_vuln_db import (FILE_MARK, BankIndex, MoveVulnDbSource, chains_of, group_key,
                                                 is_index_url, month_date, normalise_severity, parse_entries,
                                                 report_url)
from scsi.knowledge.sources.movebit import (MoveBitSource, normalise_severity as movebit_severity, parse_movebit,
                                            protocol_from_path, summary_rows, _clean)


# movebit --------------------------------------------------------------------------------------------------

# 2023+ layout: summary table (a wrapped title, a row emitted after the blocks), headings drawn out of order.
MOVEBIT_TABLE = """\
Navi
Smart Contract
Audit Report
1.3 Issue Statistic
Item Count Fixed Acknowledged
Total 3 2 1
2 Summary
ID Title Severity Status
POOL-01 Missing Permission Validation Critical Fixed
MoveBit
5
3 Participant Process
Admin can withdraw treasury balance through withdraw_treasury() .
ORC-02 Oracle Lacks Update Cycle
Verification
Major Fixed
Severity: Critical
Status: Fixed
Code Location: pool/sources/pool.move#L103
Descriptions: There is a lack of permission checking in the withdraw() function, allowing any
user to withdraw tokens.
Suggestion: Add permission checks in the withdraw() function.
Resolution: The client has followed our suggestion and fixed the issue.
4 Findings
POOL-01 Missing Permission Validation
MoveBit
7
Severity: Major
Status: Fixed
Code Location: oracle/sources/oracle.move
Descriptions: Oracle does not validate the maximum interval when it reads external prices. Even
ORC-02 Oracle Lacks Update Cycle Verification
though prices move fast, stale prices are accepted.
Resolution: The client has followed our suggestion and fixed the issue.
Severity: Minor
Status: Acknowledged
Descriptions: The users field in struct Storage is never read.
Suggestion: Delete the unused fields.
Informational issues are often recommendations to improve the style of the code.
STG-03 There are Unused Fields in the Structure
Appendix 1
STG-03 There are Unused Fields in the Structure Minor Acknowledged
"""

# 2022 layout: no table, numbered headings (one wraps), a heading drawn after its block.
MOVEBIT_NUMBERED = """\
1.2 Issue Statistic
Total 2 2
5 Findings
5.1 Invalid end_time argument of partner::create_partner may cause partner::
get_ref_fee_rate to return incorrect fee rate
Severity: Minor
Status: Fixed
Descriptions: create_partner does not check that end_time is greater than now.
Suggestion: Add an assertion on end_time.
Severity: Medium
Status: Fixed
Descriptions: get_ref_fee_rate trusts the caller's current_time.
5.2 The caller chooses current_time
Suggestion: Read the time from timestamp::now_seconds().
Appendix 1 - Files in Scope
"""


def test_movebit_table_layout():
    findings = parse_movebit(MOVEBIT_TABLE, "https://github.com/movebit/x.pdf")
    assert [(f.local_id, f.title, f.severity_original, f.status) for f in findings] == [
        ("POOL-01", "Missing Permission Validation", "Critical", "fixed"),
        ("ORC-02", "Oracle Lacks Update Cycle Verification", "High (Major)", "fixed"),
        ("STG-03", "There are Unused Fields in the Structure", "Low (Minor)", "acknowledged"),
    ]
    first, second, third = findings
    assert first.description.endswith("allowing any\nuser to withdraw tokens.")
    assert first.recommendation == "Add permission checks in the withdraw() function."
    assert first.location == "pool/sources/pool.move#L103"
    assert "4 Findings" not in first.body and "Severity: Major" not in first.body  # stops at the next block
    # A heading drawn inside a cut sentence: the sentence continues after it.
    assert second.description.endswith("Even\nthough prices move fast, stale prices are accepted.")
    assert "Informational issues" not in third.body and "Appendix" not in third.body  # the last block ends
    assert all(f.url == "https://github.com/movebit/x.pdf" for f in findings)


def test_movebit_summary_rows_wrap_and_late_rows():
    rows = summary_rows(_clean(MOVEBIT_TABLE))
    assert [(r["id"], r["severity"]) for r in rows] == [("POOL-01", "Critical"), ("ORC-02", "Major"),
                                                         ("STG-03", "Minor")]


def test_movebit_numbered_layout():
    findings = parse_movebit(MOVEBIT_NUMBERED, None)
    assert [(f.title, f.severity_original) for f in findings] == [
        ("Invalid end_time argument of partner::create_partner may cause partner:: get_ref_fee_rate to return "
         "incorrect fee rate", "Low (Minor)"),
        ("The caller chooses current_time", "Medium"),
    ]
    # The out-of-order heading ends the description after a finished sentence.
    assert findings[1].description == "get_ref_fee_rate trusts the caller's current_time."
    assert findings[1].recommendation == "Read the time from timestamp::now_seconds()."


def test_movebit_rejects_reports_whose_titles_and_blocks_disagree():
    missing_heading = MOVEBIT_NUMBERED.replace("5.2 The caller chooses current_time\n", "")
    assert parse_movebit(missing_heading, None) == []
    assert parse_movebit("MoveDID Aptos\nAudit Report\n1/13\n2/13\n", None) == []  # image-only PDF


def test_movebit_severity_and_names():
    assert movebit_severity("Major") == "High (Major)"
    assert movebit_severity("Minor") == "Low (Minor)"
    assert movebit_severity("Informational") == "Informational"
    assert protocol_from_path("reports/Navi-Smart-Contract-Audit-Report.pdf") == "Navi"
    assert protocol_from_path("reports/Mole-Aptos-Audit-Report.pdf") == "Mole"
    assert protocol_from_path("reports/Mini-Miners-Contract-Audit.pdf") == "Mini Miners"


def test_movebit_report_metadata():
    ref = DocRef("reports/Navi-Smart-Contract-Audit-Report.pdf", "", "https://github.com/x", "Navi",
                 extra={"protocol": "Navi"})
    report = MoveBitSource().parse(ref, MOVEBIT_TABLE + "\nPlatform Sui\n").reports[0]
    assert (report.firm, report.protocol, report.language, report.chains) == ("MoveBit", "Navi", "move", ["sui"])
    assert len(report.findings) == 3


class FakeHttp:
    def __init__(self, tree):
        self.tree, self.calls = tree, []

    def github_tree(self, repo, branch):
        self.calls.append(repo)
        return self.tree


def test_movebit_discover_uses_blob_shas_and_skips_held_out():
    tree = [{"path": "reports/Navi-Smart-Contract-Audit-Report.pdf", "sha": "abc"},
            {"path": "reports/Tare-Audit-Report.pdf", "sha": "def"},
            {"path": "README.md", "sha": "0"}]
    refs = list(MoveBitSource().discover(FakeHttp(tree)))
    assert [(r.external_id, r.version) for r in refs] == [("reports/Navi-Smart-Contract-Audit-Report.pdf", "abc")]
    assert refs[0].url == "https://github.com/movebit/Sampled-Audit-Reports/blob/main/reports/" \
                          "Navi-Smart-Contract-Audit-Report.pdf"


# move-vuln-db ---------------------------------------------------------------------------------------------

ACCESS_HIGH = """\
# High Findings

---

## Missing Permission Verification

**Severity:** High

**Ecosystem:** Sui

**Protocol:** Talofa Corporation

**Auditor:** MoveBit

**Report:** [https://github.com/movebit/Sampled-Audit-Reports/blob/main/reports/Talofa-Corporation-Smart-Contract-Audit-Report.pdf](https://github.com/movebit/Sampled-Audit-Reports/blob/main/reports/Talofa-Corporation-Smart-Contract-Audit-Report.pdf)

**Report Date:** May 2023

**Description:**

These functions do not check caller permissions.

---

## Lack of UpgradeCap id checking

**Severity:** High

**Ecosystem:** Sui

**Protocol:** Dola

**Auditor:** MoveBit

**Report:** [https://movebit.xyz/reports/Dola-Protocol-Final-Audit-Report.pdf](https://movebit.xyz/reports/Dola-Protocol-Final-Audit-Report.pdf)

**Report Date:** Feb 2024

**Description:**

The activate_governance function does not check the upgrade_cap.

**Recommendation:** Check the UpgradeCap id.

---

## Missing Owner Check

**Severity:** High

**Ecosystem:** Sui

**Protocol:** Aftermath Orderbook

**Auditor:** OtterSec

**Report:** [https://www.notion.so/Sampled-Public-Audit-Reports-a296e98838aa4fdb8f3b192663400772](https://www.notion.so/Sampled-Public-Audit-Reports-a296e98838aa4fdb8f3b192663400772)

**Report Date:** Feb 2024

**Description:**

create_stop_order_ticket does not validate the caller.

---

## Unprotected mint

**Severity:** High

**Ecosystem:** Aptos

**Protocol:** Thala Labs Move Dollar

**Auditor:** Zellic

**Report:** [https://github.com/Zellic/publications/blob/master/Thala%20Labs%20Move%20Dollar%20-%20Zellic%20Audit%20Report.pdf](https://github.com/Zellic/publications/blob/master/Thala%20Labs%20Move%20Dollar%20-%20Zellic%20Audit%20Report.pdf)

**Report Date:** Dec 2022

**Description:** Anyone can mint.
"""

LOGIC_LOW = """\
# Low Findings

---

## create_proposal Has No Rate Limit

**Severity:** Low

**Ecosystem:** Sui**Protocol:** Dola

**Auditor:** MoveBit

**Report:** [https://movebit.xyz/reports/Dola-Protocol-Final-Audit-Report.pdf](https://movebit.xyz/reports/Dola-Protocol-Final-Audit-Report.pdf)

**Report Date:** Feb 2024

**Description:** Proposals can be spammed.

---

## Stale tick in swap

**Severity:** Low

**Ecosystem:** Aptos, Initia, and Movement

**Protocol:** Aftermath Orderbook

**Auditor:** OtterSec

**Report:** [https://ottersec.notion.site/Sampled-Public-Audit-Reports-a296e98838aa4fdb8f3b192663400772](https://ottersec.notion.site/Sampled-Public-Audit-Reports-a296e98838aa4fdb8f3b192663400772)

**Report Date:** Mar 2024

**Description:** The tick is read before it is updated.

---

## Tare fee bypass

**Severity:** Low

**Ecosystem:** Sui

**Protocol:** Tare

**Auditor:** OtterSec

**Report:** []()

**Report Date:** Mar 2025

**Description:** Fees can be skipped.
"""

PATHS = {"src/vuln_patterns_v3/access_control/access_control_high.md": ACCESS_HIGH,
         "src/vuln_patterns_v3/business_logic/business_logic_low.md": LOGIC_LOW}


def _content(files=PATHS):
    return "\n".join(f"{FILE_MARK}{path} -->\n{text}" for path, text in files.items())


def test_entries_are_parsed_with_original_report_links():
    entries = parse_entries("src/vuln_patterns_v3/access_control/access_control_high.md", ACCESS_HIGH)
    assert [e["title"] for e in entries] == ["Missing Permission Verification", "Lack of UpgradeCap id checking",
                                            "Missing Owner Check", "Unprotected mint"]
    dola = entries[1]
    assert dola["url"] == "https://movebit.xyz/reports/Dola-Protocol-Final-Audit-Report.pdf"
    assert dola["description"] == "The activate_governance function does not check the upgrade_cap."
    assert dola["recommendation"] == "Check the UpgradeCap id."
    assert (dola["firm"], dola["protocol"], dola["pattern"]) == ("MoveBit", "Dola", "access_control")
    # A field glued to the previous one ("Sui**Protocol:** Dola") still parses.
    glued = parse_entries("src/vuln_patterns_v3/business_logic/business_logic_low.md", LOGIC_LOW)[0]
    assert (glued["ecosystem"], glued["protocol"]) == ("Sui", "Dola")


def test_severity_mapping_keeps_the_original_word():
    assert normalise_severity("High") == "High"
    assert normalise_severity(" Low") == "Low"
    assert normalise_severity("Major") == "High (Major)"
    assert normalise_severity("Informational") == "Informational"
    assert normalise_severity("", "Medium") == "Medium"  # missing: the file's severity


def test_helpers():
    assert report_url("[]()") is None
    assert report_url("[https://a.xyz/r.pdf](https://a.xyz/r.pdf)") == "https://a.xyz/r.pdf"
    assert report_url("https://a.xyz/r.pdf](https://a.xyz/r.pdf") == "https://a.xyz/r.pdf"
    assert is_index_url("https://www.notion.so/a296e98838aa4fdb8f3b192663400772?pvs=21")
    assert is_index_url("https://drive.google.com/drive/u/0/folders/1d9nv")
    assert not is_index_url("https://movebit.xyz/reports/Dola-Protocol-Final-Audit-Report.pdf")
    assert month_date("July 2025") == "2025-07-01" and month_date("Sep 2025") == "2025-09-01"
    assert chains_of("Aptos, Initia, and Movement") == ["aptos", "initia", "movement"]
    assert chains_of("Unknown", "a Sui object ... on Sui") == ["sui"]


def test_findings_are_grouped_by_original_report():
    source = MoveVulnDbSource(bank=BankIndex([]))
    reports = source.parse(DocRef("move-vulnerability-database", "", "", ""), _content()).reports
    by_protocol = {r.protocol: r for r in reports}
    # Dola appears under two patterns but is one report; OtterSec's index link groups by auditor + protocol.
    assert sorted(by_protocol) == ["Aftermath Orderbook", "Dola", "Talofa Corporation", "Thala Labs Move Dollar"]
    dola = by_protocol["Dola"]
    assert [f.title for f in dola.findings] == ["Lack of UpgradeCap id checking", "create_proposal Has No Rate Limit"]
    assert [f.severity_original for f in dola.findings] == ["High", "Low"]
    assert dola.findings[0].url == "https://movebit.xyz/reports/Dola-Protocol-Final-Audit-Report.pdf"
    assert dola.findings[0].source_tags == ["move-pattern:access_control", "access-control"]
    assert dola.findings[1].source_tags == ["move-pattern:business_logic"]
    assert (dola.firm, dola.language, dola.chains, dola.report_date) == ("MoveBit", "move", ["sui"], "2024-02-01")
    aftermath = by_protocol["Aftermath Orderbook"]
    assert len(aftermath.findings) == 2 and aftermath.chains == ["sui", "aptos", "initia", "movement"]
    assert source.skipped["held-out"] == 1  # the Tare entry


def test_group_key_uses_the_url_unless_it_is_an_index_page():
    url_entry = {"url": "https://github.com/a/b/blob/main/r.pdf", "firm": "Zellic", "protocol": "X"}
    index_entry = {"url": "https://www.notion.so/a296e98838aa4fdb8f3b192663400772", "firm": "OtterSec",
                   "protocol": "Aftermath Orderbook"}
    assert group_key(url_entry)[0] == "url"
    assert group_key(index_entry) == ("name", "ottersec", "aftermath orderbook")


def test_entries_already_in_the_bank_are_skipped():
    bank = BankIndex([
        # Zellic source: same report URL (another branch spelling).
        ("https://github.com/Zellic/publications/blob/main/Thala%20Labs%20Move%20Dollar%20-%20Zellic%20Audit%20Report.pdf",
         "Zellic", "Thala Labs Move Dollar", "move", '["aptos"]'),
        # audit-archive: same auditor, matching protocol name.
        ("https://osec.io/reports/1", "OtterSec", "Aftermath Orderbook", "move", '["sui"]'),
        # movebit source owns this MoveBit report.
        ("https://github.com/movebit/Sampled-Audit-Reports/blob/main/reports/"
         "Talofa-Corporation-Smart-Contract-Audit-Report.pdf", "MoveBit", "Talofa Corporation", "move", '["sui"]'),
        # An EVM report of the same firm is not the Move one, and a generic word alone proves nothing.
        ("https://example.com/dola-evm.pdf", "MoveBit", "Dola", "solidity", '["ethereum"]'),
    ])
    source = MoveVulnDbSource(bank=bank)
    reports = source.parse(DocRef("move-vulnerability-database", "", "", ""), _content()).reports
    assert [r.protocol for r in reports] == ["Dola"]
    assert source.skipped["already in bank (same report URL)"] == 2  # Thala, Talofa
    assert source.skipped["already in bank (same auditor and protocol)"] == 2  # both Aftermath entries


def test_generic_protocol_words_do_not_match():
    bank = BankIndex([("https://x/1", "Hacken", "Perp DEX", "move", '["aptos"]')])
    assert bank.holds({"url": None, "firm": "Hacken", "protocol": "Dexlyn Perp DEX"}) is None
    assert bank.holds({"url": None, "firm": "Hacken", "protocol": "Perp DEX"}) is None


def test_movebit_reports_in_the_bank_own_the_database_entries(tmp_path):
    """End to end: a synced movebit report makes move-vuln-db skip its entries (tmp knowledge bank)."""
    from scsi.knowledge.store import connect
    from scsi.knowledge.sync import SyncStats, _store_document, parse_source

    conn = connect()
    movebit = MoveBitSource()
    path = "reports/Talofa-Corporation-Smart-Contract-Audit-Report.pdf"
    ref = DocRef(path, "", f"https://github.com/movebit/Sampled-Audit-Reports/blob/main/{path}", "Talofa",
                 version="sha1", extra={"protocol": "Talofa Corporation"})
    _store_document(conn, movebit, ref, MOVEBIT_TABLE)
    conn.commit()
    parse_source(conn, movebit, SyncStats("movebit"), reparse=False)
    conn.close()

    source = MoveVulnDbSource()  # loads the bank index from the (temporary) knowledge bank
    reports = source.parse(DocRef("move-vulnerability-database", "", "", ""), _content()).reports
    assert "Talofa Corporation" not in {r.protocol for r in reports}
    assert source.skipped["already in bank (same report URL)"] == 1


class FakeTreeHttp:
    def __init__(self, tree, pages):
        self.tree, self.pages, self.calls = tree, pages, []

    def github_tree(self, repo, branch):
        return self.tree

    def text(self, url, **kwargs):
        self.calls.append(url)
        return self.pages.get(url)


def test_discover_version_is_stable_and_fetch_reuses_unchanged_files(monkeypatch):
    monkeypatch.setattr("scsi.knowledge.sources.move_vuln_db.MIN_INTERVAL", 0)
    raw = "https://raw.githubusercontent.com/MoveMaverick/move-vulnerability-database/main/"
    tree = [{"path": "src/vuln_patterns_v3/access_control/access_control_high.md", "sha": "a1"},
            {"path": "src/vuln_patterns_v3/business_logic/business_logic_low.md", "sha": "b1"},
            {"path": "src/vuln_patterns_v3/access_control/access_control.md", "sha": "c1"},  # pattern intro
            {"path": "vuln_patterns_v3/access_control/access_control_high.md", "sha": "a1"}]  # copy outside src
    pages = {raw + path: text for path, text in PATHS.items()}
    http = FakeTreeHttp(tree, pages)
    first = list(MoveVulnDbSource().discover(http))
    again = list(MoveVulnDbSource().discover(http))
    assert len(first) == 1 and first[0].version == again[0].version
    assert [path for path, _ in first[0].extra["files"]] == sorted(PATHS)

    content = MoveVulnDbSource().fetch(http, first[0])
    assert len(http.calls) == 2 and "Missing Owner Check" in content
    tree[1]["sha"] = "b2"  # one file changed upstream
    changed = list(MoveVulnDbSource().discover(http))[0]
    assert changed.version != first[0].version
    MoveVulnDbSource().fetch(http, changed)
    assert len(http.calls) == 3  # only the changed file was downloaded again


def test_sources_are_registered_movebit_first():
    names = list(SOURCES)
    assert SOURCES["movebit"] is MoveBitSource and SOURCES["move-vuln-db"] is MoveVulnDbSource
    assert names.index("movebit") < names.index("move-vuln-db")
    assert MoveBitSource.workers == 1 and MoveVulnDbSource.workers == 1
