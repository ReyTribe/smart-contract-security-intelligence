import json
from pathlib import Path

from scsi.knowledge import query
from scsi.knowledge.markdown import (
    parse_bracket_findings,
    parse_c4_findings,
    parse_report_meta,
    parse_sherlock_findings,
)
from scsi.knowledge.sources.base import DocRef, ParsedDocument
from scsi.knowledge.sources.checklists import CyfrinChecklistSource
from scsi.knowledge.sources.contests import Code4renaSource
from scsi.knowledge.sources.incidents import DeFiHackLabsSource
from scsi.knowledge.sources.markdown_repos import PashovSource
from scsi.knowledge.store import connect
from scsi.knowledge.sync import parse_source, rebuild_search_index, SyncStats
from scsi.knowledge.taxonomy import infer_categories, normalize_severity, tag_text


FENCE = "```"

BRACKET_REPORT = f"""# About Pashov Audit Group

Boilerplate.

# About Vaulty

Vaulty is an ERC4626 vault that routes deposits into yield strategies. The vault
mints shares to depositors and the strategy reports yield back to the vault.

_review commit hash_ - [abc](https://github.com/acme/vaulty/tree/{"a" * 40})

# Findings

# [H-01] First depositor can inflate the share price

## Severity

**Impact:** High

**Likelihood:** Medium

## Description

An attacker deposits 1 wei and donates assets.

{FENCE}bash
# this comment is not a heading
forge test
{FENCE}

## Recommendations

Use virtual shares.

# [L-01] Risks due to centralization

Admin-protected functions can hurt users. Inline ```code``` here.

{FENCE}solidity
function setFee(uint256 fee) external onlyOwner {{ protocolFee = fee; }}
{FENCE}

Consider capping the fee.

# [L-02] Unclosed fence swallows nothing

{FENCE}solidity
uint256 x;

# [L-03] Still parsed after an unclosed fence

Text.

# Appendix

Not part of L-03.
"""


def test_bracket_findings_keep_all_content():
    findings = parse_bracket_findings(BRACKET_REPORT)

    assert [f.local_id for f in findings] == ["H-01", "L-01", "L-02", "L-03"]

    high = findings[0]
    assert "this comment is not a heading" in high.description
    assert high.recommendation == "Use virtual shares."
    assert high.impact == "High"

    # No subheadings: body text becomes the description, trailing advice the recommendation.
    low = findings[1]
    assert low.description.startswith("Admin-protected functions")
    assert low.recommendation == "Consider capping the fee."

    assert "Appendix" not in findings[3].body


def test_report_meta_skips_firm_about_section():
    meta = parse_report_meta(BRACKET_REPORT)
    assert meta.protocol == "Vaulty"
    assert meta.audited_commit == "a" * 40
    assert meta.scope_repo == "acme/vaulty"
    assert "vault-yield" in infer_categories(meta.summary)


SHERLOCK = """# Issue H-1: Price per share can be manipulated
Source: https://github.com/sherlock-audit/2022-08-x-judging/tree/main/004-H
## Found by
alice, bob

## Summary
Summary text.

## Vulnerability Detail
Detail text.

## Impact
Loss of funds.

## Recommendation
Fix it.

# Issue M-1: Stale oracle price
Source: https://github.com/sherlock-audit/2022-08-x-judging/tree/main/010-M
## Found by
carol

## Vulnerability Detail
latestRoundData is not checked.
"""


def test_sherlock_findings():
    findings = parse_sherlock_findings(SHERLOCK)
    assert [f.local_id for f in findings] == ["H-1", "M-1"]
    assert findings[0].url.endswith("004-H")
    assert findings[0].finders == ["alice", "bob"]
    assert "Summary text." in findings[0].description and "Detail text." in findings[0].description
    assert findings[0].impact == "Loss of funds."
    assert "oracle" in tag_text(findings[1].title, findings[1].description)


C4 = """---
sponsor: "Acme"
slug: "2021-04-acme"
date: "2021-06-01"
title: "Acme"
---

# Overview

# High Risk Findings (1)
## [[H-01] Re-entrancy bug allows inflating balance](https://github.com/code-423n4/2021-04-acme-findings/issues/19)
_Submitted by alice_

The router can be re-entered.

Recommend adding re-entrancy guards.

***

# Medium Risk Findings (1)
## [[M-01] No default threshold](https://github.com/code-423n4/2021-04-acme-findings/issues/28)

### Proof of Concept
PoC here.

### Recommended Mitigation Steps
Set a default.

# Low Risk and Non-Critical Issues
Not a finding.
"""


def test_c4_findings_old_and_new_layouts():
    findings = parse_c4_findings(C4)
    assert [f.local_id for f in findings] == ["H-01", "M-01"]
    assert findings[0].url.endswith("/issues/19")
    assert findings[0].recommendation == "Recommend adding re-entrancy guards."
    assert findings[1].poc == "PoC here."
    assert findings[1].recommendation == "Set a default."
    assert "Not a finding" not in findings[1].body

    report = Code4renaSource().parse(DocRef("2021-04-acme-findings", "", "", "t"), C4).reports[0]
    assert report.protocol == "Acme"
    assert report.report_date == "2021-04-01"


def test_defihacklabs_entries():
    readme = f"""### 20261015 KolanHook - spot price used with no TWAP, flash loan manipulation
### Lost: 1.27 ETH
{FENCE}sh
forge test --contracts src/test/2026-10/KolanHook_exp.sol -vvv
{FENCE}
### 20211214 Nerve Bridge - Swap Metapool Attack

#### Lost: 900 BNB

{FENCE}sh
forge test --contracts ./src/test/2021-12/NerveBridge_exp.sol -vv
{FENCE}
"""
    exploits = DeFiHackLabsSource().parse(DocRef("README.md", "", "", "t"), readme).exploits
    assert [e["name"] for e in exploits] == ["KolanHook", "Nerve Bridge"]
    assert exploits[0]["incident_date"] == "2026-10-15"
    assert exploits[0]["loss"] == "1.27 ETH"
    assert exploits[1]["poc_path"] == "src/test/2021-12/NerveBridge_exp.sol"
    assert "price-manipulation" in exploits[0]["tags"]


def test_checklist_flattening():
    data = [{"category": "Basics", "description": "", "data": [
        {"category": "Access Control", "description": "", "data": [
            {"id": "SOL-B-AC-1", "question": "Is it protected?", "description": "d",
             "remediation": "r", "references": ["https://solodit.xyz/x"], "tags": ["access"]},
        ]},
    ]}]
    items = CyfrinChecklistSource().parse(DocRef("checklist.json", "", "", "t"), json.dumps(data)).checklist
    assert items == [{
        "uid": "cyfrin-checklist:SOL-B-AC-1", "category_path": "Basics / Access Control",
        "question": "Is it protected?", "description": "d", "remediation": "r",
        "refs": ["https://solodit.xyz/x"], "tags": ["access"],
    }]


def test_severity_normalization():
    assert normalize_severity("H") == "high"
    assert normalize_severity("Critical") == "critical"
    assert normalize_severity("2 (Med Risk)") == "medium"
    assert normalize_severity("QA") == "low"
    assert normalize_severity(None) == "info"


def _cached_document(conn, source: str, external_id: str, content: str, tmp_path: Path, extra=None) -> None:
    raw = tmp_path / external_id.replace("/", "__")
    raw.write_text(content)
    conn.execute(
        """
        INSERT INTO documents (source, external_id, url, title, content_hash, raw_path, extra, fetched_at)
        VALUES (?, ?, ?, ?, 'h', ?, ?, 'now')
        """,
        (source, external_id, f"https://example/{external_id}", external_id, str(raw),
         json.dumps(extra) if extra else None),
    )


def test_offline_parse_store_and_search(tmp_path):
    conn = connect()
    _cached_document(conn, "pashov", "team/md/Vaulty-security-review_2025-03-01.md", BRACKET_REPORT, tmp_path,
                     extra={"categories": ["vault-yield"], "chains": ["Solidity"]})
    stats = SyncStats("pashov")

    parse_source(conn, PashovSource(), stats, reparse=False)
    assert stats.failed == [] and stats.findings == 4

    report = conn.execute("SELECT * FROM reports").fetchone()
    assert report["protocol"] == "Vaulty"
    assert report["report_date"] == "2025-03-01" and report["date_method"] == "filename"
    assert json.loads(report["categories"]) == ["vault-yield"]
    assert report["category_method"] == "publisher"
    assert report["language"] == "solidity"

    # Re-parsing replaces rather than duplicates.
    parse_source(conn, PashovSource(), SyncStats("pashov"), reparse=True)
    assert conn.execute("SELECT count(*) FROM findings").fetchone()[0] == 4

    rebuild_search_index(conn)
    hits = query.search(conn, "first depositor inflate share price", kinds=("finding",))
    assert hits[0].title == "First depositor can inflate the share price"
    assert hits[0].severity == "high" and hits[0].categories == ["vault-yield"]

    assert query.search(conn, "share price", kinds=("finding",), before="2025-01-01") == []
    assert query.search(conn, "share price", kinds=("finding",), category="lending") == []


def test_x23_groups_by_report_and_skips_directly_ingested_firms():
    from scsi.knowledge.sources.x23 import SEPARATOR, X23Source

    reports = [
        {"report_id": "oz-1", "source_pdf_uri": "gs://0x23-audits/audits-data/openzeppelin/a.pdf",
         "protocol": "Lendy", "date_published": "2025-01-02"},
        {"report_id": "pashov-1", "source_pdf_uri": "gs://0x23-audits/audits-data/pashov/b.pdf"},
    ]
    finding = {"finding_uid": "oz-1::f", "report_id": "oz-1", "finding_id": "f", "severity_norm": "high",
               "status": "fixed", "category": "business_logic", "tags": ["liquidation"],
               "title": "Bad debt", "issue_one_liner": "One liner.", "description": "Details.",
               "remediation": {"summary": "Fix it."}, "affected_artifacts": ["Pool.sol"], "functions": []}
    skipped = {**finding, "finding_uid": "pashov-1::f", "report_id": "pashov-1"}
    content = "\n".join(map(json.dumps, reports)) + SEPARATOR + "\n".join(map(json.dumps, [finding, skipped]))

    parsed = X23Source().parse(DocRef("x23", "", "", "t"), content).reports
    assert len(parsed) == 1
    report = parsed[0]
    assert (report.firm, report.protocol, report.report_date) == ("OpenZeppelin", "Lendy", "2025-01-02")
    f = report.findings[0]
    assert f.severity_original == "high" and f.status == "fixed" and f.recommendation == "Fix it."
    assert f.source_tags == ["liquidation", "business-logic"]
    assert "Affected: Pool.sol" in f.body


def test_tags_match_word_starts_only():
    assert "signature-replay" not in tag_text("Only permitted callers can update the price")
    assert "signature-replay" in tag_text("permit() signature can be front-run")
    assert "liquidation" in tag_text("Liquidations can be blocked")


def test_before_filter_excludes_undated_findings(tmp_path):
    conn = connect()
    _cached_document(conn, "pashov", "team/md/Undated-security-review.md", BRACKET_REPORT, tmp_path)
    parse_source(conn, PashovSource(), SyncStats("pashov"), reparse=False)
    rebuild_search_index(conn)
    assert query.search(conn, "share price", kinds=("finding",))
    assert query.search(conn, "share price", kinds=("finding",), before="2100-01-01") == []


def test_c4_credits_become_finders_not_description():
    report = """## [[H-01] Fees can be claimed twice](https://github.com/code-423n4/x-findings/issues/1)
*Submitted by [alice](https://github.com/a), also found by [bob](https://github.com/b), carol ([1](https://x), [2](https://y)), and dave*

The fee splitter does not update balances.
"""
    finding = parse_c4_findings(report)[0]
    assert finding.finders == ["alice", "bob", "carol", "dave"]
    assert finding.description == "The fee splitter does not update balances."


def test_search_and_show_exclude_holdout_contests(tmp_path, monkeypatch):
    from scsi.knowledge import dossier
    holdout = tmp_path / "holdout.json"
    holdout.write_text(json.dumps({"documents": [{"source": "pashov", "external_id": "team/md/Vaulty-security-review.md"}]}))
    monkeypatch.setattr(dossier, "HOLDOUT", holdout)

    conn = connect()
    _cached_document(conn, "pashov", "team/md/Vaulty-security-review.md", BRACKET_REPORT, tmp_path)
    parse_source(conn, PashovSource(), SyncStats("pashov"), reparse=False)
    rebuild_search_index(conn)

    assert query.search(conn, "share price", kinds=("finding",)) == []
    hits = query.search(conn, "share price", kinds=("finding",), include_holdout=True)
    assert hits and hits[0].uid.startswith("pashov:team/md/Vaulty")
    assert query.show(conn, hits[0].uid) is None
    assert query.show(conn, hits[0].uid, include_holdout=True)["title"] == hits[0].title


def test_pdf_text_becomes_parseable_findings():
    from scsi.knowledge.sources.markdown_repos import pdf_text_to_markdown
    text = """3 . About Vaulty
Vaulty is a vault.
6 . Findings Summary
[M-01] Paused pool blocks
withdrawals Medium Fixed
7 . Findings
[M-01] Paused pool blocks
withdrawals from other pools
Severity
Medium Risk
Description
The loop reverts on a paused pool.
5
Recommendation
Skip paused pools.
[L-01] Missing check
Severity
Low Risk
Description
No check.
"""
    md = pdf_text_to_markdown(text)
    findings = parse_bracket_findings(md)
    assert [(f.local_id, f.title) for f in findings] == [
        ("M-01", "Paused pool blocks withdrawals from other pools"), ("L-01", "Missing check")]
    assert findings[0].description == "The loop reverts on a paused pool." and findings[0].recommendation == "Skip paused pools."
    assert parse_report_meta(md).protocol == "Vaulty"


def test_severity_section_findings_cyfrin_layout():
    from scsi.knowledge.markdown import parse_severity_section_findings

    md = """# Findings
## High Risk

### Anyone can drain the vault

**Description:** `withdraw` never checks the caller.

**Impact:** Loss of all funds.

**Recommended Mitigation:** Check `msg.sender`.

**Protocol:** Fixed in abc123.

**Cyfrin:** Verified.

## Low Risk

### Event missing

**Description:** No event.

## Informational
"""
    findings = parse_severity_section_findings(md)
    assert [(f.local_id, f.severity_original) for f in findings] == [("H-01", "H"), ("L-01", "L")]
    first = findings[0]
    assert first.title == "Anyone can drain the vault"
    assert "never checks the caller" in first.description and first.impact == "Loss of all funds."
    assert "Check `msg.sender`" in first.recommendation and "Verified" in first.team_response


def test_zellic_pdf_text_skips_contents_and_reads_findings():
    from scsi.knowledge.markdown import parse_bracket_findings
    from scsi.knowledge.sources.markdown_repos import zellic_pdf_to_markdown

    text = """3. Detailed Findings 10
3.1. Vault can be drained 11
4. Discussion 19
X Security Assessment February 24, 2026
3. Detailed Findings 3.1. Vault can be drained by anyone
through redeem
T arget src/Vault.sol
Category Business Logic Severity High
Likelihood High Impact High
Description
redeem never checks the owner.
Impact
All deposits.
Recommendations
Check the owner.
Zellic © 2026 ← Back to Contents Page 11 of 36
3.2. Rounding favours the user
T arget src/Math.sol
Category Coding Mistakes Severity Low
Description
Rounds up.
4. Discussion
Not a finding.
"""
    findings = parse_bracket_findings(zellic_pdf_to_markdown(text, "X"))
    assert [(f.local_id, f.title) for f in findings] == [
        ("H-01", "Vault can be drained by anyone through redeem"), ("L-01", "Rounding favours the user")]
    assert findings[0].impact == "All deposits." and findings[0].recommendation == "Check the owner."
    assert "Not a finding" not in findings[1].body


def test_sherlock_pdf_text_joins_wrapped_titles():
    from scsi.knowledge.markdown import parse_sherlock_findings
    from scsi.knowledge.sources.markdown_repos import sherlock_pdf_to_markdown

    text = """Issue M-1: Oracle can be
stale during a sequencer outage
Source: https://github.com/sherlock-audit/2024-01-x-judging/issues/7
Summary
No uptime check.
Impact
Bad liquidations.
"""
    [finding] = parse_sherlock_findings(sherlock_pdf_to_markdown(text))
    assert finding.local_id == "M-1" and finding.title == "Oracle can be stale during a sequencer outage"
    assert finding.url.endswith("/issues/7") and finding.impact == "Bad liquidations."


def test_defihacklabs_poc_path_from_relative_link():
    from scsi.knowledge.sources.incidents import POC_LINK_RE, POC_RE

    block = "```sh\nforge test --match-contract P719Token_exp -vvv\n```\n[P719Token_exp.sol](../../src/test/2024-10/P719Token_exp.sol)"
    assert POC_RE.search(block) is None
    assert POC_LINK_RE.search(block).group(1) == "src/test/2024-10/P719Token_exp.sol"
