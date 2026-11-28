"""Contest results pasted from a platform web app, and Code4rena reports from code4rena.com."""

import httpx
import pytest
from fastapi.testclient import TestClient

from scsi.knowledge import query, results
from scsi.knowledge.sources import c4_reports
from scsi.knowledge.sources.base import DocRef
from scsi.knowledge.store import connect


SHERLOCK_PASTE = """
Contests

Acme

Finished

Contest Results


120

Issues

2

High

1

Medium

40

Invalid


238

Exercising many options gives a larger discount than intended.

H

alice

$13,846


55

poke() may be dos

H

bob

$6,231


170

User loses unclaimed rewards when merging tokens.

M

carol

$2,523


2

Dangerous use of transferFrom in VotingEscrow.sol

I

dave

Total Rewards

50,000 USDC

Status

Finished

3,878 nSLOC

1 Jul 2024, 16:00

25 Jul 2024, 16:00

29a019b

Lead Judge

judgy

Leaderboard

Acme Contest - 50,000 USDC
"""


def test_parse_sherlock_paste():
    parsed = results.parse(SHERLOCK_PASTE, "sherlock")
    assert parsed.warnings == []
    assert [(r.issue, r.severity, r.finder, r.payout) for r in parsed.results] == [
        (238, "high", "alice", 13846.0), (55, "high", "bob", 6231.0), (170, "medium", "carol", 2523.0),
        (2, "info", "dave", None)]
    facts = parsed.facts
    assert facts.counts == {"issues": 120, "high": 2, "medium": 1, "invalid": 40}
    assert (facts.total_rewards, facts.currency, facts.nsloc, facts.commit) == (50000.0, "USDC", 3878, "29a019b")
    assert (facts.start, facts.end, facts.name) == ("2024-07-01T16:00", "2024-07-25T16:00", "Acme Contest")
    assert facts.roles == {"Lead Judge": "judgy"}


def test_parse_tabular_rows():
    paste = "#12\tReentrancy in withdraw\tHigh\twarden1\t$1,200.50\n13\tRounding\tMedium\twarden2\t$80\n"
    parsed = results.parse(paste, "code4rena")
    assert [(r.issue, r.title, r.severity, r.finder, r.payout) for r in parsed.results] == [
        (12, "Reentrancy in withdraw", "high", "warden1", 1200.5), (13, "Rounding", "medium", "warden2", 80.0)]


def _seed(conn):
    doc = conn.execute(
        "INSERT INTO documents (source, external_id, url, title, content_hash, raw_path, fetched_at) "
        "VALUES ('sherlock', '2024-06-acme-judging', 'u', 't', 'h', 'p', 'now')").lastrowid
    report = conn.execute("INSERT INTO reports (document_id, firm, protocol) VALUES (?, 'Sherlock', 'acme')",
                          (doc,)).lastrowid
    findings = [
        ("H-1", "Exercising a large amount of options gives higher discounts", "high", 238, "alice, zed"),
        ("H-2", "poke() may be dos", "high", 55, "bob"),
        # Listed under another issue number in the results; matched by title and finder.
        ("M-1", "If user merges their veNFT, they lose unclaimed rewards", "medium", 235, "carol, erin"),
    ]
    for i, (local, title, severity, issue, finders) in enumerate(findings):
        conn.execute(
            "INSERT INTO findings (uid, report_id, local_id, title, severity, url, body) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (f"sherlock:2024-06-acme-judging:0:{i}:{local}", report, local, title, severity,
             f"https://github.com/sherlock-audit/2024-06-acme-judging/issues/{issue}",
             f"## Found by \n{finders}\n## Summary\n{title}"))
    conn.commit()


def test_import_matches_stores_payouts_and_creates_title_only():
    conn = connect()
    _seed(conn)
    parsed = results.parse(SHERLOCK_PASTE, "sherlock")
    summary = results.import_results(conn, parsed, "2024-06-acme", SHERLOCK_PASTE)
    methods = {m["issue"]: m["method"] for m in summary["matched"]}
    assert methods == {238: "issue-number", 55: "issue-number", 170: "title+finder"}
    assert [c["issue"] for c in summary["created"]] == [2]

    shown = query.show(conn, "sherlock:2024-06-acme-judging:0:0:H-1")
    assert shown["payout"] == 13846.0 and shown["contest_results"][0]["finder"] == "alice"
    title_only = conn.execute("SELECT * FROM findings WHERE uid = 'contest-results:sherlock:2024-06-acme:2'").fetchone()
    assert title_only["status"] == "title-only" and title_only["severity"] == "info"
    contest = conn.execute("SELECT * FROM contests").fetchone()
    assert contest["total_rewards"] == 50000.0 and contest["nsloc"] == 3878

    # Re-importing replaces rather than duplicates.
    results.import_results(conn, parsed, "2024-06-acme", SHERLOCK_PASTE)
    assert conn.execute("SELECT count(*) FROM contest_results").fetchone()[0] == 4
    assert conn.execute("SELECT count(*) FROM findings").fetchone()[0] == 4

    from scsi.knowledge.sync import rebuild_search_index
    rebuild_search_index(conn)
    hits = query.search(conn, "options discount poke dos", kinds=("finding",), sort="payout")
    assert [h.payout for h in hits[:2]] == [13846.0, 6231.0]
    assert [h.title for h in query.search(conn, "poke options", kinds=("finding",), min_payout=10000)] == [
        "Exercising a large amount of options gives higher discounts"]


def test_results_api_preview_then_import():
    from scsi.web import api

    conn = connect()
    _seed(conn)
    conn.close()
    client = TestClient(api.app, base_url="http://127.0.0.1")
    body = {"text": SHERLOCK_PASTE, "contest": "2024-06-acme", "platform": "sherlock"}
    preview = client.post("/api/kb/results/parse", json=body).json()
    assert len(preview["matched"]) == 3 and preview["created"][0]["issue"] == 2
    assert client.get("/api/kb/findings/sherlock:2024-06-acme-judging:0:1:H-2").json()["payout"] is None
    client.post("/api/kb/results/import", json=body).raise_for_status()
    assert client.get("/api/kb/findings/sherlock:2024-06-acme-judging:0:1:H-2").json()["payout"] == 6231.0
    assert client.post("/api/kb/results/parse", json={**body, "text": "nothing here"}).status_code == 422
    assert client.post("/api/kb/results/parse", json={**body, "contest": "../x"}).status_code == 422


C4_PAGE = """<html><head><meta property="og:title" content="Code4rena"><meta property="og:title" content="Acme">
</head><body><div class="report-contents markdown-body">
<h1 id="overview">Overview</h1><p>About.</p>
<h1 id="scope">Scope</h1><p>A lending protocol with collateral and liquidations.</p>
<h1 id="high-risk-findings-1">High Risk Findings (1)</h1>
<h2 id="h-01"><a href="#h-01"><svg></svg></a><a href="https://code4rena.com/audits/2025-04-acme/submissions/F-3">[H-01] Liquidation skips bad debt</a></h2>
<p><em>Submitted by <a href="https://x/S-1">alice</a>, also found by <a href="https://x/S-2">bob</a></em></p>
<h3 id="impact">Impact</h3><p>The <code>liquidate</code> function leaves debt.</p>
<pre data-language="solidity"><code><span class="grvsc-line">uint a = 1;</span><span class="grvsc-line">a += 2;</span></code></pre>
<ul><li>first</li><li>second</li></ul>
<h1 id="medium-risk-findings-1">Medium Risk Findings (1)</h1>
<h2 id="m-01"><a href="https://code4rena.com/audits/2025-04-acme/submissions/F-9">[M-01] Oracle staleness</a></h2>
<p>Stale price.</p>
<h1 id="disclosures">Disclosures</h1><p>C4 is an open organization.</p>
</div></body></html>"""


def test_c4_report_page_parses_like_the_github_source():
    article = c4_reports.extract_article(C4_PAGE)
    parsed = c4_reports.Code4renaReportsSource().parse(DocRef("2025-04-acme", "", "", "t"), article)
    report = parsed.reports[0]
    assert report.protocol == "Acme" and report.report_date == "2025-04-01" and "lending" in report.categories
    high, medium = report.findings
    assert (high.local_id, high.title) == ("H-01", "Liquidation skips bad debt")
    assert high.url == "https://code4rena.com/audits/2025-04-acme/submissions/F-3"
    assert high.finders == ["alice", "bob"]
    assert "```solidity\nuint a = 1;\na += 2;\n```" in high.body and "- second" in high.body
    assert "Submitted by" not in high.body
    assert (medium.local_id, medium.severity_original) == ("M-01", "M")
    assert "Disclosures" not in medium.body


def test_c4_submission_ids_take_severity_from_their_section():
    page = C4_PAGE.replace('[H-01] Liquidation skips bad debt', '[F-50] Liquidation skips bad debt')
    page = page.replace('[M-01] Oracle staleness', '[F-118] Oracle staleness')
    high, medium = c4_reports.Code4renaReportsSource().parse(
        DocRef("2025-04-acme", "", "", "t"), c4_reports.extract_article(page)).reports[0].findings
    assert (high.local_id, high.severity_original) == ("F-50", "H")
    assert (medium.local_id, medium.severity_original) == ("F-118", "M")


def test_c4_report_page_records_chain_and_language():
    soroban = C4_PAGE.replace("A lending protocol with collateral and liquidations.",
                              "A Soroban lending protocol on Stellar. Stellar assets. Code in pool.rs, router.rs, oracle.rs.")
    report = c4_reports.Code4renaReportsSource().parse(
        DocRef("2026-04-acme", "", "", "t"), c4_reports.extract_article(soroban)).reports[0]
    assert report.chains == ["stellar"] and report.language == "rust"
    sdk_only = "x" * 31000 + " let a = soroban_sdk::vec![]; soroban_sdk::Env; soroban_sdk::U256 in lib.rs a.rs b.rs"
    assert c4_reports.report_chains(sdk_only) == ["stellar"]


def test_c4_reports_fetch_is_sequential_and_stops_on_429(monkeypatch):
    calls = []

    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(429 if len(calls) == 2 else 200, text=C4_PAGE)

    monkeypatch.setattr(c4_reports, "MIN_INTERVAL", 0.0)
    monkeypatch.setattr(c4_reports.Code4renaReportsSource, "_blocked", False)
    http = type("H", (), {"client": httpx.Client(transport=httpx.MockTransport(handler))})()
    source = c4_reports.Code4renaReportsSource()
    ref = DocRef("2025-04-acme", "https://code4rena.com/reports/2025-04-acme", "", "t")
    assert source.fetch(http, ref).startswith(c4_reports.TITLE_MARK + "Acme")
    with pytest.raises(c4_reports.RateLimited):
        source.fetch(http, ref)
    with pytest.raises(c4_reports.RateLimited):
        source.fetch(http, ref)
    assert len(calls) == 2
    assert "scsi-knowledge-bank" in c4_reports.USER_AGENT
    monkeypatch.setattr(c4_reports.Code4renaReportsSource, "_blocked", False)


def test_c4_reports_discovery_skips_old_and_held_out(monkeypatch):
    sitemap = "".join(f"<loc>https://code4rena.com/reports/{s}</loc>"
                      for s in ["2024-08-old", "2025-04-acme", "2025-11-megapot", "not-a-contest"])
    monkeypatch.setattr(c4_reports.Code4renaReportsSource, "_get", lambda self, http, url: sitemap)
    assert [r.external_id for r in c4_reports.Code4renaReportsSource().discover(None)] == ["2025-04-acme"]
