from scsi.knowledge.sources.bounty_writeups import BountyWriteupsSource, fetch_url, normalise_severity, parse_table
from scsi.knowledge.sources.base import DocRef

README = """
- [Bug reports from Bounty Boosts](https://reports.immunefi.com/)
- [SCV-List](https://github.com/sirhashalot/SCV-List)

| bounty amount | **severity** | **protocol name + write-up link** | **whitehat** |
| ------------- | ------------ | --------------------------------- | ------------ |
| 10M      | Critical   | [Wormhole](https://medium.com/immunefi/wormhole-uninitialized-proxy-bugfix-review-90250c41a43a) | [satya0x](https://twitter.com/satya0x) |
| 50k      | Critical   | [Fluidity](https://www.trust-security.xyz/post/breaking-fluidity-for-glory-and-50k) | [Trust](https://twitter.com/trust__90),[0xDjango](https://twitter.com/0xDjangoOnChain) |
|          |            |                                   |              |
| 10k      | 2 x Medium | [DFX Finance](https://www.beirao.xyz/blog/BB1-DFX) | [Beirao](https://twitter.com/0xBeirao) |
| 70k      | Critical   | [Acala](https://immunefi.com/blog/all/acala-block-production-shutdown-bug-fix-review/) | [Lastc0de](https://x.com/thel4stc0de) |
| 1k       | Low        | [Warden Swap](https://github.com/TradMod/Security-Audits/blob/main/Bug%20Bounty/WardenSwapBugReport.md) | ABDul Rehman |
| -        | Critical   | [Scroll](https://x.com/shabarkin/status/1917483039195816213) | [Pavel Shabarkin](https://x.com/shabarkin) |
"""

PAGE = """<!doctype html><html><head><title>Breaking Fluidity for glory and 50k | Trust Security</title>
<script>var tracking = 1;</script></head><body>
<nav><a href="/">Home</a><a href="/blog">Blog</a></nav>
<article><h1>Breaking Fluidity for glory and 50k</h1>
<p>Posted on February 1, 2023</p>
<p>The <code>transfer</code> function did not check the swap &amp; reward accounting, so an attacker could
drain the lending pool collateral by reentering the vault before the borrow was settled.</p></article>
<footer>Subscribe to our newsletter</footer></body></html>"""


class FakeHttp:
    def __init__(self, pages):
        self.pages, self.calls = pages, []

    def text(self, url):
        self.calls.append(url)
        return self.pages.get(url)


def test_severity_is_normalised():
    assert normalise_severity("2 x Medium") == "Medium"
    assert normalise_severity("High + Critical") == "Critical"
    assert normalise_severity("Informational") == "Informational"
    assert [normalise_severity(s) for s in ("-", "None", "Misc.")] == ["Unknown"] * 3


def test_table_rows_only_and_link_sections_ignored():
    rows = parse_table(README)
    assert [r["protocol"] for r in rows] == ["Wormhole", "Fluidity", "DFX Finance", "Acala", "Warden Swap", "Scroll"]
    assert rows[1]["whitehats"] == ["Trust", "0xDjango"]
    assert rows[2]["severity"] == "Medium" and rows[2]["severity_raw"] == "2 x Medium"
    assert rows[4]["whitehats"] == ["ABDul Rehman"]


def test_discover_skips_immunefi_and_x_links(monkeypatch, capsys):
    http = FakeHttp({"https://raw.githubusercontent.com/sayan011/Immunefi-bug-bounty-writeups-list/main/README.md": README})
    refs = list(BountyWriteupsSource().discover(http))
    assert [r.extra["protocol"] for r in refs] == ["Fluidity", "DFX Finance", "Warden Swap"]
    assert not any("immunefi" in r.fetch_url or "x.com" in r.fetch_url for r in refs)
    assert len(http.calls) == 1  # only the README; no writeup is fetched during discovery
    assert "skipped 3 (immunefi 2, x/twitter 1)" in capsys.readouterr().out
    assert refs[2].fetch_url == ("https://raw.githubusercontent.com/TradMod/Security-Audits/main/"
                                 "Bug%20Bounty/WardenSwapBugReport.md")


def test_fetch_url_reads_gists_raw():
    assert fetch_url("https://gist.github.com/fatherGoose1/690fa2d8245488b6750b67a0fdeb34bc") == \
        "https://gist.github.com/fatherGoose1/690fa2d8245488b6750b67a0fdeb34bc/raw"


def test_parse_writeup_page():
    row = parse_table(README)[1]
    ref = DocRef(external_id=row["url"], fetch_url=row["url"], url=row["url"], title="", extra=row)
    [report] = BountyWriteupsSource().parse(ref, PAGE).reports
    assert report.firm == "Trust & 0xDjango" and report.protocol == "Fluidity"
    assert report.audit_type == "bug-bounty" and report.report_date == "2023-02-01"
    assert "lending" in report.categories
    [finding] = report.findings
    assert finding.title == "Breaking Fluidity for glory and 50k"
    assert finding.severity_original == "Critical" and finding.finders == ["Trust", "0xDjango"]
    assert "Bounty: 50k" in finding.description and "Whitehat: Trust, 0xDjango" in finding.description
    assert "swap & reward accounting" in finding.description
    assert "tracking" not in finding.body and "Subscribe" not in finding.body and "Blog" not in finding.body


def test_title_falls_back_to_protocol_and_severity():
    row = parse_table(README)[2]
    ref = DocRef(external_id=row["url"], fetch_url=row["url"], url=row["url"], title="", extra=row)
    [finding] = BountyWriteupsSource().parse(ref, "<html><body><p>text</p></body></html>").reports[0].findings
    assert finding.title == "DFX Finance medium bounty"


def test_anchor_sections_are_cut():
    row = {**parse_table(README)[2], "url": "https://example.com/research/#bug-two"}
    page = ("<html><body><main><h2 id='bug-one'>Bug one</h2><p>first text</p>"
            "<h2 id='bug-two'>Bug two</h2><p>second text</p><h2>Other</h2><p>third</p></main></body></html>")
    ref = DocRef(external_id=row["url"], fetch_url=row["url"], url=row["url"], title="", extra=row)
    [finding] = BountyWriteupsSource().parse(ref, page).reports[0].findings
    assert finding.title == "Bug two"
    assert "second text" in finding.body and "first text" not in finding.body and "third" not in finding.body
