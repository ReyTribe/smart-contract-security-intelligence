from datetime import datetime, timezone

from scsi import discover, protocol_scan
from scsi.targets import ingest


def test_platform_link_wins_and_self_hosted_needs_a_stated_reward():
    assert protocol_scan.examine({"https://x.io/.well-known/security.txt":
                                  "Contact: mailto:sec@x.io\nPolicy: https://hackenproof.com/programs/x-protocol\n"}) == {
        "platform": "hackenproof", "url": "https://hackenproof.com/programs/x-protocol",
        "found_on": "https://x.io/.well-known/security.txt", "max_reward": 0.0}
    page = "<html><h1>Security</h1><p>Report it through our bug bounty, with rewards up to $500,000.</p></html>"
    assert protocol_scan.examine({"https://docs.y.xyz/security": page})["max_reward"] == 500_000
    assert protocol_scan.examine({"https://z.io": "<p>We take security seriously. Audited by X.</p>"}) is None
    assert protocol_scan.examine({"https://z.io": "<p>Bug bounty coming soon</p>"}) is None  # no stated reward


def test_candidates_are_live_mid_tvl_newest_least_audited_first():
    protocols = [
        {"slug": "old", "name": "Old", "tvl": 5e6, "url": "https://old.io", "listedAt": 1, "audit_links": []},
        {"slug": "new", "name": "New", "tvl": 5e6, "url": "https://new.io", "listedAt": 9, "audit_links": []},
        {"slug": "audited", "name": "A", "tvl": 5e6, "url": "https://a.io", "listedAt": 99, "audit_links": ["1", "2"]},
        {"slug": "dead", "name": "D", "tvl": 5e6, "url": "https://d.io", "deadUrl": True},
        {"slug": "tiny", "name": "T", "tvl": 5e3, "url": "https://t.io"},
        {"slug": "cex", "name": "C", "tvl": 5e6, "url": "https://c.io", "category": "CEX"},
    ]
    assert [p["slug"] for p in protocol_scan.candidates(protocols)] == ["new", "old", "audited"]


def test_scan_results_become_scored_opportunities(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "SCSI_HOME", tmp_path / "home")
    protocols = [{"slug": "metric", "name": "Metric", "tvl": 29e6, "url": "https://metric.xyz", "category": "Dexs",
                  "chains": ["Ethereum"], "listedAt": datetime.now(timezone.utc).timestamp() - 86400, "audit_links": []},
                 {"slug": "navi", "name": "NAVI", "tvl": 1e8, "url": "https://navi.io", "chains": ["Sui"], "audit_links": []}]
    fake = {"metric": {"platform": "self-hosted", "url": "https://docs.metric.xyz/bug-bounty",
                       "found_on": "https://docs.metric.xyz/bug-bounty", "max_reward": 5e5},
            "navi": {"platform": "hackenproof", "url": "https://hackenproof.com/programs/navi", "found_on": "x", "max_reward": 0}}
    results = protocol_scan.run_scan(protocols, scan=lambda p, c, h: {"checked_at": "2026-11-20T00:00:00+00:00",
                                                                     "bounty": fake[p["slug"]], "security_contact": None, "pages": 1})
    assert set(results) == {"metric", "navi"} and protocol_scan.cached() == results
    scored = [discover.score(discover.enrich(discover.from_scan(h), protocols), [])
              for h in protocol_scan.opportunities(protocols, results)]
    opps = {o.name: o for o in scored}
    metric, navi = opps["Metric"], opps["NAVI"]
    assert metric.source == "scan" and metric.tvl == 29e6 and "dex" in metric.categories
    assert any("own pages" in r for r in metric.reasons) and any("new protocol" in r for r in metric.reasons)
    assert navi.non_evm and metric.score > navi.score
