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


def test_html_links_keep_their_explorer_chain_for_the_scope_parser():
    from scsi import scope_import
    html = ('<h2>Deployed contracts</h2><table><tr><td>Vault</td><td><a href="https://bscscan.com/address/0x'
            + "ab" * 20 + '">0xabab…</a></td></tr></table><p><a href="https://github.com/acme/core">code</a></p>')
    assets = scope_import.parse(protocol_scan._lines(html))["assets"]
    assert ("address", "bsc") in {(a["kind"], a["chain"]) for a in assets}
    assert protocol_scan.GITHUB_REPO.findall(html) == ["https://github.com/acme/core"]


def test_adopting_a_scan_hit_fills_scope_from_the_protocols_own_pages(tmp_path, monkeypatch):
    from dataclasses import asdict
    from scsi import bounty
    from scsi.fileio import write_json
    monkeypatch.setattr(ingest, "SCSI_HOME", tmp_path / "home")
    opp = discover.from_scan({"id": "scan:acme", "platform": "immunefi", "name": "Acme", "company": "Acme",
                              "url": "https://immunefi.com/bug-bounty/acme", "found_on": "https://acme.xyz/security",
                              "max_reward": 0, "website": "https://acme.xyz", "github_org": "acme", "category": "Lending",
                              "listed_at": None})
    write_json(discover.root() / "opportunities.json", {"fetched_at": "2026-11-20T00:00:00+00:00", "errors": [],
                                                        "items": [asdict(opp)]})
    seen = {}
    monkeypatch.setattr(protocol_scan, "find_scope", lambda website, orgs, found_on: seen.update(w=website, o=orgs) or {
        "assets": [{"kind": "address", "value": "0x" + "cd" * 20, "chain": "bsc", "label": "Pool", "found_on": found_on},
                   {"kind": "github", "value": "https://github.com/acme/core", "chain": None, "label": "", "found_on": "gh"}],
        "sources": [found_on]})
    result = discover.adopt("scan:acme", "Public Immunefi bounty, rules read")
    program = bounty.load(result["program_id"])
    assert seen == {"w": "https://acme.xyz", "o": ["acme"]} and program.platform == "immunefi"
    assert {a.kind for a in program.assets} == {"address", "github"}
    assert all("confirm it is in the program's scope" in a.notes for a in program.assets)
    assert result["watched"] == ["bsc:0x" + "cd" * 20] and "2 candidate assets" in result["scope_note"]
