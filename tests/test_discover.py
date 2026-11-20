from datetime import datetime, timedelta, timezone

from scsi import bounty, discover, monitor
from scsi.targets import ingest

NOW = datetime(2026, 11, 20, tzinfo=timezone.utc)
CANTINA = {"items": [
    {"id": "aaa", "name": "LendCo", "url": "https://cantina.xyz/bounties/aaa", "status": "live", "kind": "public_bounty",
     "company": {"name": "LendCo"}, "timeframe": {"start": "2026-11-01T00:00:00Z", "end": None},
     "currencyCode": "USDC", "totalRewardPot": "1000000", "submissionFee": "0", "kycRequired": False, "totalFindings": 3,
     "assetGroups": [
         {"name": "Smart Contracts", "outOfScope": False, "hidden": False,
          "description": "Lending pool: borrow, collateral, liquidation, interest rate, health factor. Solidity.",
          "rewards": [{"severity": "critical", "maxReward": "1000000.00"}, {"severity": "high", "maxReward": "50000"}],
          "assets": [{"name": "Core", "description": "https://github.com/lendco/core", "reference": ""},
                     {"name": "Pool", "description": "https://etherscan.io/address/0x" + "ab" * 20, "reference": ""}]},
         {"name": "Websites", "outOfScope": True, "assets": [{"name": "app", "description": "https://app.lendco.xyz"}]}]},
    {"id": "bbb", "name": "SomeChain", "url": "https://cantina.xyz/bounties/bbb", "status": "live", "kind": "public_bounty",
     "company": {"name": "SomeChain"}, "timeframe": {"start": "2024-01-01T00:00:00Z"}, "totalRewardPot": "2000000",
     "assetGroups": [{"name": "Blockchain", "description": "consensus node client in Rust", "rewards": [],
                      "assets": [{"name": "node", "description": "https://github.com/somechain/node"}]}]},
    {"id": "ccc", "name": "Done", "status": "complete", "assetGroups": []},
]}


def test_cantina_scope_rewards_and_surface():
    lend, chain = discover.cantina(CANTINA)
    assert [a["kind"] for a in lend.assets] == ["github", "address"] and lend.assets[1]["chain"] == "mainnet"
    assert lend.max_reward == 1_000_000 and "critical: up to $1,000,000" in lend.rewards
    assert "lending" in lend.categories and not lend.chain_level
    assert chain.chain_level  # a node client with no contract group


def test_score_prefers_new_paid_contract_work_and_flags_fresh_hack_classes():
    lend, chain = discover.cantina(CANTINA)
    hacks = [("CoreVault", {"oracle", "lending"}), ("Elsewhere", {"nft-callbacks"})]
    lend, chain = discover.score(lend, hacks, NOW), discover.score(chain, hacks, NOW)
    assert lend.score > chain.score
    assert any("new program" in r for r in lend.reasons) and lend.related_hacks == ["CoreVault"]
    assert any("chain-level scope" in r for r in chain.reasons)


def test_hackenproof_keeps_contract_and_chain_programs_and_flags_crowding():
    programs = [
        {"slug": "perpx", "title": "PerpX Smart Contracts", "desc": "perpetual futures exchange with funding rate",
         "status": {"name": "Active"}, "private": False, "max_bounty": "200000.0", "submitted_reports": 600,
         "labels": {"types": ["smart contract"], "languages": ["Solidity"], "project_types": ["DeFi"]},
         "repo_url": "https://github.com/perpx/contracts", "published_date": "01 Nov 2026"},
        {"slug": "chainy", "title": "Chainy L1", "desc": "consensus node", "status": {"name": "Active"}, "private": False,
         "max_bounty": "1000000", "labels": {"types": ["blockchain"], "languages": ["Go"], "project_types": ["L1/L2"]}},
        {"slug": "exchange", "title": "CEX web", "status": {"name": "Active"}, "private": False,
         "labels": {"types": ["Web", "apps"]}},
        {"slug": "old", "title": "Old", "status": {"name": "Completed"}, "labels": {"types": ["smart contract"]}},
    ]
    perp, chain = discover.hackenproof(programs)
    assert perp.url == "https://hackenproof.com/programs/perpx" and perp.assets[0]["value"] == "https://github.com/perpx/contracts"
    assert "derivatives" in perp.categories and not perp.chain_level and not perp.non_evm
    assert chain.chain_level and chain.non_evm
    perp = discover.score(perp, [], NOW)
    assert any("focus: perps" in r for r in perp.reasons) and any("crowded" in r for r in perp.reasons)


def test_cantina_page_embeds_the_program_object():
    import json
    obj = {"id": "abc", "name": "VaultCo", "status": "live", "kind": "public_bounty", "totalRewardPot": "300000",
           "company": {"name": "VaultCo", "github": "vaultco"}, "timeframe": {"start": "2026-11-01T00:00:00Z"}}
    payload = json.dumps('2:["$","div",null,' + json.dumps(obj, separators=(",", ":")) + ']')  # pages embed compact JSON
    html = f'<script>self.__next_f.push([1,{payload}])</script><a href="https://github.com/vaultco/core">repo</a>'
    item = discover.cantina_page(html, "abc")
    assert item["totalRewardPot"] == "300000" and item["assetGroups"][0]["assets"][0]["description"] == "https://github.com/vaultco/core"
    [opp] = discover.cantina({"items": [{**item, "url": "https://cantina.xyz/bounties/abc"}]})
    assert opp.max_reward == 300000 and opp.assets[0]["kind"] == "github"


def test_adopt_creates_the_program_and_watches_its_contracts(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "SCSI_HOME", tmp_path / "home")
    items = [discover.score(o, [], NOW) for o in discover.cantina(CANTINA)]
    from dataclasses import asdict
    from scsi.fileio import write_json
    write_json(discover.root() / "opportunities.json",
               {"fetched_at": NOW.isoformat(), "errors": [], "items": [asdict(o) for o in items]})
    result = discover.adopt("cantina:aaa", "Public Cantina bounty, rules read 2026-11-20")
    program = bounty.load(result["program_id"])
    assert program.platform == "cantina" and {a.kind for a in program.assets} == {"github", "address"}
    assert result["watched"] == ["mainnet:0x" + "ab" * 20]
    assert [w.key for w in monitor.Monitor(monitor.MONITOR_ROOT).watchlist()] == result["watched"]
    again = discover.adopt("cantina:aaa", "x")
    assert again == {"program_id": program.id, "created": False, "watched": [], "skipped": []}
    listed = discover.listing(max_age=timedelta(days=3650), fetch=lambda: None)
    assert next(i for i in listed["items"] if i["id"] == "cantina:aaa")["program_id"] == program.id


def test_defillama_match_sets_tvl_activity_and_audit_depth():
    lend, chain = discover.cantina(CANTINA)
    protocols = [
        {"name": "LendCo Markets", "github": ["lendco"], "url": "https://app.lendco.xyz", "tvl": 40e6, "change_7d": -5,
         "audit_links": ["a"]},
        {"name": "LendCo Old", "github": ["lendco"], "tvl": 9e6, "deadUrl": True, "audit_links": []},
        {"name": "SomeChain", "url": "https://somechain.org", "tvl": 0, "audit_links": ["a", "b", "c", "d"]},
    ]
    lend = discover.score(discover.enrich(lend, protocols), [], NOW)
    assert lend.tvl == 40e6 and lend.tvl_change_7d == -5 and lend.audit_reports == 1 and not lend.inactive
    assert any("lightly audited" in r for r in lend.reasons) and any("TVL $40.0M" in r for r in lend.reasons)
    chain = discover.score(discover.enrich(chain, protocols), [], NOW)
    assert chain.inactive and any("no live TVL" in r for r in chain.reasons)
