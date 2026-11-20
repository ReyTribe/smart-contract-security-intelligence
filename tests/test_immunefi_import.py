import json

import pytest

from scsi import bounty, discover
from scsi.targets import ingest

PROGRAMS = [
    {"slug": "bscvault", "project": "BscVault", "maxBounty": 200000, "kyc": False, "isPaused": False, "inviteOnly": False,
     "launchDate": "2026-10-01T00:00:00.000Z", "endDate": None, "language": ["Solidity"], "productType": ["Yield Aggregator"],
     "description": "A yield vault aggregator on BNB Chain with deposit, withdraw and strategy harvest",
     "programType": ["Smart Contract"], "githubUrl": "https://github.com/bscvault/contracts",
     "assets": [{"type": "smart_contract", "url": "https://bscscan.com/address/0x" + "ab" * 20, "description": "Vault"},
                {"type": "smart_contract", "url": "https://github.com/bscvault/contracts/tree/main/src", "description": "Code"},
                {"type": "websites_and_applications", "url": "https://app.bscvault.xyz", "description": "App"}],
     "impacts": [{"title": "Direct theft of any user funds", "severity": "critical", "type": "smart_contract"}],
     "rewards": [{"severity": "critical", "payout": "Up to USD 200,000"}],
     "customOutOfScopeInformation": "- Admin key compromise\n- Oracle manipulation on third-party feeds",
     "tenPercentEconomicRule": True, "pocPerTypeAndSeverity": [{"type": "smart_contract", "severity": "critical"}]},
    {"slug": "paused", "project": "Paused", "isPaused": True, "assets": []},
    {"slug": "privatefi", "project": "Private", "inviteOnly": True, "assets": []},
    {"slug": "l1", "project": "SomeL1", "maxBounty": 1000000, "language": ["Go"], "assets": [
        {"type": "blockchain_dlt", "url": "https://github.com/somel1/node", "description": "Node"}]},
]


def test_live_public_programs_with_scope_chains_and_rules():
    vault, chain = discover.immunefi(PROGRAMS)
    assert vault.url == "https://immunefi.com/bug-bounty/bscvault/" and vault.max_reward == 200000
    assert vault.chains == ["Binance"] and {a["kind"] for a in vault.assets} == {"address", "github"}
    assert vault.assets[0]["chain"] == "bsc" and "vault-yield" in vault.categories
    assert vault.rules["impacts"] == [{"severity": "critical", "impact": "Direct theft of any user funds"}]
    assert "Admin key compromise" in vault.rules["out_of_scope"] and vault.rules["ten_percent"]
    assert chain.chain_level and chain.non_evm


def test_import_rejects_other_files_and_feeds_discover_without_fetching(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "SCSI_HOME", tmp_path / "home")
    with pytest.raises(ValueError):
        discover.import_immunefi('{"not": "a list"}')
    summary = discover.import_immunefi(json.dumps(PROGRAMS))
    assert summary == {"programs": 4, "listed": 2, "bsc": 1}

    class NoNetwork:
        def text(self, url):
            return None if "immunefi" not in url else pytest.fail("must never fetch Immunefi")

        def close(self):
            pass
    data = discover.refresh(http=NoNetwork(), platforms=False)
    vault = next(i for i in data["items"] if i["id"] == "immunefi:bscvault")
    assert data["immunefi_imported_at"] and vault["chains"] == ["Binance"]

    result = discover.adopt("immunefi:bscvault", "Public Immunefi bounty, rules read")
    program = bounty.load(result["program_id"])
    assert program.platform == "immunefi" and program.poc_required is True
    assert program.impacts[0]["impact"] == "Direct theft of any user funds" and "Admin key compromise" in program.out_of_scope
    assert result["watched"] == ["bsc:0x" + "ab" * 20]
