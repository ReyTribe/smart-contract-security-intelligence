import json

from scsi import discover, leads
from scsi.targets import ingest

VAULT, PAIR = "0x" + "aa" * 20, "0x" + "bb" * 20
DEPOSIT = next(t for t, k in leads.TOPICS.items() if k == "vault")
FARM = next(t for t, k in leads.TOPICS.items() if k == "farm")


class FakeResponse:
    def __init__(self, data):
        self.data = data

    def json(self):
        return self.data


class FakeClient:
    """JSON-RPC and HTTP stand-in: logs from two contracts, Etherscan names, balances worth $500K / $50."""
    def post(self, url, json):
        method = json["method"]
        if method == "eth_blockNumber":
            return FakeResponse({"result": hex(1000)})
        if method == "eth_getLogs":
            lo = int(json["params"][0]["fromBlock"], 16)
            logs = [{"address": VAULT, "topics": [DEPOSIT], "blockNumber": hex(lo)},
                    {"address": PAIR, "topics": [FARM], "blockNumber": hex(lo)}] if lo < 600 else []
            return FakeResponse({"result": logs})
        if method == "eth_call":
            holder = "0x" + json["params"][0]["data"][-40:]
            usdt = "0x55d398326f99059ff775485246999027b3197955"
            amount = 500_000 if holder == VAULT else 50
            return FakeResponse({"result": hex(amount * 10**18) if json["params"][0]["to"] == usdt else "0x0"})
        if method == "eth_getBalance":
            return FakeResponse({"result": "0x0"})
        raise AssertionError(method)

    def get(self, url, params=None):
        if "coins.llama.fi" in url:
            return FakeResponse({"coins": {"bsc:0x55d398326f99059ff775485246999027b3197955": {"price": 1.0}}})
        name = "MoneyVault" if params["address"] == VAULT else "PancakePair"
        return FakeResponse({"result": [{"ContractName": name, "SourceCode": "contract X {}", "Proxy": "0"}]})

    def close(self):
        pass


def test_radar_finds_protocol_contracts_and_values_them(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "SCSI_HOME", tmp_path / "home")
    monkeypatch.setenv("ETHERSCAN_API_KEY", "test")
    monkeypatch.setattr(leads.time, "sleep", lambda s: None)
    state = leads.scan(blocks=1000, client=FakeClient())
    assert set(state["contracts"]) == {VAULT, PAIR} and state["next_block"] > 1000
    state = leads.classify(client=FakeClient())
    vault = state["contracts"][VAULT]
    assert vault.name == "MoneyVault" and vault.verified and vault.usd == 500_000
    found = leads.radar_leads(leads.load_state())
    assert [x["address"] for x in found] == [VAULT]  # the pair is skipped by name and too small anyway
    assert found[0]["kinds"] == ["vault"] and found[0]["explorer"].endswith(VAULT)


def test_leads_drop_anything_that_matches_a_known_program(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "SCSI_HOME", tmp_path / "home")
    from scsi.fileio import write_json
    write_json(discover.root() / "opportunities.json", {"fetched_at": "2026-11-20T00:00:00+00:00", "errors": [], "items": [
        {"id": "cantina:x", "name": "PancakeSwap Infinity", "company": "PancakeSwap", "website": "https://pancakeswap.finance",
         "assets": [{"kind": "address", "value": VAULT, "chain": "bsc"}], "defillama": ["PancakeSwap AMM"]}]})
    addresses, names, domains = leads.known_programs()
    assert VAULT in addresses and "pancakeswap" in names and "pancakeswap.finance" in domains
    assert leads._has_program({"name": "PancakeSwap AMM V3", "website": ""}, names, domains)
    assert not leads._has_program({"name": "Lorenzo sUSD1+", "website": "https://lorenzo-protocol.xyz"}, names, domains)
