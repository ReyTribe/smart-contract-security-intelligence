import json

from scsi.audit import impact
from scsi.audit.hypotheses import build_report


def fake(url, method, params):
    if method == "eth_getBalance":
        return hex(2 * 10**18)
    data = params[0]["data"]
    if data == impact.LATEST_ROUND_DATA:
        price = 2000 if params[0]["to"] == impact.FEEDS["mainnet"]["eth"] else 60000
        return "0x" + f"{1:064x}" + f"{price * 10**8:064x}" + "0" * 192
    if params[0]["to"] == impact.ASSETS["mainnet"][1][1]:  # USDC
        return hex(5_000 * 10**6)
    return "0x0"


def test_holdings_are_priced_and_shown_in_the_report(tmp_path):
    result = impact.measure("mainnet", ["0x" + "a" * 40], call=fake)
    assert {(h.asset, h.usd) for h in result.holdings} == {("mainnet native", 4000.0), ("USDC", 5000.0)}
    assert result.total_usd == 9000.0 and result.errors == []
    impact.write(tmp_path, result)

    (tmp_path / "hypotheses").mkdir()
    (tmp_path / "hypotheses" / "vault.json").write_text(json.dumps([{
        "id": "VLT-H1", "family": "vault-share-accounting", "variant": "VLT-01", "title": "Inflation",
        "severity": "high", "confidence": "high", "locations": ["src/Vault.sol:1"], "description": "d",
        "attack_path": ["a"], "preconditions": [], "impact": "loss", "poc_plan": "p", "related_findings": []}]))
    report, _, _ = build_report(tmp_path, "demo")
    assert "## Funds at risk" in report and "**$9,000**" in report
    assert "- **Value held by the audited contracts:** $9,000" in report
