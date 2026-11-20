import sqlite3

from scsi.knowledge import refresh
from scsi.knowledge.sources.alerts import defimon_incidents, llama_incidents

PAGE = '''
<div data-post="defimon_alerts/10"><div class="tgme_widget_message_text js-message_text" dir="auto">💌 Onchain message:<br/>
STOP CLAIM OR YOUR ADDRESS WILL GOT HACK!</div><time datetime="2026-11-06T00:00:00+00:00"></time></div>
<div data-post="defimon_alerts/11"><div class="tgme_widget_message_text js-message_text" dir="auto">🚨 <a href="http://Reental.co/">Reental.co</a> - Loss ~$455K (2026-11-18)<br/><br/>
Network: Polygon<br/><br/>Type: Private Key Compromise (malicious aToken proxy upgrade)<br/><br/>
The admin replaced the aToken implementation. <a href="https://polygonscan.com/tx/0xabc">TX</a></div>
<time datetime="2026-11-18T12:50:12+00:00"></time></div>
'''


def test_defimon_keeps_incidents_and_drops_onchain_messages():
    [incident] = defimon_incidents(PAGE)
    assert incident["uid"] == "defimon:20261118:Reental.co"
    assert incident["root_cause"].startswith("Private Key Compromise")
    assert incident["loss"] == "~$455K" and incident["poc_url"] == "https://t.me/defimon_alerts/11"
    assert "TX (https://polygonscan.com/tx/0xabc)" in incident["body"]


def test_defillama_rows_carry_classification_and_technique():
    [row] = llama_incidents('[{"date": 1794960000, "name": "K3 Capital", "amount": 3420000, "chain": ["Ethereum"],'
                            ' "classification": "Token & Share Accounting", "technique": "Incorrect Share Accounting"}]')
    assert row["uid"] == "defillama:20261118:K3 Capital" and row["loss"] == "$3,420,000"
    assert row["root_cause"] == "Token & Share Accounting / Incorrect Share Accounting"


def test_queue_takes_alerts_but_not_ones_defihacklabs_reproduced(monkeypatch):
    monkeypatch.setattr(refresh, "distilled_text", lambda: "")
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE exploits (uid TEXT, incident_date TEXT, name TEXT, loss TEXT, poc_path TEXT)")
    conn.executemany("INSERT INTO exploits VALUES (?, ?, ?, ?, ?)", [
        ("defihacklabs:20261104:TENDRIL", "2026-11-04", "TENDRIL", "$555K", "src/test/T_exp.sol"),
        ("defimon:20261104:TENDRIL (Flap-style tax token)", "2026-11-04", "TENDRIL (Flap-style tax token)", "$555K", None),
        ("defimon:20261103:BNIX / OSK (CoreVault)", "2026-11-03", "BNIX / OSK (CoreVault)", "$181K", None),
        ("defillama:20261118:K3 Capital", "2026-11-18", "K3 Capital", "$3.4M", None),
        ("defihacklabs:20261028:ZkLinkNova", "2026-10-28", "ZkLinkNova", "$783K", "src/test/Z_exp.sol"),
        ("defimon:20261028:zkLink Nova", "2026-10-28", "zkLink Nova", "$805K", None),
    ])
    assert [e["uid"] for e in refresh.build_queue(conn)] == [
        "defihacklabs:20261104:TENDRIL", "defimon:20261103:BNIX / OSK (CoreVault)", "defihacklabs:20261028:ZkLinkNova"]
