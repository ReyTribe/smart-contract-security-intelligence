import json
import sqlite3

import yaml

from scsi.audit import replay
from scsi.knowledge import query

POC = """// Attack tx      : 0x5e6b33b7d69b505d8ae6e50ca6967e13bf513b61593d29011dbcc6d134515b34
// Attacker EOA   : 0xd8B49172B1A33e77C2619a78e08471FaCFf5dAd3
// Pair ORB/WBNB  : 0x64fad72e5dde70B2960497744B348FD64Cb4788c
// ORBCore        : 0x24B6308AB84B182d0598b73d21a42f4C2bb33C18  (verified)
// Staking (vulnerable): 0x1111111111111111111111111111111111111111
contract X { function setUp() public { vm.createSelectFork("bsc", 121_296_109); } }
"""


def _db(tmp_path):
    db = tmp_path / "k.db"
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE exploits (uid, name, incident_date, loss, root_cause, poc_code)")
        conn.execute("CREATE TABLE reports (id, report_date)")
        conn.execute("CREATE TABLE findings (uid, report_id)")
        conn.executemany("INSERT INTO exploits VALUES (?,?,?,?,?,?)", [
            ("defihacklabs:20260911:ORB", "ORB", "2026-09-11", "45 BNB", "refund before sell", POC),
            ("defihacklabs:20260101:Old", "Old", "2026-01-01", "", "", ""),
            ("defihacklabs:20261001:Later", "Later", "2026-10-01", "", "", "")])
        conn.execute("INSERT INTO reports VALUES (1, '2026-10-02')")
        conn.execute("INSERT INTO findings VALUES ('pashov:late:H-1', 1)")
    return db


def test_incident_header_gives_chain_block_and_project_contracts(tmp_path):
    found = replay.incident("defihacklabs:20260911:ORB", _db(tmp_path))
    assert found["chain"] == "bsc" and found["fork_block"] == 121296109
    assert [v["address"][:6] for v in found["victims"]] == ["0x1111", "0x24B6"]  # vulnerable first; no attacker/pair


def test_cards_lose_everything_from_the_hack_onwards(tmp_path):
    db = _db(tmp_path)
    heur = tmp_path / "knowledge" / "heuristics"
    (heur / "proposals").mkdir(parents=True)
    (heur / "state-logic.yaml").write_text(yaml.safe_dump({"family": "state-logic", "variants": [
        {"id": "LOG-01", "name": "kept", "code_signals": ["old signal", "orb signal"], "questions": ["q?"],
         "examples": ["defihacklabs:20260101:Old", "pashov:late:H-1"],
         "incidents": [{"uid": "defihacklabs:20260911:ORB", "note": "the answer"}]},
        {"id": "LOG-02", "name": "only from later hacks", "examples": [],
         "incidents": [{"uid": "defihacklabs:20261001:Later", "note": "x"}]}]}))
    (heur / "proposals" / "exploits-30.yaml").write_text(yaml.safe_dump({"sharpen": [
        {"family": "state-logic", "variant": "LOG-01", "uid": "defihacklabs:20260911:ORB",
         "add_code_signals": ["orb signal"]}], "new": []}))
    stats = replay.scrub_cards(tmp_path / "knowledge", "2026-09-11", replay.hidden_uids("2026-09-11", db))
    card = yaml.safe_load((heur / "state-logic.yaml").read_text())
    assert [v["id"] for v in card["variants"]] == ["LOG-01"]
    assert card["variants"][0]["code_signals"] == ["old signal"] and card["variants"][0]["incidents"] == []
    assert card["variants"][0]["examples"] == ["defihacklabs:20260101:Old"]
    assert not (heur / "proposals").exists() and stats["variants_dropped"] == 1


def test_search_cutoff_comes_from_the_replay_environment(monkeypatch):
    monkeypatch.setenv("SCSI_KB_BEFORE", "2026-09-11")
    assert query.replay_cutoff() == "2026-09-11"
    monkeypatch.setenv("SCSI_KB_BEFORE", "not a date")
    assert query.replay_cutoff() is None


def test_replay_targets_never_search_the_web(tmp_path):
    from scsi.audit import research

    folder = tmp_path / "target"
    (folder / "src").mkdir(parents=True)
    (folder / "replay.json").write_text(json.dumps({"uid": "defihacklabs:20260911:ORB", "date": "2026-09-11"}))
    assert not research.status(folder / "src").allowed
