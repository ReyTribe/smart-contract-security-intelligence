import sqlite3

from scsi.knowledge import refresh


def test_queue_skips_exploits_already_distilled(tmp_path, monkeypatch):
    proposals = tmp_path / "proposals"
    cards = tmp_path / "heuristics"
    proposals.mkdir()
    cards.mkdir()
    (proposals / "exploits-00.yaml").write_text("sharpen:\n- uid: defihacklabs:2024-01/Old_exp\n")
    (proposals / "curation-log.md").write_text("Batch 11 stopped: defihacklabs:2023-05/Stopped_exp\n")
    (cards / "oracle.yaml").write_text("incidents:\n- uid: defihacklabs:2024-02/Card_exp\n")
    monkeypatch.setattr(refresh, "PROPOSALS_DIR", proposals)
    monkeypatch.setattr(refresh.heuristics, "HEURISTICS_DIR", cards)

    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE exploits (uid TEXT, incident_date TEXT, name TEXT, loss TEXT, poc_path TEXT)")
    conn.executemany("INSERT INTO exploits VALUES (?, ?, ?, ?, ?)", [
        ("defihacklabs:2024-01/Old_exp", "2024-01-01", "Old", "1", "a.sol"),
        ("defihacklabs:2023-05/Stopped_exp", "2023-05-01", "Stopped", "1", "b.sol"),
        ("defihacklabs:2024-02/Card_exp", "2024-02-01", "Card", "1", "c.sol"),
        ("defihacklabs:2026-09/New_exp", "2026-09-01", "New", "5M", "d.sol"),
        ("defihacklabs:2026-08/NoCode_exp", "2026-08-01", "NoCode", "1", None)])
    queue = refresh.build_queue(conn)
    assert [item["uid"] for item in queue] == ["defihacklabs:2026-09/New_exp"]
    refresh.write_queue(queue, tmp_path / "queue.json")
    assert '"pending": 1' in (tmp_path / "queue.json").read_text()
