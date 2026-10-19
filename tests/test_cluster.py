import json

import numpy as np

from scsi.knowledge import cluster as clustering
from scsi.knowledge.cluster import embedding_text, latest_run
from scsi.knowledge.store import connect


def test_embedding_text_drops_code_links_and_urls():
    text = embedding_text("Title", "See [docs](https://x.y/z) and https://a.b/c.\n```solidity\ncode();\n```\nEnd.")
    assert text == "Title. See docs and End."


def _finding(conn, report, protocol, title, severity="high"):
    doc = conn.execute(
        "INSERT INTO documents (source, external_id, url, content_hash, raw_path, fetched_at) VALUES ('t', ?, 'u', 'h', 'p', 'now')",
        (f"{protocol}-{title}",),
    ).lastrowid
    rid = conn.execute("INSERT INTO reports (document_id, protocol, report_date) VALUES (?, ?, '2024-01-01')",
                       (doc, protocol)).lastrowid
    conn.execute("INSERT INTO findings (uid, report_id, title, severity, description, body) VALUES (?, ?, ?, ?, 'd', 'b')",
                 (f"{protocol}:{title}", rid, title, severity))


def test_cluster_groups_and_profiles(monkeypatch):
    conn = connect()
    for i in range(6):
        _finding(conn, i, f"proto{i}", f"Stale oracle price {i}")
        _finding(conn, i, f"proto{i}", f"Missing slippage check {i}", severity="medium")
    _finding(conn, 9, "proto9", "Gas thing", severity="gas")  # excluded from clustering

    def fake_embed(rows):
        return np.array([[1.0, 0.0] if "oracle" in r.title else [0.0, 1.0] for r in rows], dtype=np.float32)

    monkeypatch.setattr(clustering, "embed", fake_embed)
    run = clustering.cluster(conn, k=2)

    assert latest_run(conn) == run
    profiles = {json.loads(c["typical_titles"])[0].split()[0]: c
                for c in conn.execute("SELECT * FROM clusters WHERE run = ?", (run,))}
    assert set(profiles) == {"Stale", "Missing"}
    assert profiles["Stale"]["size"] == 6 and profiles["Stale"]["protocols"] == 6 and profiles["Stale"]["high"] == 6
    assert profiles["Missing"]["medium"] == 6
    assert "oracle" in json.loads(profiles["Stale"]["terms"])
    assert conn.execute("SELECT count(*) FROM finding_clusters WHERE run = ?", (run,)).fetchone()[0] == 12
