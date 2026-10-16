from src.storage.db import connect, sha256_text

def test_schema(tmp_path):
    db = tmp_path / "test.db"
    conn = connect(str(db))
    tables = {r[0] for r in conn.execute("select name from sqlite_master where type='table'")}
    assert {"source_items", "reports", "findings", "patterns", "heuristics"} <= tables

def test_hash_is_stable():
    assert sha256_text("hello") == sha256_text("hello")
    assert sha256_text("hello") != sha256_text("world")
