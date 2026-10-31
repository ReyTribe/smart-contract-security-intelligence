import json

import yaml

from scsi.knowledge import dossier, heuristics
from scsi.knowledge.store import connect


VARIANT = {
    "id": "SIG-01", "name": "Signature not consumed", "severity": "high", "root_cause": "r",
    "preconditions": ["p"], "code_signals": ["ecrecover("], "invariant": "i",
    "questions": ["Which write marks it used?", "Is the nonce signed?", "Can two entry points accept it?"],
    "false_positive_guards": ["g"], "exploit_scenario": "e", "poc_recipe": ["sign", "call twice"],
    "fix": "f", "protocol_types": ["any"], "examples": ["u1", "u2"],
}


def _write(tmp_path, monkeypatch, data):
    monkeypatch.setattr(heuristics, "HEURISTICS_DIR", tmp_path)
    (tmp_path / "signatures-and-proofs.yaml").write_text(yaml.safe_dump(data))


def _family(**variant_changes):
    return {"family": "signatures-and-proofs", "version": 1, "summary": "s", "specialist_brief": "b",
            "triggers": ["ecrecover("], "variants": [{**VARIANT, **variant_changes}]}


def _conn_with(*uids):
    conn = connect()
    doc = conn.execute("INSERT INTO documents (source, external_id, url, content_hash, raw_path, fetched_at) "
                       "VALUES ('t', 'd', 'u', 'h', 'p', 'now')").lastrowid
    rid = conn.execute("INSERT INTO reports (document_id) VALUES (?)", (doc,)).lastrowid
    for uid in uids:
        conn.execute("INSERT INTO findings (uid, report_id, title, severity, body) VALUES (?, ?, 't', 'high', 'b')",
                     (uid, rid))
    return conn


def test_valid_file_passes(tmp_path, monkeypatch):
    _write(tmp_path, monkeypatch, _family())
    report = heuristics.validate("signatures-and-proofs", _conn_with("u1", "u2"))
    assert report.errors == [] and report.variants == 1


def test_exploit_uids_count_as_examples(tmp_path, monkeypatch):
    _write(tmp_path, monkeypatch, _family(examples=["u1", "defihacklabs:20250101:Demo"]))
    conn = _conn_with("u1")
    doc = conn.execute("SELECT id FROM documents").fetchone()[0]
    conn.execute("INSERT INTO exploits (uid, document_id, name, body) VALUES ('defihacklabs:20250101:Demo', ?, 'Demo', 'b')",
                 (doc,))
    assert heuristics.validate("signatures-and-proofs", conn).errors == []


def test_apply_proposals_sharpens_variant_idempotently(tmp_path, monkeypatch):
    from scsi.knowledge import proposals

    _write(tmp_path, monkeypatch, _family())
    proposal = tmp_path / "proposals" / "exploits-00.yaml"
    proposal.parent.mkdir()
    proposal.write_text(yaml.safe_dump({"sharpen": [
        {"family": "oracle", "variant": "SIG-01", "uid": "defihacklabs:1:X",
         "add_code_signals": ["ecrecover(", "sig reused", "a", "b"], "add_questions": ["Not a question", "Is it bound?"],
         "note": "Signature replayed."},
        {"variant": "ZZZ-01", "uid": "defihacklabs:1:Y"}], "new": [{"family": "nft", "name": "n"}]}))
    first = proposals.apply([proposal])
    variant = heuristics.load("signatures-and-proofs")["variants"][0]
    assert first.applied == 1 and len(first.unresolved) == 1 and len(first.new) == 1
    assert variant["examples"][-1] == "defihacklabs:1:X"
    assert variant["code_signals"] == ["ecrecover(", "sig reused", "a"]  # duplicate skipped, capped at 2 new
    assert variant["questions"][-1] == "Is it bound?" and "Not a question" not in variant["questions"]
    assert variant["incidents"] == [{"uid": "defihacklabs:1:X", "note": "Signature replayed."}]
    assert proposals.apply([proposal]).already == 1


def test_holdout_examples_are_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(heuristics, "_holdout_prefixes", lambda: ("sherlock:2025-07-cap-judging:",))
    _write(tmp_path, monkeypatch, _family(examples=["u1", "sherlock:2025-07-cap-judging:0:1:M-1"]))
    errors = heuristics.validate("signatures-and-proofs").errors
    assert any("held-out" in e for e in errors)


def test_validator_catches_schema_and_evidence_problems(tmp_path, monkeypatch):
    _write(tmp_path, monkeypatch, _family(id="X-1", severity="severe", questions=["Check it", "a?", "b?"],
                                          examples=["u1", "missing"], fix=""))
    errors = "\n".join(heuristics.validate("signatures-and-proofs", _conn_with("u1")).errors)
    assert "id must look like SIG-01" in errors
    assert "severity must be one of" in errors
    assert "question is not a question" in errors
    assert "missing fix" in errors
    assert "example uid not in knowledge bank: missing" in errors


def test_dossier_includes_cluster_findings_and_tagged_outsiders(monkeypatch, tmp_path):
    conn = connect()
    from scsi.knowledge.cluster import SCHEMA
    conn.executescript(SCHEMA)
    doc = conn.execute("INSERT INTO documents (source, external_id, url, content_hash, raw_path, fetched_at) "
                       "VALUES ('code4rena', 'd', 'u', 'h', 'p', 'now')").lastrowid
    rid = conn.execute("INSERT INTO reports (document_id, firm, protocol) VALUES (?, 'C4', 'Acme')", (doc,)).lastrowid
    rows = [("in-1", "Signature can be replayed", "high", None), ("in-2", "Signature can be replayed!", "high", None),
            ("out-1", "Permit front-run griefing", "high", '["signature-replay"]')]
    for uid, title, severity, tags in rows:
        conn.execute("INSERT INTO findings (uid, report_id, title, severity, description, body, tags) "
                     "VALUES (?, ?, ?, ?, 'desc', 'body', ?)", (uid, rid, title, severity, tags))
    conn.execute("INSERT INTO cluster_runs VALUES ('r', 'now', 'm', 1, 2, NULL)")
    conn.execute("INSERT INTO clusters (run, cluster, size, protocols, critical, high, medium, low, cohesion, priority, "
                 "terms, typical_titles) VALUES ('r', 0, 2, 1, 0, 2, 0, 0, 0.9, 1.0, '[\"signature\"]', "
                 "'[\"Signature can be replayed\"]')")
    conn.executemany("INSERT INTO finding_clusters VALUES ('r', ?, 0, 0.9)", [("in-1",), ("in-2",)])
    mapping = tmp_path / "map.json"
    mapping.write_text(json.dumps({"run": "r", "families": {"signatures-and-proofs": [0]}}))
    monkeypatch.setattr(dossier, "FAMILY_MAP", mapping)

    text = dossier.build(conn, "signatures-and-proofs")
    assert "uid: `in-1`" in text
    assert "uid: `in-2`" not in text      # near-identical title skipped for diversity
    assert "uid: `out-1`" in text         # tagged finding from outside the family's clusters


def test_every_family_ships_valid_cards_with_a_registered_prefix():
    families = yaml.safe_load(heuristics.FAMILIES_FILE.read_text())["families"]
    for family in families:
        if family == "hygiene":
            continue
        assert family in heuristics.PREFIX, family
        report = heuristics.validate(family)
        assert report.errors == [] and report.variants >= 6, (family, report.errors)
