import json

import pytest

from scsi.learn import dataset, triage

pytest.importorskip("sklearn")


def _h(id, family, title, location, severity="medium", description="d"):
    return {"id": id, "family": family, "variant": "X-01", "title": title, "severity": severity,
            "confidence": "medium", "locations": [location], "description": description,
            "attack_path": ["a", "b"], "preconditions": ["p"], "impact": "loss", "poc_plan": "plan",
            "related_findings": []}


def _audit(root, contest, n, real, judged=True, triage_file=None):
    """A contest with n distinct hypotheses; ids in `real` are medium + valid + PoC, the rest low + invalid."""
    audit = root / contest / "repo" / ".scsi-audit"
    for sub in ("hypotheses", "verdicts", "pocs", "fuzz"):
        (audit / sub).mkdir(parents=True)
    hyps, verdicts = [], []
    for i in range(n):
        hid = f"H{i}"
        good = hid in real
        hyps.append(_h(hid, "gap-lifecycle" if i % 2 else "oracle", f"Distinct issue number {i} {'x' * i}",
                       f"src/F{i}.sol:{10 + i}", "high" if good else "medium",
                       f"breaks INV-0{i % 3}" if good else "d"))
        verdicts.append({"id": hid, "verdict": "valid" if good else "invalid",
                         "severity": "medium" if good else "low", "reason": "r"})
        if good:
            (audit / "pocs" / f"{hid}.json").write_text(json.dumps({"id": hid, "status": "confirmed", "notes": ""}))
    (audit / "hypotheses" / "all.json").write_text(json.dumps(hyps))
    (audit / "verdicts" / "batch.json").write_text(json.dumps(verdicts))
    (audit / "fuzz" / "results.json").write_text(json.dumps([{"invariant": "INV-01", "status": "broken"}]))
    if judged:
        (audit / "judgments.json").write_text(json.dumps({f"M-{i}": h for i, h in enumerate(sorted(real))}
                                                         | {"M-99": None}))
    if triage_file:
        (audit / "triage.json").write_text(json.dumps(triage_file))
    return audit


def test_dataset_rows_labels_and_features(tmp_path):
    _audit(tmp_path, "c1", 4, {"H0", "H1"})
    _audit(tmp_path, "ui-run", 3, set(), judged=False,
           triage_file={"H0": {"status": "fixed"}, "H1": {"status": "false-positive"}, "H2": {"status": "open"}})
    nested = tmp_path / "c1" / "repo" / ".scsi-audit" / "workspace" / "x" / ".scsi-audit" / "hypotheses"
    nested.mkdir(parents=True)
    (nested / "a.json").write_text("[]")  # copies inside workspace/ are ignored
    rows = dataset.build([tmp_path], extra=tmp_path / "none.json")
    assert len(rows) == 7
    c1 = {r["id"]: r for r in rows if r["group"] == "c1"}
    assert c1["H0"]["label"] == 1 and c1["H2"]["label"] == 0 and c1["H0"]["matched"] == ["M-0"]
    f = c1["H1"]["features"]
    assert f["poc_confirmed"] == 1 and f["n_valid"] == 1 and f["fuzz_broken_link"] == 1 and f["gap_only"] == 1
    assert c1["H1"]["reported"] and not c1["H2"]["reported"]
    ui = {r["id"]: r["label"] for r in rows if r["group"] == "ui-run"}
    assert ui == {"H0": 1, "H1": 0, "H2": None}
    path = tmp_path / "out" / "d.jsonl"
    dataset.write(rows, path)
    assert dataset.read(path) == rows


def test_extra_judgments_relabel_web_runs_under_the_contest(tmp_path):
    _audit(tmp_path, "up-run-1", 3, set(), judged=False)
    extra = tmp_path / "j.json"
    extra.write_text(json.dumps({"up-run-1": {"contest": "2025-x", "platform": "Sherlock",
                                              "judgments": {"H-01": "H2", "M-01": None}}}))
    rows = dataset.build([tmp_path], extra=extra)
    assert {r["group"] for r in rows} == {"2025-x"}
    assert {r["id"]: r["label"] for r in rows} == {"H0": 0, "H1": 0, "H2": 1}
    assert rows[0]["platform"] == "Sherlock"


def test_train_and_score_are_advisory(tmp_path):
    root = tmp_path / "eval"
    for c in range(4):
        _audit(root, f"c{c}", 6, {"H0", "H3"})
    rows = dataset.build([root], extra=tmp_path / "none.json")
    payload, path = triage.train(rows, out_dir=tmp_path / "learn", with_gb=False)
    assert path.exists() and payload["features"] == dataset.FEATURES
    assert payload["metrics"]["lr"]["auc_model"] is not None
    assert payload["data"]["positives"] == 8
    saved = json.loads(path.read_text())
    assert len(saved["coef"]) == len(saved["features"])

    audit = root / "c0" / "repo" / ".scsi-audit"
    before = {p.name: p.read_text() for p in (audit / "verdicts").glob("*.json")}
    result = triage.score(audit, path)
    assert (audit / "triage-model.json").exists()
    probs = {it["id"]: it["probability"] for it in result["hypotheses"]}
    assert probs["H0"] > probs["H1"]
    assert all(it["why"] for it in result["hypotheses"])
    assert {p.name: p.read_text() for p in (audit / "verdicts").glob("*.json")} == before


def test_report_shows_second_look_without_changing_tiers(tmp_path):
    from scsi.audit.report import second_look_section
    from scsi.audit.hypotheses import build_report

    audit = _audit(tmp_path, "c", 3, {"H0"})
    _, _, merged = build_report(audit, "c")
    assert second_look_section(audit, merged) == []
    (audit / "triage-model.json").write_text(json.dumps({
        "model": "triage-x.json", "second_look": ["H2"],
        "hypotheses": [{"id": "H2", "probability": 0.6, "why": ["n_hunters=2 (+0.4)"]}]}))
    lines = second_look_section(audit, merged)
    assert any("`H2`" in line and "p=0.6" in line for line in lines)
    _, _, again = build_report(audit, "c")
    assert [h.tier for h in again] == [h.tier for h in merged]
