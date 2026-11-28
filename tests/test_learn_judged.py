import json

import pytest

from scsi.learn import judged

pytest.importorskip("sklearn")

VALID_BODY = """## Summary
`Vault::withdraw` rounds shares down, so an attacker drains funds.

https://github.com/sherlock-audit/x/blob/main/src/Vault.sol#L120-L130

## Impact
Loss of user funds.

## PoC
```solidity
function testDrain() public { vm.prank(attacker); vault.withdraw(1); }
```

## Mitigation
Round up.
"""

INVALID_BODY = """## Summary
The owner could be malicious and centralization risk exists, best practice is to add an event.

## Impact
Informational.
"""


def _sub(handle, severity, title, body):
    return f"{handle}\n\n{severity}\n\n# {title}\n\n{body}"


def _repo(root, name, n_valid_families=2, dupes=2, n_invalid=3, grouped_invalid=False):
    repo = root / f"{name}-judging"
    (repo / "invalid").mkdir(parents=True)
    (repo / "README.md").write_text("# Issue H-1: report\n\n## Discussion\n\njudge said valid\n")
    n = 1
    for f in range(n_valid_families):
        fam = repo / f"{f + 1:03d}-{'H' if f % 2 == 0 else 'M'}"
        fam.mkdir()
        for d in range(dupes):
            suffix = "-best" if d == 0 else ""
            (fam / f"{n:03d}{suffix}.md").write_text(
                _sub(f"Warden {n}", "High", f"Rounding in withdraw lets attacker drain vault {f}", VALID_BODY))
            n += 1
    for i in range(n_invalid):
        folder = repo / "invalid" / ("invalid-001" if grouped_invalid and i else "")
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"{n:03d}.md").write_text(
            _sub(f"Warden {n}", "Medium", f"Centralization risk owner could be malicious {i}", INVALID_BODY))
        n += 1
    (repo / "001-H" / "1-report.md").write_text("judge report")
    return repo


def test_parse_submission_header_title_and_body():
    sub = judged.parse_submission(_sub("Able Concrete Jellyfish", "Medium", "Title here", "Body text\n\n## Discussion\n"
                                       "\nleaked judge comment"))
    assert sub == {"handle": "Able Concrete Jellyfish", "claimed_severity": "medium", "title": "Title here",
                   "text": "Body text"}
    assert judged.parse_submission("obront\n\nhigh\n\n# T\nx")["claimed_severity"] == "high"
    assert judged.parse_submission("# Only a title\nbody")["title"] == "Only a title"


def test_repo_rows_labels_family_size_and_skips(tmp_path):
    repo = _repo(tmp_path, "2024-01-a", n_valid_families=2, dupes=3, n_invalid=3, grouped_invalid=True)
    rows = judged.repo_rows("2024-01-a", repo)
    assert len(rows) == 2 * 3 + 3  # README, 1-report.md excluded
    valid = [r for r in rows if r["label"] == 1]
    invalid = [r for r in rows if r["label"] == 0]
    assert len(valid) == 6 and len(invalid) == 3
    assert {r["family_size"] for r in valid} == {3}
    assert {r["judged_severity"] for r in valid} == {"H", "M"}
    assert sorted(r["family_size"] for r in invalid) == [1, 2, 2]
    assert all(r["claimed_severity"] == "medium" for r in invalid)
    assert any(r["path"].endswith("-best.md") for r in valid)
    assert "Discussion" not in json.dumps(rows)
    # A newer, issue-based repo without invalid/ yields nothing.
    newer = tmp_path / "2025-01-b-judging"
    newer.mkdir()
    (newer / "README.md").write_text("x")
    assert judged.repo_rows("2025-01-b", newer) == []


def test_build_rows_excludes_holdout_and_counts(tmp_path):
    _repo(tmp_path, "2024-01-a")
    _repo(tmp_path, "2024-02-sealed")
    (tmp_path / "2025-01-new-judging").mkdir()
    (tmp_path / "_state.json").write_text("{}")
    holdout_file = tmp_path / "holdout.json"
    holdout_file.write_text(json.dumps({"documents": [
        {"source": "sherlock", "external_id": "2024-02-sealed-judging", "repo": "sherlock-audit/2024-02-sealed"},
        {"source": "code4rena", "external_id": "2024-01-a", "repo": "code-423n4/2024-01-a"}]}))
    holdout = judged.holdout_contests(holdout_file)
    assert holdout == {"2024-02-sealed"}
    rows, stats = judged.build_rows(tmp_path, holdout)
    assert {r["contest"] for r in rows} == {"2024-01-a"}
    assert stats == {"repos": 3, "used": 1, "no_invalid_folder": 1, "holdout": 1}


def _rows(tmp_path, n_contests=6):
    rows = []
    for c in range(n_contests):
        rows += judged.repo_rows(f"2024-0{c}-c", _repo(tmp_path, f"2024-0{c}-c", n_valid_families=3, dupes=2,
                                                        n_invalid=4))
    return rows


def test_grouped_evaluation_never_splits_a_contest(tmp_path, monkeypatch):
    rows = _rows(tmp_path)
    seen = []
    real_fit = judged.Model.fit

    def spy(self, train_rows):
        seen.append({r["contest"] for r in train_rows})
        return real_fit(self, train_rows)

    monkeypatch.setattr(judged.Model, "fit", spy)
    probs = judged.grouped_probs(rows, n_splits=3, min_contests=2)
    assert len(seen) == 3
    for train_contests in seen:
        held = {r["contest"] for r in rows} - train_contests
        assert held and not held & train_contests
    m = judged.evaluate(rows, probs)
    assert m["auc"] > 0.9
    assert m["precision_at_budget"]["top_50pct"]["precision"] >= m["base_valid_rate"]
    assert set(m["thresholds"]) == {str(t) for t in judged.THRESHOLDS}


def test_train_and_score_are_advisory(tmp_path):
    from test_learn import _audit

    rows = _rows(tmp_path / "repos")
    payload, path = judged.train(rows, out_dir=tmp_path / "learn", min_contests=2)
    assert path.name.startswith("judged-model-") and path.exists()
    assert (tmp_path / "learn" / f"judged-metrics-{payload['trained_at']}.json").exists()
    assert "metrics" in payload and payload["top_valid_terms"] and payload["top_invalid_terms"]

    audit = _audit(tmp_path / "eval", "c1", 3, {"H0"})
    before = (audit / "hypotheses" / "all.json").read_text()
    result = judged.score(audit, path)
    out = json.loads((audit / "validity-model.json").read_text())
    assert out == result
    assert {it["id"] for it in out["hypotheses"]} == {"H0", "H1", "H2"}
    assert all(0 <= it["probability"] <= 1 for it in out["hypotheses"])
    assert all(it["toward_valid"] or it["toward_invalid"] for it in out["hypotheses"])
    assert (audit / "hypotheses" / "all.json").read_text() == before
    assert "never a reason to drop" in out["advisory"]

    # Model JSON predicts the same as the fitted model for a training row.
    model = json.loads(path.read_text())
    fitted = judged.Model(min_contests=2).fit(rows)
    p_json, _ = judged.predict_one(model, rows[0]["title"], rows[0]["text"], rows[0]["claimed_severity"])
    assert abs(p_json - float(fitted.predict(rows[:1])[0])) < 1e-3


def test_score_without_model_raises(tmp_path, monkeypatch):
    monkeypatch.setattr(judged, "latest_model", lambda: None)
    with pytest.raises(FileNotFoundError):
        judged.score(tmp_path)
