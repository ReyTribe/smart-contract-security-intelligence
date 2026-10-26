import json

from scsi.audit.hypotheses import build_report, load_hypotheses, merge


def _h(id, family, title, location, severity="high", confidence="medium"):
    return {"id": id, "family": family, "variant": "X-01", "title": title, "severity": severity,
            "confidence": confidence, "locations": [location], "description": "d", "attack_path": ["a", "b"],
            "preconditions": ["p"], "impact": "loss", "poc_plan": "plan", "related_findings": ["uid-1"]}


def _audit_dir(tmp_path, hypotheses, verdicts=(), pocs=()):
    for name, items in (("hypotheses", hypotheses), ("verdicts", verdicts), ("pocs", pocs)):
        (tmp_path / name).mkdir()
        for family, group in items:
            (tmp_path / name / f"{family}.json").write_text(json.dumps(group))
    return tmp_path


def test_validation_reports_bad_entries_and_keeps_good_ones(tmp_path):
    bad = _h("B1", "oracle", "t", "Oracle.sol")  # no line number
    bad.pop("impact")
    audit = _audit_dir(tmp_path, [("oracle", [_h("O1", "oracle", "Stale price", "src/Oracle.sol:10"), bad])])
    hypotheses, errors = load_hypotheses(audit)
    assert [h.id for h in hypotheses] == ["O1"]
    assert any("missing impact" in e for e in errors)
    assert any("location must look like" in e for e in errors)


def test_merge_keeps_most_severe_copy_and_records_others():
    hypotheses = [
        _h("R1", "reentrancy", "Reentrancy in withdraw drains vault", "src/Vault.sol:40", severity="medium"),
        _h("V1", "vault-share-accounting", "Reentrancy in withdraw() drains the vault", "src/Vault.sol:42"),
        _h("O1", "oracle", "Stale price accepted", "src/Oracle.sol:10"),
    ]
    from scsi.audit.hypotheses import Hypothesis, HYPOTHESIS_FIELDS
    merged = merge([Hypothesis(**{k: h[k] for k in HYPOTHESIS_FIELDS}) for h in hypotheses])
    assert [h.id for h in merged] == ["V1", "O1"]
    assert merged[0].also_found_by == ["reentrancy/R1"]


def test_report_tiers_follow_verdicts_and_pocs(tmp_path):
    audit = _audit_dir(
        tmp_path,
        [("vault", [_h("V1", "vault", "Inflation attack on first deposit", "src/Vault.sol:10"),
                    _h("V2", "vault", "Rounding favours user in redeem", "src/Vault.sol:80", severity="medium"),
                    _h("V3", "vault", "Admin can pause withdrawals", "src/Vault.sol:120", severity="medium"),
                    _h("V4", "vault", "Unused variable", "src/Vault.sol:5", severity="low")])],
        verdicts=[("skeptic", [{"id": "V1", "verdict": "valid", "reason": "no virtual shares"},
                               {"id": "V2", "verdict": "needs-poc", "reason": "plausible"},
                               {"id": "V3", "verdict": "invalid", "reason": "trusted admin by design"}])],
        pocs=[("poc", [{"id": "V1", "status": "confirmed", "test": "test/scsi/V1.t.sol"}])],
    )
    text, errors, merged = build_report(audit, "Vaulty")
    tiers = {h.id: h.tier for h in merged}
    assert errors == []
    assert tiers == {"V1": "confirmed", "V2": "likely", "V3": "rejected", "V4": "informational"}
    assert text.index("Inflation attack") < text.index("Rounding favours") < text.index("Unused variable") \
        < text.index("Admin can pause")
    assert "`test/scsi/V1.t.sol`" in text


def test_unknown_ids_in_verdicts_are_reported(tmp_path):
    audit = _audit_dir(tmp_path, [("x", [_h("X1", "x", "t", "src/A.sol:1")])],
                       verdicts=[("s", [{"id": "NOPE", "verdict": "valid"}])])
    _, errors, _ = build_report(audit, "p")
    assert any("unknown hypothesis id NOPE" in e for e in errors)


def test_groundtruth_permalinks_and_scoring():
    from scsi.audit.evaluate import groundtruth, score
    from scsi.audit.hypotheses import Hypothesis, HYPOTHESIS_FIELDS
    from scsi.knowledge.store import connect

    conn = connect()
    doc = conn.execute("INSERT INTO documents (source, external_id, url, content_hash, raw_path, fetched_at) "
                       "VALUES ('sherlock', 'c-judging', 'u', 'h', 'p', 'now')").lastrowid
    rid = conn.execute("INSERT INTO reports (document_id) VALUES (?)", (doc,)).lastrowid
    refs = json.dumps(["https://github.com/sherlock-audit/c/blob/main/proj/contracts/Pool.sol#L81-L87", "Pool.sol"])
    for local, sev in (("M-1", "medium"), ("M-2", "medium"), ("L-1", "low")):
        conn.execute("INSERT INTO findings (uid, report_id, local_id, title, severity, description, body, code_refs) "
                     "VALUES (?, ?, ?, 'Liquidation can be extended', ?, 'd', 'b', ?)", (local, rid, local, sev, refs))
    gt = groundtruth(conn, "sherlock", "c-judging", "proj")
    assert [g["id"] for g in gt] == ["M-1", "M-2"]            # lows are not ground truth
    assert gt[0]["locations"] == ["contracts/Pool.sol:81-87"]

    h = Hypothesis(**{k: v for k, v in _h("LIQ-H1", "liquidation", "Liquidation can be extended",
                                           "contracts/Pool.sol:84").items() if k in HYPOTHESIS_FIELDS})
    fp = Hypothesis(**{k: v for k, v in _h("X-H1", "x", "Unrelated", "contracts/Other.sol:1").items()
                       if k in HYPOTHESIS_FIELDS})
    result = score(gt, [h, fp], {"M-1": "LIQ-H1", "M-2": None})
    assert result["recall_reported"] == 0.5 and result["precision_reported"] == 0.5
    assert result["missed"] == ["M-2 Liquidation can be extended"]


def test_merge_uses_description_overlap_at_the_same_lines():
    from scsi.audit.hypotheses import Hypothesis, HYPOTHESIS_FIELDS

    def make(id, title, description, location):
        item = {**_h(id, "f", title, location), "description": description}
        return Hypothesis(**{k: item[k] for k in HYPOTHESIS_FIELDS})

    blocked = "withdraw first compounds rewards by calling pool deposit which reverts while pool deposits are stopped"
    merged = merge([
        make("A", "Withdrawals blocked when the pool stops deposits", blocked, "src/P.sol:150-160"),
        make("B", "Forced reward compounding bricks exits", blocked + " so users cannot exit", "src/P.sol:152"),
        make("C", "No minimum output on deposit", "deposit mints fewer LP when pool imbalanced without slippage bound",
             "src/P.sol:150-160"),
    ])
    assert [h.id for h in merged] == ["A", "C"]
    assert merged[0].also_found_by == ["f/B"]


def test_alias_duplicate_verdict_does_not_reject_primary(tmp_path):
    a = _h("A1", "x", "Withdrawals blocked when pool deposits stop", "src/P.sol:10")
    b = _h("B1", "y", "Withdrawals blocked when pool deposits stop!", "src/P.sol:10", severity="medium")
    audit = _audit_dir(tmp_path, [("x", [a]), ("y", [b])],
                       verdicts=[("s", [{"id": "B1", "verdict": "duplicate", "reason": "dup of A1"},
                                        {"id": "A1", "verdict": "valid", "severity": "medium"}])])
    _, errors, merged = build_report(audit, "p")
    assert errors == [] and [h.id for h in merged] == ["A1"]
    assert merged[0].tier == "likely" and merged[0].final_severity == "medium"


def test_valid_medium_downgraded_by_skeptic_stays_reportable(tmp_path):
    audit = _audit_dir(tmp_path, [("s", [_h("S1", "swaps", "No min LP on deposit", "src/P.sol:30", severity="medium"),
                                         _h("S2", "swaps", "Dust lost on compounding", "src/P.sol:90", severity="low")])],
                       verdicts=[("k", [{"id": "S1", "verdict": "valid", "severity": "low", "reason": "inherited"},
                                        {"id": "S2", "verdict": "valid", "severity": "low"}])])
    text, errors, merged = build_report(audit, "p")
    tiers = {h.id: h.tier for h in merged}
    assert errors == [] and tiers == {"S1": "likely", "S2": "informational"}
    assert "severity disputed" in text


def test_harmless_format_variations_are_normalized(tmp_path):
    item = {**_h("G1", "gap", "Title", "src/A.sol:1"), "severity": "Medium", "confidence": 0.6,
            "attack_path": "single step"}
    audit = _audit_dir(tmp_path, [("gap", [item])])
    hypotheses, errors = load_hypotheses(audit)
    assert errors == []
    assert (hypotheses[0].severity, hypotheses[0].confidence, hypotheses[0].attack_path) == \
        ("medium", "medium", ["single step"])


def test_consensus_overrides_single_skeptic_rejection_until_poc(tmp_path):
    base = {"id": "M1", "verdict": "invalid", "reason": "owner lists tokens"}
    hunters = [("a", [_h("M1", "math", "Exchange rate truncates to zero", "src/A.sol:10")]),
               ("b", [_h("O1", "oracle", "Exchange rate truncates to zero!", "src/A.sol:10")]),
               ("c", [_h("S1", "swaps", "Exchange rate truncates to zero.", "src/A.sol:11")])]
    audit = _audit_dir(tmp_path, hunters, verdicts=[("k", [base])])
    _, _, merged = build_report(audit, "p")
    assert merged[0].tier == "likely" and merged[0].contested

    (tmp_path / "pocs" / "m1.json").write_text(json.dumps([{"id": "M1", "status": "failed"}]))
    _, _, merged = build_report(audit, "p")
    assert merged[0].tier == "rejected"            # execution settled it


def test_single_hunter_rejection_stands(tmp_path):
    audit = _audit_dir(tmp_path, [("a", [_h("X1", "x", "Lonely claim", "src/A.sol:1")])],
                       verdicts=[("k", [{"id": "X1", "verdict": "invalid"}])])
    _, _, merged = build_report(audit, "p")
    assert merged[0].tier == "rejected"


def test_location_annotations_are_stripped(tmp_path):
    item = {**_h("L1", "lst", "Zero reward reverts", "src/A.sol:10"),
            "locations": ["src/A.sol:201-220 (realizeRestakerInterest)", "lib/x/Rewards.sol (no line)"]}
    hypotheses, errors = load_hypotheses(_audit_dir(tmp_path, [("lst", [item])]))
    assert errors == [] and hypotheses[0].locations == ["src/A.sol:201-220"]


def test_second_skeptic_keeps_a_finding_alive_unless_both_refute():
    from scsi.audit.hypotheses import _combine

    invalid = {"id": "X", "verdict": "invalid", "severity": "low", "reason": "guarded"}
    valid = {"id": "X", "verdict": "valid", "severity": "high", "reason": "reachable"}
    assert _combine(invalid, valid)["verdict"] == "valid"
    assert "second review: invalid" in _combine(invalid, valid)["reason"]
    assert _combine(None, invalid) is invalid
    assert _combine(invalid, dict(invalid))["verdict"] == "invalid"


def test_failed_poc_rejects_a_needs_poc_finding(tmp_path):
    audit = _audit_dir(tmp_path, [("o", [_h("P1", "oracle", "Collateral counted twice", "src/A.sol:5", severity="medium")])],
                       verdicts=[("k", [{"id": "P1", "verdict": "needs-poc", "severity": "medium"}])],
                       pocs=[("p1", [{"id": "P1", "status": "failed", "notes": "live data refutes it"}])])
    _, _, merged = build_report(audit, "p")
    assert merged[0].tier == "rejected"


def test_report_preview_does_not_write_report_md(tmp_path, monkeypatch, capsys):
    import sys
    from scsi import cli

    audit = _audit_dir(tmp_path, [("signatures", [_h("SIG-H1", "signatures", "Replay", "src/A.sol:1")])])
    monkeypatch.setattr(sys, "argv", ["scsi", "audit", "report", str(audit), "--preview"])
    cli.main()
    assert "preview, nothing written" in capsys.readouterr().out
    assert not (audit / "report.md").exists()
