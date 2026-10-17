import json

from src.audit.hypotheses import build_report, load_hypotheses, merge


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
    from src.audit.hypotheses import Hypothesis, HYPOTHESIS_FIELDS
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
