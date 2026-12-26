import json

from scsi.knowledge.sources.own_audits import OwnAuditsSource, _fingerprint, project_name


def _hypothesis(hid, severity="high"):
    return {
        "id": hid, "family": "oracle", "variant": "ORC-01", "title": f"finding {hid}", "severity": severity,
        "confidence": "high", "locations": [f"src/{hid}.sol:10"], "description": f"description of {hid}",
        "attack_path": ["step one", "step two"], "preconditions": ["none"], "impact": "funds lost",
        "poc_plan": "", "related_findings": [],
    }


def _audit(root, target, hypotheses, verdicts, pocs):
    audit = root / target / "src" / ".scsi-audit"
    for folder, items in (("hypotheses", hypotheses), ("verdicts", verdicts), ("pocs", pocs)):
        (audit / folder).mkdir(parents=True)
        (audit / folder / "oracle.json").write_text(json.dumps(items))
    return audit


def test_keeps_confirmed_and_reviewed_likely_only(tmp_path):
    _audit(tmp_path, "gh-perps-core-20261129T052001",
           [_hypothesis("A"), _hypothesis("B"), _hypothesis("C"), _hypothesis("D"), _hypothesis("E", "low")],
           [{"id": "A", "verdict": "valid", "severity": "high", "reason": "real"},
            {"id": "B", "verdict": "valid", "severity": "high", "reason": "real, unproven"},
            {"id": "C", "verdict": "invalid", "severity": "high", "reason": "guarded"},
            {"id": "E", "verdict": "valid", "severity": "low", "reason": "minor"}],
           [{"id": "A", "status": "confirmed", "test": "test_A", "notes": "drained"}])
    source = OwnAuditsSource(tmp_path)
    refs = list(source.discover())
    assert [ref.extra["project"] for ref in refs] == ["perps-core"]

    parsed = source.parse(refs[0], source.fetch(None, refs[0]))
    by_validity = {report.validity: [f.local_id for f in report.findings] for report in parsed.reports}
    # A proven by PoC; B accepted by the skeptic; C refuted, D never reviewed, E informational: all left out.
    assert by_validity == {"valid": ["A"], "unconfirmed": ["B"]}
    confirmed = parsed.reports[0].findings[0]
    assert confirmed.status == "confirmed" and "drained" in confirmed.body and confirmed.finders


def test_held_out_targets_are_skipped(tmp_path):
    _audit(tmp_path, "gh-2026-07-tare-20261031T032627", [_hypothesis("A")], [], [])
    assert list(OwnAuditsSource(tmp_path).discover()) == []


def test_fingerprint_changes_with_results(tmp_path):
    audit = _audit(tmp_path, "gh-x-20261129T052001", [_hypothesis("A")], [], [])
    before = _fingerprint(audit)
    (audit / "pocs" / "more.json").write_text(json.dumps([{"id": "A", "status": "confirmed"}]))
    assert _fingerprint(audit) != before


def test_project_name():
    assert project_name("gh-perps-core-20261129T052001") == "perps-core"
    assert project_name("rinero-base-sepolia-20261219") == "rinero-base-sepolia"
