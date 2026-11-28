import json

from scsi.audit import recheck
from scsi.audit.hypotheses import Hypothesis


def hyp(hid="H1", severity="medium", verdict=None, poc=None, also=(), **extra) -> Hypothesis:
    return Hypothesis(id=hid, family="oracle", variant="ORC-01", title=f"title {hid}", severity=severity,
                      confidence="medium", locations=["A.sol:1"], description="d", attack_path=["a"], preconditions=[],
                      impact="i", poc_plan="p", related_findings=[], also_found_by=list(also), verdict=verdict,
                      poc=poc, **extra)


def lanes(tmp_path, *hypotheses):
    return {row["id"]: row for row in recheck.classify(tmp_path, list(hypotheses))}


def test_proven_finding_is_submit_and_unproven_medium_is_rechecked(tmp_path):
    rows = lanes(tmp_path,
                 hyp("P", verdict={"verdict": "valid", "reason": "ok"}, poc={"status": "confirmed"}),
                 hyp("U", verdict={"verdict": "needs-poc", "reason": "maybe"}))
    assert rows["P"]["lane"] == "submit" and rows["P"]["reasons"] == []
    assert rows["U"]["lane"] == "recheck" and "not proven yet" in rows["U"]["reasons"][0]


def test_failed_poc_settles_it_and_low_findings_are_leads(tmp_path):
    rows = lanes(tmp_path,
                 hyp("F", verdict={"verdict": "valid", "reason": "x"}, poc={"status": "failed"}),
                 hyp("L", severity="low", verdict={"verdict": "valid", "reason": "x"}))
    assert rows["F"]["lane"] == "rejected"
    assert rows["L"]["lane"] == "lead"


def test_disagreement_between_review_and_rankers_goes_to_recheck(tmp_path):
    (tmp_path / "validity-model.json").write_text(json.dumps({"hypotheses": [
        {"id": "R", "probability": 0.8}, {"id": "W", "probability": 0.1}]}))
    (tmp_path / "triage-model.json").write_text(json.dumps({"second_look": ["I"]}))
    rows = lanes(tmp_path,
                 hyp("R", verdict={"verdict": "invalid", "reason": "skeptic says no"}),
                 hyp("W", verdict={"verdict": "valid", "reason": "y"}, poc={"status": "confirmed"}),
                 hyp("I", severity="low", verdict={"verdict": "valid", "reason": "z"}))
    assert rows["R"]["lane"] == "recheck" and "likely valid (0.80)" in rows["R"]["reasons"][0]
    assert rows["W"]["lane"] == "recheck" and "unlikely valid" in rows["W"]["reasons"][0]
    assert rows["I"]["lane"] == "recheck"


def test_high_with_one_review_and_disputed_severity_are_rechecked(tmp_path):
    rows = lanes(tmp_path,
                 hyp("H", severity="high", verdict={"verdict": "valid", "reason": "one look"}, poc={"status": "confirmed"}),
                 hyp("H2", severity="high", poc={"status": "confirmed"},
                     verdict={"verdict": "valid", "reason": "a [second review: valid: b]"}),
                 hyp("D", verdict={"verdict": "valid", "severity": "low", "reason": "minor"}))
    assert any("single skeptic review" in r for r in rows["H"]["reasons"])
    assert rows["H2"]["lane"] == "submit"
    assert rows["D"]["lane"] == "recheck" and "severity disputed" in rows["D"]["reasons"][0]


def test_reviewer_request_queues_once_and_a_round_clears_it(tmp_path):
    lead = hyp("L", severity="low", verdict={"verdict": "valid", "reason": "x"})
    recheck.request(tmp_path, "L", "looks exploitable via the router")
    rows = recheck.classify(tmp_path, [lead])
    assert rows[0]["lane"] == "recheck" and "looks exploitable" in rows[0]["reasons"][0]
    assert [r["id"] for r in recheck.queue(rows)] == ["L"]
    recheck.finish_round(tmp_path, ["L"])
    rows = recheck.classify(tmp_path, [lead])
    assert rows[0]["lane"] == "lead" and recheck.queue(rows) == []


def test_rechecked_finding_keeps_its_reason_but_is_not_requeued(tmp_path):
    unproven = hyp("U", verdict={"verdict": "needs-poc", "reason": "maybe"})
    recheck.finish_round(tmp_path, ["U"])
    rows = recheck.classify(tmp_path, [unproven])
    assert rows[0]["lane"] == "recheck" and rows[0]["rechecked"]
    assert recheck.queue(rows) == []
    assert "rechecked, still unresolved" in recheck.render(rows)


def test_report_shows_lanes(tmp_path):
    from scsi.audit.hypotheses import render_report

    h = hyp("U", verdict={"verdict": "needs-poc", "reason": "maybe"})
    rows = recheck.classify(tmp_path, [h])
    text = render_report("demo", [h], summary=recheck.render(rows).split("\n"), lanes={r["id"]: r for r in rows})
    assert "## Review lanes" in text and "- **Lane:** recheck (not proven yet: no passing PoC)" in text
