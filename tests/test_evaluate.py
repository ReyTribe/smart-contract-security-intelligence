from scsi.audit.evaluate import score
from scsi.audit.hypotheses import Hypothesis


def _h(hid, tier_verdict=None):
    h = Hypothesis(id=hid, family="f", variant="novel", title=hid, severity="medium", confidence="high",
                   locations=["src/A.sol:1"], description="d", attack_path=["a"], preconditions=[], impact="i",
                   poc_plan="", related_findings=[])
    h.verdict = tier_verdict
    return h


def test_known_issues_are_scored_separately():
    gt = [{"id": "M-01", "severity": "medium", "title": "a", "known_issue": "pre-scan"},
          {"id": "M-02", "severity": "medium", "title": "b"}]
    reported = _h("X-H1", {"verdict": "valid", "severity": "medium"})
    rejected = _h("X-H2", {"verdict": "invalid", "severity": "low"})
    result = score(gt, [reported, rejected], {"M-01": "X-H1", "M-02": "X-H2"})
    assert result["recall_any_tier"] == 1.0 and result["recall_reported"] == 0.5
    assert result["eligible_ground_truth"] == 1
    assert result["recall_any_tier_eligible"] == 1.0 and result["recall_reported_eligible"] == 0.0
