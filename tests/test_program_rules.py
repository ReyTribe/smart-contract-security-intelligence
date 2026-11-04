import json
import subprocess

from scsi.audit import program_rules, release
from scsi.audit.hypotheses import build_report

RULES = {
    "program": "Demo", "sources": {"KI": "https://example.org/KNOWN_ISSUES.md"},
    "positions": ["outsider", "member", "relay"],
    "caps": [{"positions": ["member", "relay"], "max": "medium", "unless": ["slashing"], "source": "KI"}],
    "poc": {"required_for": ["critical", "high"], "tagged_release": True, "source": "KI", "text": "PoC on a tag"},
    "known_issues": [{"id": "KI-01", "class": "Relay aborts DKG", "source": "KI"}],
}


def _hyp(hid, severity, position, impact, known="none"):
    return {"id": hid, "family": "dos-griefing", "variant": "DOS-01", "title": hid, "severity": severity,
            "confidence": "high", "locations": [f"p2p/{hid}.go:10"], "description": "d", "attack_path": ["a"],
            "preconditions": ["p"], "impact": "i", "poc_plan": "", "related_findings": [],
            "attacker_position": position, "impact_class": impact, "entry_path": "libp2p stream handler",
            "closest_known_issue": known, "differs_because": "different handler"}


def test_rules_must_cite_their_sources():
    assert program_rules.validate(RULES) == []
    bad = json.loads(json.dumps(RULES))
    bad["known_issues"][0]["source"] = "blog"
    bad["caps"][0]["positions"] = ["insider"]
    errors = program_rules.validate(bad)
    assert any("source 'blog'" in e for e in errors) and any("unknown position 'insider'" in e for e in errors)


def test_caps_and_poc_rule_apply_in_code(tmp_path):
    (tmp_path / "hypotheses").mkdir()
    (tmp_path / "program-rules.json").write_text(json.dumps(RULES))
    (tmp_path / "hypotheses" / "h.json").write_text(json.dumps([
        _hyp("MEM", "high", "member", "resource-exhaustion"),     # insider liveness: capped at medium
        _hyp("SLASH", "high", "member", "slashing"),              # exempt from the cap, but unproven
        _hyp("OUT", "high", "outsider", "liveness"),               # proven on a tag: stays high
    ]))
    (tmp_path / "verdicts").mkdir()
    (tmp_path / "verdicts" / "b.json").write_text(json.dumps(
        [{"id": h, "verdict": "valid", "severity": "high", "reason": "r"} for h in ("MEM", "SLASH", "OUT")]))
    (tmp_path / "pocs").mkdir()
    (tmp_path / "pocs" / "OUT.json").write_text(json.dumps({"id": "OUT", "status": "confirmed"}))
    report, errors, merged = build_report(tmp_path, "demo")
    final = {h.id: h.final_severity for h in merged}
    assert final == {"MEM": "medium", "SLASH": "medium", "OUT": "high"} and errors == []
    assert "member position is capped at medium" in report and "unproven" in report
    assert "Closest known issue:** none: different handler" in report


def test_hypotheses_without_position_are_rejected_when_rules_apply(tmp_path):
    (tmp_path / "hypotheses").mkdir()
    (tmp_path / "program-rules.json").write_text(json.dumps(RULES))
    item = _hyp("X", "high", "insider", "liveness", known="KI-99")
    del item["entry_path"]
    (tmp_path / "hypotheses" / "h.json").write_text(json.dumps([item]))
    _, errors, merged = build_report(tmp_path, "demo")
    assert merged == [] and any("missing entry_path" in e for e in errors)
    assert any("attacker_position must be one of" in e for e in errors)
    assert any("closest_known_issue must be" in e for e in errors)


def test_release_check_flags_untagged_commits_and_upstream_only_docs(tmp_path):
    def git(*args):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True)
    git("init", "-q")
    (tmp_path / "a.go").write_text("package a\n")
    git("add", ".")
    git("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "one")
    git("tag", "v1.0.0")
    result = release.check(tmp_path, "https://github.com/acme/node", fetch=lambda url: 200 if url.endswith("HEAD/KNOWN_ISSUES.md") else 404)
    assert result["tag"] == "v1.0.0" and result["upstream_only_docs"] == ["KNOWN_ISSUES.md"]
    (tmp_path / "b.go").write_text("package a\n")
    git("add", ".")
    git("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "two")
    result = release.check(tmp_path, "https://github.com/acme/node", fetch=lambda url: 404)
    assert result["tag"] is None and result["nearest_tag"] == "v1.0.0" and "not a tagged release" in result["notes"][0]


def test_shipped_program_files_are_valid():
    for path in program_rules.PROGRAMS_DIR.glob("*.json"):
        assert program_rules.validate(json.loads(path.read_text())) == [], path.name
