import json
import subprocess

from scsi.audit import report
from scsi.audit.hypotheses import Hypothesis


def _h(id, severity, tier, title="t"):
    """A hypothesis whose tier comes from real verdict/PoC data, as in an audit."""
    verdict = {"verdict": "invalid"} if tier == "rejected" else {"verdict": "valid"}
    poc = {"status": "confirmed"} if tier == "confirmed" else None
    return Hypothesis(id=id, family="f", variant="novel", title=title, severity=severity, confidence="high",
                      locations=["src/A.sol:1"], description="d", attack_path=["a"], preconditions=[], impact="i",
                      poc_plan="p", related_findings=[], verdict=verdict, poc=poc)


def test_executive_summary_counts_reported_findings():
    findings = [_h("A", "high", "confirmed", "Theft"), _h("B", "medium", "likely", "Mispricing"),
                _h("C", "low", "informational"), _h("D", "medium", "rejected")]
    assert [h.tier for h in findings] == ["confirmed", "likely", "informational", "rejected"]
    text = "\n".join(report.executive_summary(findings))
    assert "2 findings at Medium or above (1 confirmed by an executable proof of concept, 1 likely)" in text
    assert "4 hypotheses raised" in text and "1 rejected" in text
    assert "- [H-01] Theft (`src/A.sol:1`; PoC confirmed)" in text and "- [M-01] Mispricing" in text
    clean = "\n".join(report.executive_summary([_h("C", "low", "informational")]))
    assert "No finding at Medium or above survived review" in clean and "1 hypothesis raised" in clean


def test_own_git_commit_ignores_enclosing_repositories(tmp_path, monkeypatch):
    def git(cwd, *args):
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True,
                       capture_output=True)

    outer = tmp_path / "home"
    project = outer / ".scsi" / "targets" / "up-x" / "src" / "proj"
    project.mkdir(parents=True)
    git(outer, "init", "-q")
    (outer / "f").write_text("x")
    git(outer, "add", ".")
    git(outer, "commit", "-qm", "home")
    monkeypatch.setattr(report.Path, "home", classmethod(lambda cls: outer))
    assert report._own_git_commit(project) is None           # the home repo is not the project's
    git(project, "init", "-q")
    (project / "A.sol").write_text("contract A {}")
    git(project, "add", ".")
    git(project, "commit", "-qm", "own")
    assert report._own_git_commit(project)                   # its own checkout counts


def test_limitations_only_count_mapped_entry_points(tmp_path):
    audit = tmp_path / "proj" / ".scsi-audit"
    (audit / "map").mkdir(parents=True)
    (audit / "coverage").mkdir()
    (audit / "audit-map.json").write_text(json.dumps({"contracts": [
        {"name": "A", "path": "src/A.sol", "kind": "contract", "abstract": False, "entry_points": ["f", "g"]},
        {"name": "Faucet", "path": "src/Faucet.sol", "kind": "contract", "abstract": False, "entry_points": ["drip"]}]}))
    (audit / "map" / "a.json").write_text(json.dumps([{"function": "src/A.sol:f"}, {"function": "src/A.sol:g"}]))
    (audit / "coverage" / "x.json").write_text(json.dumps(["src/A.sol:f"]))
    lines = "\n".join(report.limitations_section(audit, [], {"compiled": True}))
    assert "1 of 2 in-scope entry points" in lines and "src/A.sol:g" in lines and "Faucet" not in lines


def test_limitations_name_partially_fuzzed_invariants(tmp_path):
    audit = tmp_path / "proj" / ".scsi-audit"
    (audit / "fuzz").mkdir(parents=True)
    (audit / "invariants.json").write_text(json.dumps([
        {"id": "INV-01", "statement": "s", "kind": "liveness", "functions": [], "testable": True},
        {"id": "INV-02", "statement": "s", "kind": "solvency", "functions": [], "testable": True}]))
    (audit / "fuzz" / "results.json").write_text(json.dumps([
        {"invariant": "INV-01", "status": "partial", "test": "t", "runs": 256, "notes": "full liquidation not tried"},
        {"invariant": "INV-02", "status": "holds", "test": "t", "runs": 256, "notes": ""}]))
    lines = "\n".join(report.limitations_section(audit, [], {"compiled": True}))
    assert "fuzzed only in part" in lines and "INV-01" in lines and "INV-02" not in lines
    assert "no recorded fuzzing result" not in lines


def test_poc_or_fuzz_results_count_as_compiled_when_recon_could_not_build(tmp_path):
    executed = {"compiled": False, "executed": True}
    assert report._build_note(executed).startswith("compiled in the PoC workspace")
    assert "did not compile" not in "\n".join(report.limitations_section(tmp_path, [], executed))
    assert "did not compile" in "\n".join(report.limitations_section(tmp_path, [], {"compiled": False}))


def test_claims_section_renders_the_client_claim_table(tmp_path):
    import json
    from scsi.audit.report import claims_section

    assert claims_section(tmp_path) == []
    (tmp_path / "claims.json").write_text(json.dumps([
        {"claim": "Phone alone pays at most $100/day to unsaved addresses", "source": "README.md:12",
         "result": "broken", "evidence": ["FZ-H1"], "note": "a pocket wallet lifts it"},
        {"claim": "7-day upgrade | delay", "source": "docs", "result": "partly"},
        {"claim": "", "result": "holds"},
    ]))
    lines = claims_section(tmp_path)
    text = "\n".join(lines)
    assert lines[0] == "## Client claim check"
    assert "| Phone alone pays at most $100/day to unsaved addresses | README.md:12 | Does not hold. a pocket wallet lifts it | FZ-H1 |" in text
    assert "7-day upgrade \\| delay" in text and "| Partly | - |" in text
    assert text.count("\n| ") == 3  # header + two claims, the empty one dropped
