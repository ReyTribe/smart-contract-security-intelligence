import json

from scsi.audit import system_map
from scsi.audit.hypotheses import build_report


NOTE = {"function": "src/Vault.sol:deposit", "contract": "Vault", "access": "anyone",
        "purpose": "Mints shares for assets", "reads": ["totalAssets"], "writes": ["balanceOf", "totalSupply"],
        "external_calls": ["asset.transferFrom"], "value_flow": "assets in, shares out",
        "assumptions": ["asset is a standard ERC20"], "invariants": ["INV-01"]}


def _audit(tmp_path):
    (tmp_path / "audit-map.json").write_text(json.dumps({"contracts": [
        {"name": "Vault", "path": "src/Vault.sol", "kind": "contract", "abstract": False, "bases": [],
         "entry_points": ["deposit", "withdraw"]}]}))
    (tmp_path / "map").mkdir()
    (tmp_path / "map" / "vault.json").write_text(json.dumps([NOTE]))
    (tmp_path / "invariants.json").write_text(json.dumps([
        {"id": "INV-01", "statement": "sum of balances == totalSupply", "kind": "accounting",
         "functions": ["src/Vault.sol:deposit"], "testable": True},
        {"id": "INV-02", "statement": "only the owner pauses", "kind": "access", "functions": [], "testable": False}]))
    (tmp_path / "fuzz").mkdir()
    (tmp_path / "fuzz" / "results.json").write_text(json.dumps([
        {"invariant": "INV-01", "status": "holds", "test": "test/scsi/invariants/Vault.t.sol", "runs": 256}]))
    return tmp_path


def test_check_reports_unexplained_entry_points_and_bad_references(tmp_path):
    audit = _audit(tmp_path)
    errors, warnings, unexplained = system_map.check(audit)
    assert errors == [] and warnings == []
    assert unexplained == ["src/Vault.sol:withdraw"]

    (audit / "map" / "bad.json").write_text(json.dumps([{**NOTE, "function": "deposit", "invariants": ["INV-09"]}]))
    errors, warnings, _ = system_map.check(audit)
    assert any("function must look like" in e for e in errors)
    assert any("unknown invariant INV-09" in w for w in warnings)


def test_render_and_report_include_invariants(tmp_path):
    audit = _audit(tmp_path)
    text = system_map.render(audit)
    assert "| INV-01 | accounting | sum of balances == totalSupply | src/Vault.sol:deposit | holds |" in text
    assert "| `deposit` | anyone | Mints shares for assets |" in text

    (audit / "hypotheses").mkdir()
    (audit / "hypotheses" / "x.json").write_text("[]")
    report, _, _ = build_report(audit, "demo")
    assert "## Appendix: invariants" in report
    assert "| INV-01 | sum of balances == totalSupply | holds (256 runs) |" in report
    assert "| INV-02 | only the owner pauses | manual review |" in report


def test_note_shape_slips_are_normalised(tmp_path):
    audit = _audit(tmp_path)
    slip = {**NOTE, "external_calls": "token.transfer", "value_flow": ["in", "out"], "reads": None}
    (audit / "map" / "vault.json").write_text(json.dumps([slip]))
    notes, errors = system_map.load_notes(audit)
    assert errors == []
    assert notes[0]["external_calls"] == ["token.transfer"] and notes[0]["value_flow"] == "in; out"
    assert notes[0]["reads"] == []


def test_render_shows_what_a_function_is_promised(tmp_path):
    audit = _audit(tmp_path)
    promised = {**NOTE, "spec": "ISapient.sol:12 returns the signer's own image hash"}
    (audit / "map" / "vault.json").write_text(json.dumps([promised]))
    assert system_map.check(audit)[0] == []
    assert "- `deposit`: promised ISapient.sol:12 returns the signer's own image hash" in system_map.render(audit)
