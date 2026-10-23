import pytest
import json
import subprocess
from pathlib import Path

from scsi.audit import verify
from scsi.audit.hypotheses import build_report


HALMOS = {"test_results": {"test/scsi/symbolic/Math.t.sol:MathCheck": [
    {"name": "check_INV_05_mulDivRoundsDown(uint256,uint256)", "exitcode": 0},
    {"name": "check_liquidityNeverNegative(uint256)", "exitcode": 1, "models": [{"x": "0x01"}]}]}}
ECHIDNA_OUT = """Analyzing contract: CovenantEchidna
echidna_inv01_solvency: passing
echidna_inv09_proRata: failed!💥
  Call sequence:
    redeem(1)
Unique instructions: 1234
"""


def _workspace(tmp_path):
    ws = tmp_path / "workspace"
    (ws / "test/scsi/symbolic").mkdir(parents=True)
    (ws / "test/scsi/echidna").mkdir(parents=True)
    (ws / "test/scsi/symbolic/Math.t.sol").write_text("contract MathCheck {}")
    (ws / "test/scsi/echidna/Props.sol").write_text("contract CovenantEchidna { function echidna_x() public {} }")
    return tmp_path


@pytest.fixture(autouse=True)
def _no_sandbox(monkeypatch):
    """These tests fake subprocess.run and inspect the tool command; scsi.sandbox has its own tests."""
    monkeypatch.setenv("SCSI_SANDBOX", "off")


def test_halmos_and_echidna_results_are_normalised(tmp_path, monkeypatch):
    audit = _workspace(tmp_path)
    monkeypatch.setattr(verify, "_tool", lambda name: f"/bin/{name}")
    calls = []

    def run(command, cwd=None, env=None, **kwargs):
        calls.append(command)
        if command[0].endswith("halmos"):
            open(command[command.index("--json-output") + 1], "w").write(json.dumps(HALMOS))
            return subprocess.CompletedProcess(command, 1, "", "")
        return subprocess.CompletedProcess(command, 1, ECHIDNA_OUT, "")

    monkeypatch.setattr(verify.subprocess, "run", run)
    results, notes = verify.analyze(audit)
    assert notes == ["halmos: 2 properties", "echidna: 2 properties"]
    assert "^(MathCheck)$" in calls[0] and "property" in calls[1]
    status = {(r.tool, r.status, r.invariant) for r in results}
    assert status == {("halmos", "proved", "INV-05"), ("halmos", "counterexample", None),
                      ("echidna", "holds", "INV-01"), ("echidna", "broken", "INV-09")}
    assert verify.by_invariant(audit) == {"INV-05": ["halmos proved"], "INV-01": ["echidna holds"],
                                          "INV-09": ["echidna broken"]}

    (audit / "invariants.json").write_text(json.dumps([
        {"id": "INV-01", "statement": "solvent", "kind": "solvency", "functions": [], "testable": True},
        {"id": "INV-02", "statement": "other", "kind": "other", "functions": [], "testable": True}]))
    (audit / "hypotheses").mkdir()
    (audit / "hypotheses" / "x.json").write_text("[]")
    report, _, _ = build_report(audit, "demo")
    assert "| INV-01 | solvent | not run | echidna holds |" in report
    assert "| INV-02 | other | not run | - |" in report


def test_missing_tools_and_tests_are_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(verify, "_tool", lambda name: None)
    (tmp_path / "workspace").mkdir()
    _, notes = verify.analyze(tmp_path)
    assert notes == ["halmos not installed: skipped", "echidna not installed: skipped"]
    monkeypatch.setattr(verify, "_tool", lambda name: f"/bin/{name}")
    _, notes = verify.analyze(tmp_path)
    assert notes == ["halmos: no tests in test/scsi/symbolic", "echidna: no property contracts in test/scsi/echidna"]


import pytest

COUNTER = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Counter {
    uint256 public total;
    function add(uint256 x) external { if (x < 1000) total += x; }
    function drain() external { if (total > 5000) total = 0; }
}
"""
PROPS = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import {Counter} from "../../../src/Counter.sol";
contract CounterProps {
    Counter c = new Counter();
    uint256 added;
    function add(uint256 x) external { x = x % 2000; uint256 before = c.total(); c.add(x); added += c.total() - before; }
    function drain() external { c.drain(); }
    function echidna_inv01_total_matches_added() public view returns (bool) { return c.total() == added; }
    function echidna_inv02_total_bounded() public view returns (bool) { return c.total() <= type(uint128).max; }
}
"""


@pytest.mark.forge
@pytest.mark.skipif(verify._tool("echidna") is None, reason="echidna not installed")
def test_real_echidna_finds_the_broken_property(tmp_path):
    ws = tmp_path / "workspace"
    (ws / "src").mkdir(parents=True)
    (ws / "test/scsi/echidna").mkdir(parents=True)
    (ws / "foundry.toml").write_text('[profile.default]\nsrc = "src"\nout = "out"\n')
    (ws / "src/Counter.sol").write_text(COUNTER)
    (ws / "test/scsi/echidna/CounterProps.sol").write_text(PROPS)
    results, _ = verify.analyze(tmp_path, ("echidna",), test_limit=20000)
    assert {(r.invariant, r.status) for r in results} == {("INV-01", "broken"), ("INV-02", "holds")}


SYMBOLIC = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract MathCheck {
    function check_INV_01_sumNeverWraps(uint128 a, uint128 b) public pure {
        uint256 s = uint256(a) + b;
        assert(s >= a && s >= b);
    }
    function check_INV_02_capHolds(uint256 x) public pure {
        uint256 capped = x > 1000 ? 1000 : x + 1;
        assert(capped <= 1000);
    }
}
"""


@pytest.mark.forge
@pytest.mark.skipif(verify._tool("halmos") is None, reason="halmos not installed")
def test_real_halmos_proves_and_finds_counterexamples(tmp_path):
    ws = tmp_path / "workspace"
    (ws / "src").mkdir(parents=True)
    (ws / "test/scsi/symbolic").mkdir(parents=True)
    (ws / "foundry.toml").write_text('[profile.default]\nsrc = "src"\nout = "out"\n')
    (ws / "src/Empty.sol").write_text("// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\ncontract Empty {}\n")
    (ws / "test/scsi/symbolic/MathCheck.t.sol").write_text(SYMBOLIC)
    results, _ = verify.analyze(tmp_path, ("halmos",), timeout=600)
    assert {(r.invariant, r.status) for r in results} == {("INV-01", "proved"), ("INV-02", "counterexample")}


def test_relative_audit_dir_is_resolved(tmp_path, monkeypatch):
    audit = _workspace(tmp_path)
    monkeypatch.setattr(verify, "_tool", lambda name: f"/bin/{name}")
    seen = []

    def run(command, cwd=None, env=None, **kwargs):
        seen.append(command[command.index("--root") + 1])
        open(command[command.index("--json-output") + 1], "w").write(json.dumps(HALMOS))
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(verify.subprocess, "run", run)
    monkeypatch.chdir(tmp_path.parent)
    results, _ = verify.analyze(Path(tmp_path.name), ("halmos",))
    assert Path(seen[0]).is_absolute() and len(results) == 2
    (tmp_path / "formal" / "results.json").write_text(json.dumps(
        [{"tool": "echidna", "property": "p", "status": "holds", "invariant": "INV-03"}]
        + json.loads((tmp_path / "formal" / "results.json").read_text())))
    verify.analyze(Path(tmp_path.name), ("halmos",))
    assert {i["tool"] for i in verify.load(tmp_path)} == {"echidna", "halmos"}  # a halmos-only run keeps echidna


def test_helper_contracts_without_properties_are_skipped():
    text = "contract EUser { function act() public {} }\ncontract Props { function echidna_x() public returns (bool) {} }\n"
    assert verify._property_contracts(text) == ["Props"]
