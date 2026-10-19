import json
import subprocess

from scsi.audit import static


ADERYN = {"high_issues": {"issues": [{"detector_name": "arbitrary-transfer-from", "title": "Arbitrary from",
                                      "instances": [{"contract_path": "src/Vault.sol", "line_no": 12},
                                                    {"contract_path": "src/mocks/Mock.sol", "line_no": 3}]}]},
          "low_issues": {"issues": [{"detector_name": "push-zero-opcode", "title": "PUSH0",
                                     "instances": [{"contract_path": "src/Vault.sol", "line_no": 1}]}]}}
SLITHER = {"success": True, "results": {"detectors": [
    {"check": "reentrancy-no-eth", "impact": "Medium", "description": "Reentrancy in Vault.withdraw()\n details",
     "elements": [{"source_mapping": {"filename_relative": "src/Vault.sol", "lines": [40, 41]}}]},
    {"check": "divide-before-multiply", "impact": "Medium", "description": "lib math",
     "elements": [{"source_mapping": {"filename_relative": "lib/oz/Math.sol", "lines": [5]}}]}]}}


def _fake_tools(monkeypatch):
    monkeypatch.setattr(static, "_tool", lambda name: f"/bin/{name}")

    def run(command, cwd=None, **kwargs):
        if command[0].endswith("aderyn"):
            out = command[command.index("-o") + 1]
            open(out, "w").write(json.dumps(ADERYN))
        else:
            out = command[command.index("--json") + 1]
            open(out, "w").write(json.dumps(SLITHER))
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(static.subprocess, "run", run)


def test_signals_are_scoped_mapped_and_rendered(tmp_path, monkeypatch):
    _fake_tools(monkeypatch)
    (tmp_path / "workspace").mkdir()
    signals, notes = static.analyze(tmp_path, ("src/",))

    assert notes == ["aderyn: 2 in-scope signals", "slither: 1 in-scope signals"]
    by_detector = {s.detector: s for s in signals}
    assert by_detector["arbitrary-transfer-from"].family == "external-calls"      # mapped
    assert by_detector["reentrancy-no-eth"].location == "src/Vault.sol:40"
    assert "divide-before-multiply" not in by_detector                         # lib/ is out of scope
    assert all("mocks" not in s.location for s in signals)

    text = static.render(signals, notes)
    assert "## external-calls" in text and "## general" in text and "LEADS, not findings" in text
    assert [s.detector for s in static.load(tmp_path)] == [s.detector for s in signals]


def test_missing_tools_are_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(static, "_tool", lambda name: None)
    (tmp_path / "workspace").mkdir()
    signals, notes = static.analyze(tmp_path)
    assert signals == [] and notes == ["aderyn not installed: skipped", "slither not installed: skipped"]
