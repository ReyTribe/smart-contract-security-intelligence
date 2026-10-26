import pytest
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


@pytest.fixture(autouse=True)
def _no_sandbox(monkeypatch):
    """These tests fake subprocess.run and inspect the tool command; scsi.sandbox has its own tests."""
    monkeypatch.setenv("SCSI_SANDBOX", "off")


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


import shutil as _shutil

import pytest


@pytest.mark.skipif(_shutil.which("cargo") is None, reason="cargo not installed")
def test_clippy_signals_for_rust(tmp_path):
    ws = tmp_path / "workspace"
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text('[package]\nname = "vault"\nversion = "0.1.0"\nedition = "2021"\n')
    (ws / "src" / "lib.rs").write_text(
        "pub fn withdraw(balance: u64, amount: u64, list: &[u64]) -> u64 {\n"
        "    let fee = list[0];\n    (balance - amount) / fee\n}\n")
    signals, notes = static.analyze(tmp_path, ("src/",))
    assert notes[0].startswith("clippy: ")
    found = {(s.detector, s.family) for s in signals}
    assert ("arithmetic_side_effects", "arithmetic-precision") in found
    assert ("indexing_slicing", "dos-griefing") in found
    assert all(s.location.startswith("src/lib.rs:") for s in signals)


@pytest.mark.skipif(_shutil.which("go") is None, reason="go not installed")
def test_go_vet_signals(tmp_path):
    ws = tmp_path / "workspace"
    (ws / "keeper").mkdir(parents=True)
    (ws / "go.mod").write_text("module example.com/chain\n\ngo 1.21\n")
    (ws / "keeper" / "k.go").write_text('package keeper\n\nimport "fmt"\n\nfunc Log(n int) {\n\tfmt.Printf("%s", n)\n}\n')
    signals, notes = static.analyze(tmp_path, ("keeper/",))
    assert notes[0].startswith("go: ")
    assert any(s.tool == "go-vet" and s.location == "keeper/k.go:6" for s in signals)


def test_a_tool_that_writes_no_report_is_reported_as_failed(tmp_path, monkeypatch):
    monkeypatch.setattr(static, "_tool", lambda name: f"/bin/{name}")
    monkeypatch.setattr(static.subprocess, "run",
                        lambda command, cwd=None, **kw: subprocess.CompletedProcess(command, 1, "", "Error: Compilation failed"))
    (tmp_path / "workspace").mkdir()
    signals, notes = static.analyze(tmp_path)
    assert signals == []
    assert notes[0].startswith("aderyn FAILED") and "Compilation failed" in notes[0]
    assert notes[1].startswith("slither FAILED")
