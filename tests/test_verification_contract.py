"""
Verification must fail closed.

Only a single, successful run of the exploit test bound to the flagged
contract may produce CONFIRMED. Missing tools, compile errors, malformed
output, zero tests and unrelated passing tests must never confirm.
"""

import json
import subprocess

import pytest

from src.analysis.finding import CONFIRMED, REJECTED, UNVERIFIED
from src.analysis.finding_builder import build_final_finding
from src.analysis.models import DetectionResult
from src.verification.foundry_runner import (
    interpret_forge_json,
    not_run,
    run_specification,
)
from src.verification.models import VerificationOutcome
from src.verification.specifications import (
    VerificationSpecification,
    find_specification,
)
from tests.conftest import copy_fixture


SPEC = find_specification(
    "PAT-004A",
    "src/VulnerableUUPSImplementation.sol",
    "VulnerableUUPSImplementation",
)
SUITE = "test/InitializationSecurity.t.sol:InitializationSecurityTest"
TEST = "test_VulnerableImplementation_CanBeInitializedByAttacker()"


def candidate() -> DetectionResult:
    return DetectionResult(
        pattern_id="PAT-004A",
        pattern_name="Unprotected implementation initialization",
        candidate=True,
        severity="L",
        confidence=0.9,
        explanation="static candidate",
    )


def report(*tests, suite=SUITE, status="Success", reason=None) -> str:
    return json.dumps(
        {suite: {"test_results": {t: {"status": status, "reason": reason} for t in tests}}}
    )


def final_status(result) -> str:
    return build_final_finding(candidate(), result).status


# --- interpretation of forge output (no forge needed) ---------------------


def test_single_designated_success_is_proven():
    result = interpret_forge_json(report(TEST), 0, "", SPEC)
    assert result.outcome is VerificationOutcome.PROVEN
    assert final_status(result) == CONFIRMED


@pytest.mark.parametrize(
    "stdout, returncode",
    [
        ("garbage", 0),
        ("No tests found in project! Forge looks for functions that start with `test`", 0),
        ("Compiler run failed", 1),
        ("", 0),
        ("[]", 0),
        ("{}", 0),
        (json.dumps({SUITE: {"test_results": {}}}), 0),
        (json.dumps({SUITE: {"no_results": True}}), 0),
    ],
)
def test_uninterpretable_output_is_error(stdout, returncode):
    result = interpret_forge_json(stdout, returncode, "", SPEC)
    assert result.outcome is VerificationOutcome.ERROR
    assert final_status(result) == UNVERIFIED


def test_unrelated_passing_test_is_error():
    result = interpret_forge_json(
        report("test_SafeImplementation_CannotBeInitializedByAttacker()"), 0, "", SPEC
    )
    assert result.outcome is VerificationOutcome.ERROR
    assert final_status(result) == UNVERIFIED


def test_designated_name_in_another_suite_is_error():
    result = interpret_forge_json(report(TEST, suite="test/Other.t.sol:Other"), 0, "", SPEC)
    assert result.outcome is VerificationOutcome.ERROR


def test_extra_tests_alongside_designated_test_is_error():
    result = interpret_forge_json(report(TEST, "test_other()"), 0, "", SPEC)
    assert result.outcome is VerificationOutcome.ERROR
    assert result.tests_run == 2


def test_name_prefix_collision_is_not_accepted():
    result = interpret_forge_json(report(TEST.replace("(", "Extended(")), 0, "", SPEC)
    assert result.outcome is VerificationOutcome.ERROR


def test_success_with_nonzero_exit_is_error():
    result = interpret_forge_json(report(TEST), 1, "", SPEC)
    assert result.outcome is VerificationOutcome.ERROR


def test_protective_revert_is_disproven():
    result = interpret_forge_json(
        report(TEST, status="Failure", reason="InvalidInitialization()"), 1, "", SPEC
    )
    assert result.outcome is VerificationOutcome.DISPROVEN
    finding = build_final_finding(candidate(), result)
    assert finding.status == REJECTED
    assert finding.severity is None


def test_other_failure_is_inconclusive_and_keeps_static_signal():
    result = interpret_forge_json(
        report(TEST, status="Failure", reason="assertion failed"), 1, "", SPEC
    )
    assert result.outcome is VerificationOutcome.INCONCLUSIVE
    finding = build_final_finding(candidate(), result)
    assert finding.status == UNVERIFIED
    assert finding.severity == "L"
    assert finding.confidence == 0.9


def test_skipped_test_is_not_proven():
    result = interpret_forge_json(report(TEST, status="Skipped"), 0, "", SPEC)
    assert result.outcome is VerificationOutcome.INCONCLUSIVE
    assert final_status(result) == UNVERIFIED


def test_contract_without_bound_specification_is_not_run():
    assert find_specification("PAT-004A", "src/HelperLock.sol", "HelperLockSafe") is None
    result = not_run("PAT-004A", "no test bound")
    assert result.outcome is VerificationOutcome.NOT_RUN
    assert final_status(result) == UNVERIFIED


def test_missing_forge_is_error(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    result = run_specification(str(tmp_path), SPEC)
    assert result.outcome is VerificationOutcome.ERROR
    assert "not found" in result.reason
    assert final_status(result) == UNVERIFIED


def test_timeout_is_error(tmp_path, monkeypatch):
    def fake_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="forge", timeout=1)

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = run_specification(str(tmp_path), SPEC, timeout=1)
    assert result.outcome is VerificationOutcome.ERROR


# --- real forge runs on copies of the fixture -----------------------------


@pytest.mark.forge
def test_real_exploit_test_is_proven(built_fixture):
    result = run_specification(str(built_fixture), SPEC)
    assert result.outcome is VerificationOutcome.PROVEN, result.reason
    assert result.tests_run == 1


@pytest.mark.forge
def test_missing_test_file_is_error(tmp_path):
    project = copy_fixture(tmp_path / "fixture")
    (project / "test" / "InitializationSecurity.t.sol").unlink()
    result = run_specification(str(project), SPEC)
    assert result.outcome is VerificationOutcome.ERROR, result.reason


@pytest.mark.forge
def test_compile_error_is_error(tmp_path):
    project = copy_fixture(tmp_path / "fixture")
    (project / "src" / "Broken.sol").write_text("contract Broken { function f( }\n")
    result = run_specification(str(project), SPEC)
    assert result.outcome is VerificationOutcome.ERROR, result.reason


@pytest.mark.forge
def test_real_protective_revert_is_disproven(tmp_path):
    project = copy_fixture(tmp_path / "fixture")
    (project / "test" / "ExploitSafe.t.sol").write_text(
        """// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;
import {Test} from "forge-std/Test.sol";
import {SafeUUPSImplementation} from "../src/SafeUUPSImplementation.sol";
contract ExploitSafeTest is Test {
    function test_exploit() public {
        SafeUUPSImplementation implementation = new SafeUUPSImplementation();
        vm.prank(address(0xBEEF));
        implementation.initialize(address(0xBEEF));
    }
}
"""
    )
    spec = VerificationSpecification(
        pattern_id="PAT-004A",
        target_source="src/SafeUUPSImplementation.sol",
        target_contract="SafeUUPSImplementation",
        test_path="test/ExploitSafe.t.sol",
        test_contract="ExploitSafeTest",
        test_name="test_exploit",
        claim="attacker can initialize the implementation",
        protective_reverts=("InvalidInitialization()",),
    )
    result = run_specification(str(project), spec)
    assert result.outcome is VerificationOutcome.DISPROVEN, result.reason
