"""
End-to-end regression for PAT-004A on the Foundry fixture.

Ground truth comes from the fixture's own Foundry tests, not from the
scanner. Expectations the scanner does not meet yet are strict xfails, so
fixing them later turns them into failures until the marker is removed.
"""

import json
import sqlite3
import subprocess

import pytest

from src.cli.main import analyze_project
from tests.conftest import copy_fixture, forge_build


pytestmark = pytest.mark.forge

NOT_FLAGGED = None


@pytest.fixture(scope="module")
def scanned(tmp_path_factory):
    """Scan a fresh fixture copy into a module-scoped database."""
    root = tmp_path_factory.mktemp("scan")
    project = copy_fixture(root / "initialization")
    forge_build(project)
    db = root / "scan.db"
    return project, db


def scan(project, db, monkeypatch) -> dict[str, list[str]]:
    monkeypatch.setenv("SCSI_DB_PATH", str(db))
    analyze_project(str(project))
    statuses: dict[str, list[str]] = {}

    with sqlite3.connect(db) as conn:
        for contract, status in conn.execute(
            "SELECT contract_name, status FROM security_findings ORDER BY id"
        ):
            statuses.setdefault(contract, []).append(status)

    return statuses


@pytest.fixture(scope="module")
def first_scan(scanned):
    project, db = scanned
    with pytest.MonkeyPatch.context() as monkeypatch:
        return scan(project, db, monkeypatch)


def status_of(statuses, contract):
    values = statuses.get(contract)
    return values[0] if values else NOT_FLAGGED


def test_probe_ground_truth(built_fixture):
    completed = subprocess.run(
        ["forge", "test", "--match-contract", "GroundTruthTest", "--json"],
        cwd=built_fixture,
        capture_output=True,
        text=True,
    )
    report = json.loads(completed.stdout)
    results = {
        name: result["status"]
        for suite in report.values()
        for name, result in suite["test_results"].items()
    }
    assert results == {
        "test_InheritedLockSafe_reverts()": "Success",
        "test_IndirectVulnerable_initializable()": "Success",
        "test_HelperLockSafe_reverts()": "Success",
    }


def test_vulnerable_fixture_is_confirmed(first_scan):
    assert status_of(first_scan, "VulnerableUUPSImplementation") == "CONFIRMED"


@pytest.mark.parametrize(
    "contract",
    ["SafeUUPSImplementation", "Counter", "InheritedLockSafe", "LockedBase", "MyUpgradeableBase"],
)
def test_safe_contracts_are_not_flagged(first_scan, contract):
    assert status_of(first_scan, contract) is NOT_FLAGGED


def test_helper_locked_contract_is_never_confirmed(first_scan):
    assert status_of(first_scan, "HelperLockSafe") != "CONFIRMED"


@pytest.mark.xfail(strict=True, reason="detector does not follow internal calls from the constructor yet")
def test_helper_locked_contract_is_not_flagged(first_scan):
    assert status_of(first_scan, "HelperLockSafe") is NOT_FLAGGED


@pytest.mark.xfail(strict=True, reason="detector only inspects direct base contracts")
def test_indirect_vulnerable_is_flagged(first_scan):
    assert status_of(first_scan, "IndirectVulnerable") is not NOT_FLAGGED


@pytest.mark.xfail(strict=True, reason="security_findings has no de-duplication yet")
def test_rescan_does_not_duplicate(scanned, first_scan):
    project, db = scanned
    with pytest.MonkeyPatch.context() as monkeypatch:
        second = scan(project, db, monkeypatch)
    assert all(len(values) == 1 for values in second.values()), second
