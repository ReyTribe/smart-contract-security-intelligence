"""
PAT-004A detector against Foundry ground truth.

Each variant below is compiled, attacked with a real exploit attempt in
Foundry, and scanned. The detector must flag exactly the variants the
exploit attempt shows to be directly initializable (within the pattern's
UUPS scope).
"""

import json
import subprocess

import pytest

from src.analysis.patterns.pat_004a_initialization import PAT004AInitializationPattern
from src.compilation.foundry_build import build_project
from src.compilation.project_index import ProjectIndex
from tests.conftest import copy_fixture


pytestmark = pytest.mark.forge

VARIANTS = """// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

import {Initializable} from "../lib/openzeppelin-contracts/contracts/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "../lib/openzeppelin-contracts/contracts/proxy/utils/UUPSUpgradeable.sol";

abstract contract Auth is Initializable, UUPSUpgradeable {
    address public owner;
    function _authorizeUpgrade(address) internal view override { require(msg.sender == owner); }
}

contract ConstructorModifierLock is Auth {
    constructor() initializer {}
    function initialize(address o) external initializer { owner = o; }
}

contract ConditionalLock is Auth {
    constructor(bool lock) { if (lock) _disableInitializers(); }
    function initialize(address o) external initializer { owner = o; }
}

contract ReinitializerOnly is Auth {
    function initializeV2(address o) external reinitializer(2) { owner = o; }
}

contract InternalInitializerOnly is Auth {
    function _init(address o) internal initializer { owner = o; }
}

abstract contract InitializerInBase is Auth {
    function initialize(address o) external initializer { owner = o; }
}

contract InheritsBaseInitializer is InitializerInBase {}

contract NotUups is Initializable {
    address public owner;
    function initialize(address o) external initializer { owner = o; }
}

contract DeepHelperLock is Auth {
    constructor() { _a(); }
    function _a() internal { _b(); }
    function _b() internal { _disableInitializers(); }
    function initialize(address o) external initializer { owner = o; }
}
"""

GROUND_TRUTH_TEST = """// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import "../src/Variants.sol";

contract VariantsExploitTest is Test {
    address attacker = address(0xBEEF);

    function test_ConstructorModifierLock() public { ConstructorModifierLock c = new ConstructorModifierLock(); vm.prank(attacker); c.initialize(attacker); }
    function test_ConditionalLock() public { ConditionalLock c = new ConditionalLock(false); vm.prank(attacker); c.initialize(attacker); }
    function test_ReinitializerOnly() public { ReinitializerOnly c = new ReinitializerOnly(); vm.prank(attacker); c.initializeV2(attacker); }
    function test_InheritsBaseInitializer() public { InheritsBaseInitializer c = new InheritsBaseInitializer(); vm.prank(attacker); c.initialize(attacker); }
    function test_NotUups() public { NotUups c = new NotUups(); vm.prank(attacker); c.initialize(attacker); }
    function test_DeepHelperLock() public { DeepHelperLock c = new DeepHelperLock(); vm.prank(attacker); c.initialize(attacker); }
}
"""

# Exploitable means an arbitrary account initialized the implementation.
# InternalInitializerOnly has no external entry point, so it has no
# exploit test and is not exploitable this way.
EXPECTED = {
    "ConstructorModifierLock": {"exploitable": False, "flagged": False},
    "ConditionalLock": {"exploitable": True, "flagged": True},
    "ReinitializerOnly": {"exploitable": True, "flagged": True},
    "InternalInitializerOnly": {"exploitable": False, "flagged": False},
    "InheritsBaseInitializer": {"exploitable": True, "flagged": True},
    # Exploitable, but outside the pattern's UUPS scope.
    "NotUups": {"exploitable": True, "flagged": False},
    "DeepHelperLock": {"exploitable": False, "flagged": False},
}


@pytest.fixture(scope="module")
def variants(tmp_path_factory):
    root = tmp_path_factory.mktemp("variants")
    project = copy_fixture(root / "project")
    (project / "src" / "Variants.sol").write_text(VARIANTS)
    (project / "test" / "Variants.t.sol").write_text(GROUND_TRUTH_TEST)

    build = build_project(project, root / "build")
    index = ProjectIndex.from_build_info(build.build_info_files)

    completed = subprocess.run(
        [
            "forge", "test", "--match-contract", "^VariantsExploitTest$", "--json",
            "--out", str(root / "build" / "out"), "--cache-path", str(root / "build" / "cache"),
        ],
        cwd=project,
        capture_output=True,
        text=True,
    )
    report = json.loads(completed.stdout)
    exploited = {
        name.removeprefix("test_").removesuffix("()"): result["status"] == "Success"
        for suite in report.values()
        for name, result in suite["test_results"].items()
    }
    return index, exploited


def detection(index, name):
    return PAT004AInitializationPattern().detect(index.contract(name), index)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_ground_truth_matches_expectation(variants, name):
    _, exploited = variants
    assert exploited.get(name, False) == EXPECTED[name]["exploitable"]


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_detector_matches_expectation(variants, name):
    index, _ = variants
    assert detection(index, name).candidate == EXPECTED[name]["flagged"]


def test_conditional_lock_has_lower_confidence(variants):
    index, _ = variants
    result = detection(index, "ConditionalLock")
    assert result.confidence == 0.5
    assert any("(conditional)" in str(item["value"]) for item in result.evidence)


def test_deep_helper_lock_path_is_reported(variants):
    index, _ = variants
    paths = detection(index, "DeepHelperLock").signals["lock_paths"]
    assert paths and paths[0]["path"] == "constructor -> _a -> _b -> _disableInitializers"


def test_evidence_points_at_source_lines(variants):
    index, _ = variants
    result = detection(index, "ReinitializerOnly")
    initializer = next(item for item in result.evidence if item["signal"] == "Initializer function")
    assert initializer["source_path"] == "src/Variants.sol"
    line = VARIANTS.splitlines()[initializer["line"] - 1]
    assert "initializeV2" in line


def test_abstract_contracts_are_not_applicable(variants):
    index, _ = variants
    pattern = PAT004AInitializationPattern()
    assert not pattern.applies_to(index.contract("InitializerInBase"))
    assert not pattern.applies_to(index.contract("Auth"))
