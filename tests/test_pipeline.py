import pytest

from src.analysis.patterns import registry
from src.analysis.patterns.pat_004a_initialization import PAT004AInitializationPattern
from src.compilation.foundry_build import BuildError, build_project, existing_build_info
from src.compilation.project_index import ProjectIndex
from src.pipeline.scan import scan_project
from tests.conftest import copy_fixture


def test_registry_rejects_duplicate_ids(monkeypatch):
    duplicated = (PAT004AInitializationPattern(), PAT004AInitializationPattern())
    monkeypatch.setattr(registry, "_PATTERNS", duplicated)
    with pytest.raises(ValueError, match="Duplicate pattern id"):
        registry.get_security_patterns()


def test_registry_lookup():
    assert registry.get_pattern("PAT-004A").pattern_name
    with pytest.raises(KeyError):
        registry.get_pattern("PAT-999")


def test_existing_build_required_when_requested(tmp_path):
    with pytest.raises(BuildError, match="No build-info"):
        existing_build_info(tmp_path)


@pytest.mark.forge
def test_build_failure_raises(tmp_path):
    project = copy_fixture(tmp_path / "project")
    (project / "src" / "Broken.sol").write_text("contract Broken { function f( }\n")
    with pytest.raises(BuildError, match="forge build failed"):
        build_project(project, tmp_path / "build")


@pytest.mark.forge
def test_index_resolves_inheritance_and_filters_libraries(tmp_path):
    project = copy_fixture(tmp_path / "project")
    build = build_project(project, tmp_path / "build")
    index = ProjectIndex.from_build_info(build.build_info_files)

    indirect = index.contract("IndirectVulnerable")
    assert indirect.base_names()[:2] == ["IndirectVulnerable", "MyUpgradeableBase"]
    assert {"Initializable", "UUPSUpgradeable"} <= set(indirect.base_names())

    location = indirect.location()
    source = (project / location.source_path).read_text().splitlines()
    assert "contract IndirectVulnerable" in source[location.line - 1]

    application = {contract.source_path for contract in index.application_contracts()}
    assert application and all(path.startswith("src/") for path in application)

    # The same build-info twice must not duplicate contracts.
    doubled = ProjectIndex.from_build_info(build.build_info_files * 2)
    assert len(doubled.contracts) == len(index.contracts)


@pytest.mark.forge
def test_scan_does_not_write_into_the_project(tmp_path):
    project = copy_fixture(tmp_path / "project")
    before = sorted(path.relative_to(project) for path in project.rglob("*"))

    report = scan_project(str(project))

    after = sorted(path.relative_to(project) for path in project.rglob("*"))
    assert before == after
    assert {f.contract.name for f in report.findings} == {
        "VulnerableUUPSImplementation",
        "IndirectVulnerable",
    }
