import hashlib
import shutil
import subprocess
from pathlib import Path

import pytest

from src.config import PROJECT_ROOT


REAL_DB = (PROJECT_ROOT / "data" / "security_intelligence.db").resolve()
FIXTURE_ROOT = PROJECT_ROOT / "tests" / "fixtures" / "initialization"
FIXTURE_BUILD_DIRS = {"out", "cache", ".git"}


@pytest.fixture(autouse=True)
def isolated_db(tmp_path, monkeypatch):
    """Every test gets its own database; the real one is never opened."""
    path = tmp_path / "test.db"
    monkeypatch.setenv("SCSI_DB_PATH", str(path))
    monkeypatch.setenv("SCSI_KB_PATH", str(tmp_path / "knowledge.db"))
    monkeypatch.setenv("SCSI_KB_RAW", str(tmp_path / "kb-raw"))

    from src.config import db_path

    assert db_path() != REAL_DB, "test resolved to the real database"
    yield path


def pytest_collection_modifyitems(config, items):
    if shutil.which("forge"):
        return

    skip = pytest.mark.skip(reason="forge executable not available")

    for item in items:
        if "forge" in item.keywords:
            item.add_marker(skip)


def _ignore_build_dirs(directory, names):
    if Path(directory) == FIXTURE_ROOT:
        return [name for name in names if name in FIXTURE_BUILD_DIRS]
    return []


def copy_fixture(destination: Path) -> Path:
    """Copy the Foundry fixture without its build output."""
    shutil.copytree(FIXTURE_ROOT, destination, ignore=_ignore_build_dirs)
    return destination


def forge_build(project: Path) -> None:
    subprocess.run(
        ["forge", "build", "--build-info"],
        cwd=project,
        check=True,
        capture_output=True,
        text=True,
    )


def _fixture_digest() -> str:
    digest = hashlib.sha256()

    for path in sorted(FIXTURE_ROOT.rglob("*")):
        relative = path.relative_to(FIXTURE_ROOT)

        if relative.parts[0] in FIXTURE_BUILD_DIRS or not path.is_file():
            continue

        digest.update(str(relative).encode())
        digest.update(path.read_bytes())

    return digest.hexdigest()


@pytest.fixture(scope="session", autouse=True)
def fixture_is_never_modified():
    """Tests work on copies; the checked-in fixture must not change."""
    before = _fixture_digest()
    yield
    assert _fixture_digest() == before, "a test modified tests/fixtures/initialization"


@pytest.fixture(scope="session")
def built_fixture(tmp_path_factory) -> Path:
    """One compiled copy of the fixture shared by read-only tests."""
    project = copy_fixture(tmp_path_factory.mktemp("fixture") / "initialization")
    forge_build(project)
    return project
