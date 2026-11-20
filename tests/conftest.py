import hashlib
import shutil

import pytest

from scsi.config import PROJECT_ROOT


REAL_KB = (PROJECT_ROOT / "data" / "knowledge.db").resolve()
FIXTURE_ROOT = PROJECT_ROOT / "tests" / "fixtures" / "initialization"
FIXTURE_BUILD_DIRS = {"out", "cache", ".git"}


@pytest.fixture(autouse=True)
def isolated_kb(tmp_path, monkeypatch):
    """Every test gets its own knowledge bank; the real one is never opened."""
    monkeypatch.setenv("SCSI_KB_PATH", str(tmp_path / "knowledge.db"))
    monkeypatch.setenv("SCSI_KB_RAW", str(tmp_path / "kb-raw"))

    from scsi.config import kb_path

    assert kb_path() != REAL_KB, "test resolved to the real knowledge bank"
    # Programs put in-scope contracts on the Monitor watchlist: never the real one.
    from scsi import monitor
    monkeypatch.setattr(monitor, "MONITOR_ROOT", tmp_path / "monitor")
    monkeypatch.setattr(monitor.Monitor.__init__, "__defaults__", (tmp_path / "monitor",))
    yield


def pytest_collection_modifyitems(config, items):
    if shutil.which("forge"):
        return

    skip = pytest.mark.skip(reason="forge executable not available")

    for item in items:
        if "forge" in item.keywords:
            item.add_marker(skip)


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
