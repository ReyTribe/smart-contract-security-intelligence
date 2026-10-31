import os
import subprocess
from pathlib import Path

import pytest

from scsi import sandbox

pytestmark = pytest.mark.skipif(not sandbox.available(), reason="sandbox-exec not available")


@pytest.fixture
def box(tmp_path, monkeypatch):
    """A project folder, a sibling folder outside it and a fake secret; temp space is not writable here."""
    monkeypatch.setattr(sandbox, "TEMP_PATHS", [Path("/dev")])
    monkeypatch.setattr(sandbox, "CACHE_PATHS", [])
    project, outside, secrets = tmp_path / "project", tmp_path / "outside", tmp_path / "secrets"
    for folder in (project, outside, secrets):
        folder.mkdir()
    (secrets / "key").write_text("PRIVATE")
    monkeypatch.setattr(sandbox, "SECRET_PATHS", [secrets])
    return project, outside, secrets


def sh(project, command, **kwargs):
    return sandbox.run(["/bin/sh", "-c", command], cwd=project, capture_output=True, text=True, timeout=60, **kwargs)


def test_writes_stay_inside_the_project(box):
    project, outside, _ = box
    assert sh(project, "echo ok > inside.txt").returncode == 0 and (project / "inside.txt").exists()
    assert sh(project, f"echo x > '{outside}/escape.txt'").returncode != 0
    assert not (outside / "escape.txt").exists()
    assert sh(project, f"echo ok > '{outside}/allowed.txt'", writable=[outside]).returncode == 0


def test_secrets_cannot_be_read(box):
    project, _, secrets = box
    result = sh(project, f"cat '{secrets}/key'")
    assert result.returncode != 0 and "PRIVATE" not in result.stdout


def test_environment_is_scrubbed(box, monkeypatch):
    project, _, _ = box
    monkeypatch.setenv("ETHERSCAN_API_KEY", "secret123")
    monkeypatch.setenv("SCSI_RPC_MAINNET", "https://rpc.example")
    out = sh(project, "echo [$ETHERSCAN_API_KEY][$SCSI_RPC_MAINNET]").stdout
    assert out.strip() == "[][https://rpc.example]"


def test_network_can_be_denied(box):
    project, _, _ = box
    # A local listener stays reachable; outbound connections are refused before any packet leaves.
    denied = sh(project, "curl -s -m 5 -o /dev/null -w '%{http_code}' https://example.com", network=False)
    assert denied.stdout.strip() == "000"


def test_shims_run_tools_sandboxed(tmp_path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    folder = sandbox.shim_dir([project], root=tmp_path / "shims")
    forge = folder / "forge"
    if forge.exists():
        assert "sandbox-exec" in forge.read_text() and (folder / "profile.sb").exists()
        assert subprocess.run([str(forge), "--version"], capture_output=True, text=True).returncode == 0


def test_tool_wrappers_scrub_the_environment(tmp_path, monkeypatch):
    """The PATH wrappers agents call must drop secrets like sandbox.run does (an FFI test reads env)."""
    project = tmp_path / "project"
    project.mkdir()
    wrapper = tmp_path / "printenv"
    wrapper.write_text(sandbox._shim_script("/usr/bin/env", tmp_path / "p.sb"))
    (tmp_path / "p.sb").write_text(sandbox.profile([project]))
    wrapper.chmod(0o755)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "ETHERSCAN_API_KEY": "secret123",
           "SCSI_MONITOR_WEBHOOK": "https://hooks.example/x", "SCSI_RPC_MAINNET": "https://rpc.example"}
    out = subprocess.run([str(wrapper)], cwd=project, env=env, capture_output=True, text=True).stdout
    assert "secret123" not in out and "hooks.example" not in out
    assert "SCSI_RPC_MAINNET=https://rpc.example" in out


def test_wrapping_a_tool_skips_the_agent_wrappers(tmp_path, monkeypatch):
    """Recon builds through sandbox.run while the agents' PATH starts with the wrappers: wrapping a wrapper
    would nest sandbox-exec, which macOS refuses."""
    real_bin = tmp_path / "bin"
    real_bin.mkdir()
    tool = real_bin / "forge"
    tool.write_text("#!/bin/sh\necho real\n")
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{real_bin}{os.pathsep}{os.environ['PATH']}")
    shims = sandbox.shim_dir([tmp_path], root=tmp_path / "shims")
    monkeypatch.setenv("PATH", f"{shims}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(sandbox, "available", lambda: True)
    command = sandbox.wrap(["forge", "build"], [tmp_path])
    assert command[0] == "sandbox-exec" and command[3:] == [str(tool), "build"]
    assert sandbox.wrap(["/abs/forge"], [tmp_path])[3] == "/abs/forge"
