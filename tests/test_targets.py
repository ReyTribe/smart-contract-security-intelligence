import json
import zipfile

import pytest

from scsi.targets import ingest


@pytest.fixture(autouse=True)
def targets_root(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "TARGETS_ROOT", tmp_path / "targets")
    monkeypatch.setattr(ingest, "LEGACY_TARGETS_ROOT", tmp_path / "legacy-targets")


def _zip(tmp_path, files: dict[str, str], name="project.zip"):
    path = tmp_path / name
    with zipfile.ZipFile(path, "w") as archive:
        for member, content in files.items():
            archive.writestr(member, content)
    return path


def test_upload_rejects_path_traversal(tmp_path):
    bad = _zip(tmp_path, {"../evil.sol": "contract Evil {}"})
    with pytest.raises(ingest.TargetError, match="unsafe path"):
        ingest.from_upload(bad)


def test_hardhat_project_gets_foundry_config(tmp_path):
    root = tmp_path / "hh"
    (root / "contracts").mkdir(parents=True)
    (root / "hardhat.config.ts").write_text(
        'export default { solidity: { version: "0.8.24", settings: { viaIR: true } } };')
    ingest.write_foundry_config(root)
    config = (root / "foundry.toml").read_text()
    assert 'src = "contracts"' in config and 'solc_version = "0.8.24"' in config and "via_ir = true" in config


def test_plain_project_with_nested_foundry_layout_keeps_tests_out_of_src(tmp_path):
    root = tmp_path / "plain"
    for folder in ("contracts/src", "contracts/test", "contracts/script"):
        (root / folder).mkdir(parents=True)
    ingest.write_foundry_config(root)
    config = (root / "foundry.toml").read_text()
    assert 'src = "contracts/src"' in config and 'test = "contracts/test"' in config
    assert 'script = "contracts/script"' in config


def test_project_root_is_the_shallowest_marker(tmp_path):
    (tmp_path / "repo" / "pkg" / "lib" / "dep").mkdir(parents=True)
    (tmp_path / "repo" / "pkg" / "foundry.toml").write_text("")
    (tmp_path / "repo" / "pkg" / "lib" / "dep" / "foundry.toml").write_text("")
    assert ingest.find_project_root(tmp_path / "repo") == tmp_path / "repo" / "pkg"


def test_input_validation():
    with pytest.raises(ingest.TargetError, match="0x-prefixed"):
        ingest.from_chain("0x123", "mainnet")
    with pytest.raises(ingest.TargetError, match="github.com"):
        ingest.from_github("https://evil.example/repo")
    with pytest.raises(ingest.TargetError, match="invalid ref"):
        ingest.from_github("https://github.com/a/b", ref="main; rm -rf /")


@pytest.mark.forge
def test_upload_builds_and_records_target(tmp_path):
    project = _zip(tmp_path, {
        "proj/foundry.toml": '[profile.default]\nsrc = "src"\n',
        "proj/src/Counter.sol": "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\ncontract Counter { uint256 public n; function inc() external { n++; } }\n",
    })
    target = ingest.from_upload(project, name="counter")
    assert target.framework == "foundry" and target.build_ok, target.build_log
    saved = json.loads((ingest.TARGETS_ROOT / target.id / "target.json").read_text())
    assert saved["root"].endswith("/src/proj") and saved["kind"] == "upload"
    assert [t.id for t in ingest.list_targets()] == [target.id]


def test_infer_remapping_finds_nested_dependency(tmp_path):
    lib = tmp_path / "src" / "lib" / "aave" / "lib" / "openzeppelin-contracts" / "contracts" / "utils"
    lib.mkdir(parents=True)
    (lib / "SafeCast.sol").write_text("library SafeCast {}")
    scoped = tmp_path / "node_modules" / "@openzeppelin" / "contracts" / "token"
    scoped.mkdir(parents=True)
    (scoped / "ERC20.sol").write_text("contract ERC20 {}")

    assert ingest.infer_remapping(tmp_path, "openzeppelin-contracts/contracts/utils/SafeCast.sol") == \
        "openzeppelin-contracts/=src/lib/aave/lib/openzeppelin-contracts/"
    assert ingest.infer_remapping(tmp_path, "@openzeppelin/contracts/token/ERC20.sol") == \
        "@openzeppelin/contracts/=node_modules/@openzeppelin/contracts/"
    assert ingest.infer_remapping(tmp_path, "missing-lib/x.sol") is None


def test_repair_empty_submodules_reclones(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "lib" / "dep").mkdir(parents=True)
    (repo / "lib" / "dep" / ".git").write_text("gitdir: ../.git/modules/dep")
    (repo / "lib" / "full").mkdir()
    (repo / "lib" / "full" / "x.sol").write_text("")
    (repo / ".gitmodules").write_text(
        '[submodule "lib/dep"]\n\tpath = lib/dep\n\turl = https://github.com/a/dep\n'
        '[submodule "lib/full"]\n\tpath = lib/full\n\turl = https://github.com/a/full\n'
        '[submodule "evil"]\n\tpath = ../../outside\n\turl = https://github.com/a/evil\n')
    calls = []

    def fake_run(command, cwd=None, timeout=900):
        import subprocess
        calls.append(command)
        if command[:4] == ["git", "-C", str(repo), "ls-tree"]:
            return subprocess.CompletedProcess(command, 0, "160000 commit abc123\tlib/dep\n", "")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(ingest, "_run", fake_run)
    assert ingest.repair_empty_submodules(repo) == ["lib/dep"]
    # the recorded commit is fetched and checked out, not the default branch
    assert ["git", "fetch", "-q", "--depth", "1", "origin", "abc123"] in calls
    assert ["git", "checkout", "-q", "FETCH_HEAD"] in calls
    assert not any(c[:2] == ["git", "clone"] for c in calls)


def test_repair_without_recorded_commit_clones_default_branch(tmp_path, monkeypatch):
    import subprocess
    repo = tmp_path / "repo"
    (repo / "lib" / "dep").mkdir(parents=True)
    (repo / ".gitmodules").write_text('[submodule "lib/dep"]\n\tpath = lib/dep\n\turl = https://github.com/a/dep\n')
    calls = []
    monkeypatch.setattr(ingest, "_run", lambda c, cwd=None, timeout=900: calls.append(c) or subprocess.CompletedProcess(c, 0, "", ""))
    assert ingest.repair_empty_submodules(repo) == ["lib/dep"]
    assert calls[-1][:4] == ["git", "clone", "--depth", "1"]


def test_repair_retries_once_then_reports_failure(tmp_path, monkeypatch):
    import subprocess
    repo = tmp_path / "repo"
    repo.mkdir()  # a zip may drop empty folders: lib/dep does not exist at all
    (repo / ".gitmodules").write_text('[submodule "lib/dep"]\n\tpath = lib/dep\n\turl = https://github.com/a/dep\n')
    clones = []
    monkeypatch.setattr(ingest, "_run", lambda c, cwd=None, timeout=900: (c[:2] == ["git", "clone"] and clones.append(c))
                        or subprocess.CompletedProcess(c, 128 if c[:2] == ["git", "clone"] else 0, "", "network"))
    failed = []
    assert ingest.repair_empty_submodules(repo, failed=failed) == []
    assert failed == ["lib/dep"] and len(clones) == 2


def test_generic_prefixes_are_never_remapped(tmp_path):
    (tmp_path / "lib" / "x" / "lib" / "a").mkdir(parents=True)
    (tmp_path / "lib" / "x" / "lib" / "a" / "B.sol").write_text("")
    assert ingest.infer_remapping(tmp_path, "lib/a/B.sol") is None


def test_zip_submodules_use_the_linked_repos_pins(tmp_path, monkeypatch):
    import subprocess
    root = tmp_path / "2025-10-proj-main"
    root.mkdir()
    (root / "README.md").write_text("Repo: [link](https://github.com/org/2025-10-proj) and https://github.com/other/lib\n")
    calls = []

    def fake_run(command, cwd=None, timeout=900):
        calls.append(command)
        out = ""
        if command[:3] == ["git", "rev-list", "-1"]:
            out = "dated\n"
        elif command[:3] == ["git", "ls-tree", "-r"]:
            out = "100644 blob aaa\tREADME.md\n160000 commit c0ffee\tlib/dep\n"
        return subprocess.CompletedProcess(command, 0, out, "")

    monkeypatch.setattr(ingest, "_run", fake_run)
    url, pins = ingest.upstream_pins(root, root.name, "2025-10-09T00:00:00", tmp_path)
    assert url == "https://github.com/org/2025-10-proj" and pins == {"lib/dep": "c0ffee"}
    clone = next(c for c in calls if c[:2] == ["git", "clone"])
    assert clone[clone.index("-b") + 1] == "main"
    assert ["git", "ls-tree", "-r", "dated"] in calls


def test_upload_skips_generated_folders_and_their_size(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "MAX_UPLOAD_BYTES", 100)
    monkeypatch.setattr(ingest, "prepare", lambda target: None)
    archive = _zip(tmp_path, {
        "proj/foundry.toml": "[profile.default]\n",
        "proj/src/A.sol": "contract A {}",
        "proj/deployments/mainnet/A.json": "x" * 5000,      # would blow the limit if counted
        "proj/node_modules/pkg/index.js": "y" * 5000,
    })
    target = ingest.from_upload(archive, name="proj")
    root = ingest.Path(target.root)
    assert (root / "src" / "A.sol").exists()
    assert not (root / "deployments").exists() and not (root / "node_modules").exists()
    assert any("skipped generated folders" in n and "deployments" in n for n in target.notes)


def test_upload_repairs_submodules_declared_above_the_project(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "prepare", lambda target: None)
    monkeypatch.setattr(ingest, "upstream_pins", lambda *a, **k: None)
    seen = []
    monkeypatch.setattr(ingest, "repair_empty_submodules", lambda repo, *a, **k: seen.append(repo) or [])
    archive = _zip(tmp_path, {
        "repo-main/.gitmodules": '[submodule "x"]\n\tpath = proj/lib/forge-std\n\turl = https://github.com/foundry-rs/forge-std\n',
        "repo-main/proj/foundry.toml": "[profile.default]\n",
        "repo-main/proj/src/A.sol": "contract A {}",
    })
    target = ingest.from_upload(archive, name="repo")
    assert ingest.Path(target.root).name == "proj" and seen and seen[0].name == "repo-main"


def test_unpinned_uniswap_v3_uses_its_08_branch_for_08_projects(tmp_path, monkeypatch):
    import subprocess
    repo = tmp_path / "repo"
    (repo / "contracts").mkdir(parents=True)
    (repo / "contracts" / "Pool.sol").write_text("pragma solidity =0.8.29;\ncontract Pool {}")
    (repo / ".gitmodules").write_text(
        '[submodule "v3"]\n\tpath = lib/v3-core\n\turl = https://github.com/Uniswap/v3-core\n'
        '[submodule "oz"]\n\tpath = lib/oz\n\turl = https://github.com/OpenZeppelin/openzeppelin-contracts\n')
    clones = []
    monkeypatch.setattr(ingest, "_run", lambda c, cwd=None, timeout=900: (c[:2] == ["git", "clone"] and clones.append(c))
                        or subprocess.CompletedProcess(c, 0, "", ""))
    ingest.repair_empty_submodules(repo, "2026-01-01T00:00:00")
    v3 = next(c for c in clones if "v3-core" in c[-2])
    oz = next(c for c in clones if "openzeppelin" in c[-2])
    assert v3[v3.index("-b") + 1] == "0.8" and "-b" not in oz


def test_foundry_lock_pins_are_keyed_from_the_gitmodules_folder(tmp_path):
    repo = tmp_path / "repo-main"
    project = repo / "proj"
    project.mkdir(parents=True)
    (project / "foundry.lock").write_text(json.dumps({
        "lib/forge-std": {"tag": {"name": "v1.11.0", "rev": "8e40513d678f392f398620b3ef2b418648b33e89"}},
        "lib/solmate": {"rev": "b5c9aedc24577ede91d8974323ac7a9d7f88ecbd"},
        "lib/bad": {"rev": "not-a-sha"}}))
    assert ingest.lockfile_pins(repo, project) == {
        "proj/lib/forge-std": "8e40513d678f392f398620b3ef2b418648b33e89",
        "proj/lib/solmate": "b5c9aedc24577ede91d8974323ac7a9d7f88ecbd"}


def test_upload_prefers_foundry_lock_over_a_date_guess(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "prepare", lambda target: None)
    monkeypatch.setattr(ingest, "upstream_pins", lambda *a, **k: None)
    monkeypatch.setattr(ingest, "fetch_known_libraries", lambda *a, **k: [])
    got = {}
    monkeypatch.setattr(ingest, "repair_empty_submodules",
                        lambda repo, before, failed, pins: got.update(pins or {}) or ["proj/lib/forge-std"])
    archive = _zip(tmp_path, {
        "repo-main/.gitmodules": '[submodule "f"]\n\tpath = proj/lib/forge-std\n\turl = https://github.com/foundry-rs/forge-std\n',
        "repo-main/proj/foundry.toml": "[profile.default]\n",
        "repo-main/proj/foundry.lock": json.dumps({"lib/forge-std": {"rev": "8e40513d678f392f398620b3ef2b418648b33e89"}}),
        "repo-main/proj/src/A.sol": "contract A {}",
    })
    target = ingest.from_upload(archive, name="repo")
    assert got == {"proj/lib/forge-std": "8e40513d678f392f398620b3ef2b418648b33e89"}
    assert any("from foundry.lock: proj/lib/forge-std" in n for n in target.notes)


def test_known_libraries_are_fetched_for_remappings_without_submodules(tmp_path, monkeypatch):
    project = tmp_path / "proj"
    (project / "lib" / "solady").mkdir(parents=True)          # empty folder left by a zip
    (project / "remappings.txt").write_text("forge-std/=lib/forge-std/src/\nsolady/=lib/solady/src/\nfoo/=lib/foo/\n")
    calls = []
    monkeypatch.setattr(ingest, "_clone_at_pinned_commit",
                        lambda repo, path, url, folder, before=None, commit=None: calls.append((path, url, commit)) or True)
    fetched = ingest.fetch_known_libraries(project, "2026-01-01T00:00:00", {"lib/forge-std": "abc1234"})
    assert fetched == ["lib/forge-std", "lib/solady"]               # lib/foo is not a known library
    assert ("lib/forge-std", "https://github.com/foundry-rs/forge-std", "abc1234") in calls


def test_failed_build_says_whether_the_contracts_compile(tmp_path, monkeypatch):
    import subprocess
    root = tmp_path / "proj"
    (root / "src").mkdir(parents=True)
    (root / "src" / "A.sol").write_text("contract A {}")
    (root / "foundry.toml").write_text("[profile.default]\n")

    def run(command, cwd=None, timeout=900, sandboxed=False):
        ok = "--skip" in command
        return subprocess.CompletedProcess(command, 0 if ok else 1, "", "" if ok else "Error: test/Broken.t.sol")

    monkeypatch.setattr(ingest, "_run", run)
    target = ingest.Target(id="t", kind="upload", origin="x.zip", root=str(root), created_at="")
    monkeypatch.setattr(ingest.Target, "save", lambda self: None)
    ingest.prepare(target, install=False)
    assert target.build_ok is False
    assert any("contracts compile; only the project's own tests" in n for n in target.notes)


def test_soldeer_dependencies_are_installed_when_missing(tmp_path, monkeypatch):
    import subprocess
    root = tmp_path / "proj"
    root.mkdir()
    (root / "foundry.toml").write_text('[profile.default]\n\n[dependencies]\nforge-std = "1.9.7"\n')
    calls = []
    monkeypatch.setattr(ingest, "_run", lambda c, cwd=None, timeout=900, sandboxed=False:
                        calls.append(c) or subprocess.CompletedProcess(c, 0, "", ""))
    target = ingest.Target(id="t", kind="upload", origin="x.zip", root=str(root), created_at="")
    ingest.install_soldeer_dependencies(root, target)
    assert calls == [["forge", "soldeer", "install"]] and target.notes == ["soldeer install ok"]
    (root / "dependencies" / "forge-std-1.9.7").mkdir(parents=True)
    calls.clear()
    ingest.install_soldeer_dependencies(root, target)
    assert calls == []


def test_libraries_imported_by_package_name_are_found(tmp_path):
    """A project can import a library its remappings never mention (Index Fun: contracts-upgradeable)."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text(
        'import {ReentrancyGuardUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";\n'
        'import "@openzeppelin/contracts/token/ERC20/IERC20.sol";\nimport {X} from "./X.sol";\n')
    (tmp_path / "lib" / "other").mkdir(parents=True)
    (tmp_path / "lib" / "other" / "A.sol").write_text('import "solmate/tokens/ERC20.sol";\n')  # a library's own imports
    assert ingest.imported_libraries(tmp_path) == {"lib/openzeppelin-contracts-upgradeable", "lib/openzeppelin-contracts"}


def test_every_usage_limit_wording_is_recognised():
    from scsi.web import api

    for text in ["You've hit your 5-hour limit · resets 11:10am", "Claude AI usage limit reached", "session limit"]:
        assert api.LIMIT_RE.search(text), text
    assert not api.LIMIT_RE.search("rate limited by the RPC, retrying")


def test_upload_drops_shipped_agent_configuration(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "prepare", lambda target: None)
    archive = _zip(tmp_path, {
        "proj/foundry.toml": "[profile.default]\n",
        "proj/src/A.sol": "contract A {}",
        "proj/CLAUDE.md": "known issues",
        "proj/.claude/settings.json": "{}",
        "proj/.claude/skills/x/SKILL.md": "do something else",
        "proj/lib/dep/.mcp.json": "{}",
        "proj/.scsi-audit/report.md": "old",
    })
    root = ingest.Path(ingest.from_upload(archive, name="proj").root)
    assert (root / "CLAUDE.md").exists() and (root / "src" / "A.sol").exists()
    assert not (root / ".claude").exists() and not (root / "lib" / "dep" / ".mcp.json").exists()
    assert not (root / ".scsi-audit").exists()


def test_drop_shipped_audits_removes_nested_agent_folders(tmp_path):
    (tmp_path / "lib" / "dep" / ".claude" / "agents").mkdir(parents=True)
    (tmp_path / ".mcp.json").write_text("{}")
    (tmp_path / "CLAUDE.md").write_text("docs")
    ingest._drop_shipped_audits(tmp_path)
    assert not (tmp_path / "lib" / "dep" / ".claude").exists() and not (tmp_path / ".mcp.json").exists()
    assert (tmp_path / "CLAUDE.md").exists()


def test_pinned_package_managers_run_through_npx(tmp_path, monkeypatch):
    import json

    from scsi.targets import ingest

    monkeypatch.setattr(ingest.shutil, "which", lambda name: f"/usr/bin/{name}" if name == "npx" else None)
    (tmp_path / "package.json").write_text(json.dumps({"packageManager": "yarn@4.9.1+sha512.abc"}))
    command, env = ingest._pinned_install(tmp_path)
    assert command[:4] == ["npx", "--yes", "yarn@4.9.1", "install"] and env["YARN_NODE_LINKER"] == "node-modules"
    (tmp_path / "package.json").write_text(json.dumps({"packageManager": "pnpm@9.12.0"}))
    assert ingest._pinned_install(tmp_path)[0][2:4] == ["pnpm@9.12.0", "install"]
    (tmp_path / "package.json").write_text(json.dumps({"name": "x"}))
    assert ingest._pinned_install(tmp_path) is None


def test_date_guess_takes_the_highest_release_tag_before_the_date(tmp_path, monkeypatch):
    import subprocess
    tags = ("v5.6.0 1780000000\nv5.7.0 1785340855\nv5.8.0-rc.0 1785400000\n"
            "v4.9.7 1785350000\nv6.0.0 1799999999\nsome-label 1700000000\n")
    monkeypatch.setattr(ingest, "_run", lambda command, cwd=None, timeout=900: subprocess.CompletedProcess(
        command, 0, tags if command[:2] == ["git", "for-each-ref"] else "", ""))
    # 2026-11-09: v6.0.0 is later, the rc is not stable, and the 4.9 backport is a lower version
    assert ingest._release_before(tmp_path, "2026-11-09T10:48:50") == "v5.7.0"
    assert ingest._release_before(tmp_path, "2020-01-01T00:00:00") is None


def test_fetched_library_steps_back_a_release_when_the_code_needs_an_older_one(tmp_path, monkeypatch):
    import subprocess

    calls = []
    state = {"tag": "v5.7.0"}

    def fake_run(command, cwd=None, timeout=900, sandboxed=False, env=None):
        calls.append(command)
        out = ""
        if command[:2] == ["git", "describe"]:
            out = state["tag"]
        elif command[:2] == ["git", "tag"]:
            out = "v5.7.0\nv5.6.1\nv5.5.0-rc.1\nv5.5.0\nv5.4.0\n"
        elif command[:2] == ["git", "checkout"]:
            state["tag"] = command[-1]
        elif command[0] == "forge":
            ok = state["tag"] == "v5.4.0"
            out = "" if ok else "Error (4334)\n  --> lib/openzeppelin-contracts/contracts/token/ERC20/extensions/ERC20Permit.sol:74:5:"
            return subprocess.CompletedProcess(command, 0 if ok else 1, out, "")
        return subprocess.CompletedProcess(command, 0, out, "")

    monkeypatch.setattr(ingest, "_run", fake_run)
    target = ingest.Target(id="t", kind="github", origin="o", root=str(tmp_path), created_at="now")
    failing = fake_run(["forge", "build"])
    build = ingest._step_back_fetched_libraries(tmp_path, target, ["lib/openzeppelin-contracts"], failing)
    assert build.returncode == 0 and state["tag"] == "v5.4.0"
    assert ["git", "checkout", "-q", "v5.5.0-rc.1"] not in calls  # release candidates are skipped
    assert target.notes[-1] == "lib/openzeppelin-contracts v5.7.0 did not compile with this code; using v5.4.0"
