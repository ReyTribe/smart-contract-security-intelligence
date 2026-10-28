import subprocess

from scsi.audit import history


def _git(repo, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=repo, check=True,
                   capture_output=True)


def test_fix_commits_with_functions_themes_and_gates(tmp_path):
    repo = tmp_path / "repo"
    (repo / "core").mkdir(parents=True)
    _git(repo, "init", "-q")
    (repo / "core" / "hooks.go").write_text("package core\n\nfunc Shift(a int) int {\n\treturn a\n}\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "feat: hooks")
    (repo / "core" / "hooks.go").write_text("package core\n\nfunc Shift(a int) int {\n\tcharge(a)\n\treturn a\n}\n")
    (repo / "core" / "hooks_test.go").write_text("package core\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "[KLC-1] fix(vmhooks): charge BigIntShl result size before shifting")
    (repo / "config").mkdir()
    (repo / "config" / "enableEpochs.go").write_text("package config\n\ntype E struct {\n\tFixAuditV7 uint32\n}\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "feat(fork): wire FixAuditV7 gate")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "docs: fix typo in README")

    found = history.compute(repo, since="1 year ago")
    assert [f.subject for f in found.fixes] == ["[KLC-1] fix(vmhooks): charge BigIntShl result size before shifting"]
    fix = found.fixes[0]
    assert fix.files == ["core/hooks.go"] and fix.tests_added == 1 and fix.tickets == ["KLC-1"]
    assert "core/hooks.go:Shift" in fix.functions and "gas / metering / resource limits" in fix.themes
    assert [g["gate"] for g in found.gates] == ["FixAuditV7"]       # gates are found whatever the commit label
    text = history.render(found)
    assert "Variants" in text and "`FixAuditV7`" in text and "charge BigIntShl" in text


def test_write_saves_each_fix_diff_for_agents(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "a.go").write_text("package a\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "init")
    (repo / "a.go").write_text("package a\n\nfunc Bound() {}\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "fix: bound the transfer count")
    found = history.compute(repo, since="1 year ago")
    history.write(tmp_path / "audit", found)
    diff = (tmp_path / "audit" / "history" / f"{found.fixes[0].commit}.diff").read_text()
    assert "func Bound()" in diff and (tmp_path / "audit" / "history.md").is_file()
