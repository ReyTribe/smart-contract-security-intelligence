import json
import subprocess

from scsi.audit import diff


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


VAULT_V1 = """contract Vault {
    uint256 public total;

    function deposit(uint256 a) external {
        total += a;
    }

    function withdraw(uint256 a) external {
        total -= a;
    }
}
"""


def test_changed_functions_and_entry_points(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(VAULT_V1)
    (repo / "src" / "Old.sol").write_text("contract Old {}\n")
    _git(repo, "init", "-q")
    _git(repo, "-c", "user.email=a@b", "-c", "user.name=a", "add", ".")
    _git(repo, "-c", "user.email=a@b", "-c", "user.name=a", "commit", "-qm", "v1")
    (repo / "src" / "Vault.sol").write_text(VAULT_V1.replace("total -= a;", "require(a <= total);\n        total -= a;")
                                            .replace("uint256 public total;", "uint256 public total;\n    uint256 fee;"))
    (repo / "src" / "Old.sol").unlink()
    _git(repo, "-c", "user.email=a@b", "-c", "user.name=a", "commit", "-qam", "v2")

    audit = repo / ".scsi-audit"
    audit.mkdir()
    (audit / "audit-map.json").write_text(json.dumps({"contracts": [{
        "name": "Vault", "path": "src/Vault.sol", "entry_points": ["deposit", "withdraw"], "functions": [
            {"name": "deposit", "location": "src/Vault.sol:5", "end_line": 7},
            {"name": "withdraw", "location": "src/Vault.sol:9", "end_line": 12}]}]}))

    scope = diff.compute(repo, audit, "HEAD~1")
    assert scope.changed_functions == ["src/Vault.sol:withdraw"]
    assert scope.affected_entry_points == ["src/Vault.sol:deposit", "src/Vault.sol:withdraw"]
    assert scope.unmapped_changes == ["src/Vault.sol:3-3"]  # the new state variable
    assert scope.removed_files == ["src/Old.sol"]
    diff.write(audit, scope)
    assert "`src/Vault.sol:withdraw`" in (audit / "diff.md").read_text()


def test_spans_fall_back_to_next_function_start():
    spans = diff._spans({"contracts": [{"name": "A", "entry_points": ["f"], "functions": [
        {"name": "f", "location": "a.sol:3"}, {"name": "g", "location": "a.sol:10"}]}]})
    assert spans["a.sol"][0][:2] == (3, 9)
