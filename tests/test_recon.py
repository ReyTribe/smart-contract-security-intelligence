import shutil

import pytest

from scsi.audit.recon import recon, to_json, to_markdown
from scsi.config import PROJECT_ROOT


def _project(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text(
        "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n"
        "contract Vault {\n  mapping(address => uint256) public shares;\n"
        "  function deposit() external payable { shares[msg.sender] += msg.value; }\n"
        "  function verify(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {\n"
        "    return ecrecover(h, v, r, s);\n  }\n}\n"
    )
    (tmp_path / "test").mkdir()
    (tmp_path / "test" / "Ignored.sol").write_text("contract Ignored { function borrow() external {} }")
    (tmp_path / "src" / "lib").mkdir()
    (tmp_path / "src" / "lib" / "Math.sol").write_text("library Math {}")
    (tmp_path / "lib" / "dep").mkdir(parents=True)
    (tmp_path / "lib" / "dep" / "Dep.sol").write_text("contract Dep {}")
    (tmp_path / "README.md").write_text("A vault with yield strategies. Users deposit into the vault for yield.")
    return tmp_path


def test_text_recon_selects_specialists_without_compiling(tmp_path):
    audit_map = recon(_project(tmp_path), compile_project=False)
    families = [plan.family for plan in audit_map.plan]

    # test/ and the root lib/ are not application code; src/lib/ is.
    assert audit_map.sources == ["src/Vault.sol", "src/lib/Math.sol"]
    assert audit_map.compiled is False and audit_map.contracts == []
    assert "vault-yield" in audit_map.categories
    assert families.index("vault-share-accounting") < families.index("dos-griefing")
    assert "native-eth" in families                          # payable / msg.value
    assert "signatures-and-proofs" in families               # ecrecover
    assert "lending-borrowing" not in families              # borrow() only appears under test/
    assert "Specialists to run" in to_markdown(audit_map)
    assert '"plan"' in to_json(audit_map)


@pytest.mark.forge
def test_compiled_recon_maps_contracts_and_entry_points(tmp_path):
    project = tmp_path / "proj"
    shutil.copytree(PROJECT_ROOT / "tests" / "fixtures" / "initialization", project,
                    ignore=shutil.ignore_patterns("out", "cache", ".git"))
    audit_map = recon(project)

    assert audit_map.compiled
    contract = next(c for c in audit_map.contracts if c.name == "HelperLockSafe")
    entry = {f.name.split(" ")[0]: f for f in contract.entry_points}
    assert "initializer" in entry["initialize"].modifiers
    assert entry["initialize"].location == "src/HelperLock.sol:19"
    assert audit_map.plan[0].family == "initialization-upgradeability"
