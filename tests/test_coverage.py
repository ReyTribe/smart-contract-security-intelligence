import json

from scsi.audit.coverage import ledger, render


def test_ledger_credits_inherited_and_library_implementations(tmp_path):
    (tmp_path / "audit-map.json").write_text(json.dumps({"contracts": [
        {"name": "Token", "path": "src/Token.sol", "kind": "contract", "abstract": False,
         "bases": ["Vault", "ERC20"], "entry_points": ["mint (from Vault)", "burn (from Vault)", "transfer (from Vault)",
                          "approve (from ERC20)"]},
        {"name": "IVault", "path": "src/IVault.sol", "kind": "interface", "abstract": False, "bases": [],
         "entry_points": ["mint"]},
        {"name": "Dep", "path": "lib/Dep.sol", "kind": "contract", "abstract": False, "bases": [], "entry_points": ["x"]},
        {"name": "Vault", "path": "src/Vault.sol", "kind": "contract", "abstract": True, "bases": [], "entry_points": []},
        {"name": "MockToken", "path": "src/mocks/MockToken.sol", "kind": "contract", "abstract": False, "bases": [],
         "entry_points": ["mint"]},
    ]}))
    (tmp_path / "coverage").mkdir()
    (tmp_path / "coverage" / "vault.json").write_text(json.dumps(["src/Vault.sol:mint()", "src/libraries/VaultLogic.sol:burn"]))
    (tmp_path / "coverage" / "math.json").write_text(json.dumps(["src/Vault.sol:mint"]))

    table = ledger(tmp_path, ("src/",))
    assert table == {"src/Token.sol:mint": ["math", "vault"], "src/Token.sol:burn": ["vault"],
                     "src/Token.sol:transfer": []}
    text = render(table, 2)
    assert "0  src/Token.sol:transfer  <- UNDER-COVERED" in text
    assert "2 examined by fewer than 2 hunters" in text
