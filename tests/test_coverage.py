import json

from src.audit.coverage import ledger, render


def test_ledger_flags_unexamined_entry_points(tmp_path):
    (tmp_path / "audit-map.json").write_text(json.dumps({"contracts": [
        {"path": "src/Vault.sol", "kind": "contract", "abstract": False,
         "entry_points": ["deposit", "withdraw", "transferOwnership (from Ownable)"]},
        {"path": "src/IVault.sol", "kind": "interface", "abstract": False, "entry_points": ["deposit"]},
        {"path": "lib/Dep.sol", "kind": "contract", "abstract": False, "entry_points": ["x"]},
    ]}))
    (tmp_path / "coverage").mkdir()
    (tmp_path / "coverage" / "vault.json").write_text(json.dumps(["src/Vault.sol:deposit", "src/Vault.sol:withdraw()"]))
    (tmp_path / "coverage" / "reentrancy.json").write_text(json.dumps(["src/Vault.sol:withdraw"]))

    table = ledger(tmp_path, ("src/",))
    assert table == {"src/Vault.sol:deposit": ["vault"], "src/Vault.sol:transferOwnership": [],
                     "src/Vault.sol:withdraw": ["reentrancy", "vault"]}
    text = render(table, 2)
    assert "0  src/Vault.sol:transferOwnership  <- UNDER-COVERED" in text
    assert "2 examined by fewer than 2 hunters" in text
