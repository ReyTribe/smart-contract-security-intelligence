"""A native (Rust/Go/...) repo whose only Solidity build is a test fixture keeps the repo root as project root."""

from pathlib import Path

from scsi.targets.ingest import find_project_root, native_with_test_solidity


def _write(path: Path, text: str = "") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def test_rust_repo_with_hardhat_test_fixture_keeps_repo_root(tmp_path: Path) -> None:
    # conflux-rust layout: Cargo workspace, interface-only .sol for built-ins, hardhat fixture under tests/
    _write(tmp_path / "Cargo.toml", "[workspace]\n")
    _write(tmp_path / "internal_contract/contracts/Staking.sol", "interface Staking {}\n")
    _write(tmp_path / "tests/test_contracts/hardhat.config.js", "module.exports = {}\n")
    _write(tmp_path / "tests/test_contracts/contracts/Pay.sol", "pragma solidity ^0.5.0;\n")
    assert native_with_test_solidity(tmp_path)
    assert find_project_root(tmp_path) == tmp_path


def test_rust_repo_with_real_contracts_project_stays_evm(tmp_path: Path) -> None:
    # A bridge repo: Rust relayer plus a Foundry contracts project outside any test folder.
    _write(tmp_path / "Cargo.toml", "[workspace]\n")
    _write(tmp_path / "contracts/foundry.toml", "[profile.default]\n")
    _write(tmp_path / "contracts/src/Bridge.sol", "contract Bridge {}\n")
    assert not native_with_test_solidity(tmp_path)
    assert find_project_root(tmp_path) == tmp_path / "contracts"


def test_solidity_repo_is_unaffected(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml", "[profile.default]\n")
    _write(tmp_path / "src/Token.sol", "contract Token {}\n")
    assert not native_with_test_solidity(tmp_path)
    assert find_project_root(tmp_path) == tmp_path
