import shutil
import subprocess

import pytest

from scsi.targets import onchain

SELECTORS = """0x06fdde03	                       	view      	name()
0x095ea7b3	address,uint256        	nonpayable	approve(address,uint256)
0x2e1a7d4d	uint256                	nonpayable	withdraw(uint256)|OwnerTransferV7b711143(uint256)
0xd0e30db0	                       	payable   	deposit()
0xdeadbeef	uint256                	nonpayable	
"""


def test_selectors_become_a_callable_interface():
    rows = onchain.parse_selectors(SELECTORS)
    assert [r["selector"] for r in rows] == ["0x06fdde03", "0x095ea7b3", "0x2e1a7d4d", "0xd0e30db0", "0xdeadbeef"]
    assert rows[2]["signatures"] == ["withdraw(uint256)", "OwnerTransferV7b711143(uint256)"]
    source = onchain.interface_from_selectors("IBot", rows)
    assert "function name() external view;" in source
    assert "function approve(address, uint256) external;" in source
    assert "function deposit() external payable;" in source
    assert "also matches: OwnerTransferV7b711143(uint256)" in source            # collisions are flagged
    assert "// 0xdeadbeef(uint256) nonpayable: signature unknown" in source     # unknown ones stay callable by selector


@pytest.mark.forge
def test_recovered_interface_compiles(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "IBot.sol").write_text(onchain.interface_from_selectors("IBot", onchain.parse_selectors(SELECTORS)))
    result = subprocess.run([shutil.which("forge"), "build", "--root", str(tmp_path)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_fork_block_is_pinned_only_with_an_archive_rpc(monkeypatch):
    monkeypatch.delenv("SCSI_RPC_MAINNET", raising=False)
    latest = onchain._base_contract("mainnet", 123, {"TARGET": "0x" + "1" * 40})
    assert "PINNED_BLOCK = 0;" in latest and "archive RPC to pin block 123" in latest
    monkeypatch.setenv("SCSI_RPC_MAINNET", "https://archive.example")
    pinned = onchain._base_contract("mainnet", 123, {"TARGET": "0x" + "1" * 40})
    assert "PINNED_BLOCK = 123;" in pinned and "createSelectFork(rpc, blockNumber)" in pinned
    assert "--broadcast" not in pinned and "vm.broadcast" not in pinned
