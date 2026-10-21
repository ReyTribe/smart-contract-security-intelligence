// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "./invariants/MonetrixProtocolInvariants.t.sol";

/// FZ-H2: Governor setYieldEscrow swaps a live YieldEscrow without draining it.
/// Shrunk from MonetrixComponentSwapInvariants (INV-14).
contract FZ_H2 is SimulatorBase {
    address alice = address(0xA11CE);

    function setUp() public {
        setUpSimulator();
        vm.startPrank(admin);
        accountant.setMinSettlementInterval(1 hours);
        accountant.initializeSettlement();
        vm.stopPrank();
    }

    function test_FZ_H2_yieldEscrowSwap_strandsSettledYield() public {
        usdc.mint(alice, 100_000e6);
        _deposit(alice, 100_000e6);
        vm.startPrank(alice);
        usdm.approve(address(susdm), 50_000e6);
        susdm.deposit(50_000e6, alice);
        vm.stopPrank();
        usdc.mint(address(vault), 1_000e6); // realized PnL
        vm.warp(block.timestamp + 2 days);
        vm.prank(operator);
        vault.settle(50e6);
        assertEq(yieldEscrow.balance(), 50e6);

        YieldEscrow ne = YieldEscrow(
            address(
                new ERC1967Proxy(
                    address(new YieldEscrow()),
                    abi.encodeCall(YieldEscrow.initialize, (address(usdc), address(vault), address(acl)))
                )
            )
        );
        vm.prank(admin);
        vault.setYieldEscrow(address(ne));

        vm.prank(operator);
        vm.expectRevert(bytes("no yield"));
        vault.distributeYield();
        assertEq(usdc.balanceOf(address(yieldEscrow)), 50e6, "declared yield stranded in old escrow");
        assertEq(accountant.totalSettledYield(), 50e6, "already counted as declared");
    }
}
