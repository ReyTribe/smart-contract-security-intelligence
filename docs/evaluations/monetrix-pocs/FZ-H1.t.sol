// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "./invariants/MonetrixProtocolInvariants.t.sol";

/// FZ-H1: Governor setRedeemEscrow / setYieldEscrow swap a live escrow with no migration.
/// Shrunk from MonetrixComponentSwapInvariants (INV-14).
contract FZ_H1 is SimulatorBase {
    address alice = address(0xA11CE);

    function setUp() public {
        setUpSimulator();
        vm.startPrank(admin);
        accountant.setMinSettlementInterval(1 hours);
        accountant.initializeSettlement();
        vm.stopPrank();
    }

    function _newRedeemEscrow() internal returns (RedeemEscrow) {
        return RedeemEscrow(
            address(
                new ERC1967Proxy(
                    address(new RedeemEscrow()),
                    abi.encodeCall(RedeemEscrow.initialize, (address(usdc), address(vault), address(acl)))
                )
            )
        );
    }

    function test_FZ_H1_redeemEscrowSwap_bricksPendingClaims() public {
        usdc.mint(alice, 1_000e6);
        _deposit(alice, 1_000e6);
        vm.startPrank(alice);
        usdm.approve(address(vault), 1_000e6);
        uint256 id = vault.requestRedeem(1_000e6);
        vm.stopPrank();
        vm.prank(operator);
        vault.fundRedemptions(0); // escrow fully funded
        assertEq(usdc.balanceOf(address(redeemEscrow)), 1_000e6);
        int256 backingBefore = accountant.totalBackingSigned();

        // Routine Governor swap (e.g. escrow upgrade by redeploy) - no migration hook exists.
        RedeemEscrow ne = _newRedeemEscrow();
        vm.prank(admin);
        vault.setRedeemEscrow(address(ne));

        vm.warp(block.timestamp + 3 days + 1);
        vm.prank(alice);
        vm.expectRevert(); // payOut: insufficient liquidity / totalOwed underflow in new escrow
        vault.claimRedeem(id);

        // Old escrow's 1,000 USDC dropped out of backing; obligation dropped out of shortfall.
        assertEq(accountant.totalBackingSigned(), backingBefore - 1_000e6, "funded USDC no longer counted");
        assertEq(ne.totalOwed(), 0, "obligation not carried over");
        assertEq(RedeemEscrow(address(redeemEscrow)).totalOwed(), 1_000e6);
        // Operator cannot reclaim from the old escrow (vault only talks to the new one);
        // even if operator funds the new escrow, payOut underflows totalOwed (0 - 1000).
        usdc.mint(address(ne), 1_000e6);
        vm.prank(alice);
        vm.expectRevert();
        vault.claimRedeem(id);
    }
}
