// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import "../Monetrix.t.sol";
import {stdError} from "forge-std/StdError.sol";

/// LOG-H1: setRedeemEscrow swaps the escrow pointer without migrating totalOwed
/// or the old escrow's USDC. A routine Governor rotation while redemptions are
/// pending (a) strands the old escrow's USDC (and removes it from
/// totalBackingSigned) and (b) makes a later claimant's matured claim revert
/// forever (insufficient liquidity, and an arithmetic underflow on totalOwed
/// even after the escrow is topped up), while shortfall() reports 0 so
/// fundRedemptions cannot help.
contract LOG_H1_Test is MonetrixV2Test {
    address alice = user1;
    address bob = user2;

    function _newRedeemEscrow() internal returns (RedeemEscrow e2) {
        vm.startPrank(admin);
        RedeemEscrow impl = new RedeemEscrow();
        ERC1967Proxy p = new ERC1967Proxy(
            address(impl), abi.encodeCall(RedeemEscrow.initialize, (address(usdc), address(vault), address(acl)))
        );
        vm.stopPrank();
        e2 = RedeemEscrow(address(p));
    }

    function _request(address u, uint256 amt) internal returns (uint256 id) {
        vm.startPrank(u);
        usdm.approve(address(vault), amt);
        id = vault.requestRedeem(amt);
        vm.stopPrank();
    }

    function _setup() internal returns (uint256 aliceId) {
        _depositAs(alice, 1_000e6);
        _depositAs(bob, 2_000e6);
        aliceId = _request(alice, 100e6);
        vm.prank(operator);
        vault.fundRedemptions(0); // 100e6 -> E1
        assertEq(usdc.balanceOf(address(redeemEscrow)), 100e6);
        assertEq(redeemEscrow.totalOwed(), 100e6);
    }

    /// Control: no swap -> both matured claims are paid in full.
    function test_LOGH1_control_noSwap_bothClaimsPaid() public {
        uint256 aliceId = _setup();
        uint256 bobId = _request(bob, 200e6);
        vm.prank(operator);
        vault.fundRedemptions(0);
        vm.warp(block.timestamp + 3 days + 1);

        uint256 a0 = usdc.balanceOf(alice);
        uint256 b0 = usdc.balanceOf(bob);
        vm.prank(alice);
        vault.claimRedeem(aliceId);
        vm.prank(bob);
        vault.claimRedeem(bobId);
        assertEq(usdc.balanceOf(alice) - a0, 100e6, "alice paid");
        assertEq(usdc.balanceOf(bob) - b0, 200e6, "bob paid");
        assertEq(redeemEscrow.totalOwed(), 0);
        assertEq(usdc.balanceOf(address(redeemEscrow)), 0);
    }

    /// Exploit path: Governor rotates the escrow while Alice's redemption is pending.
    function test_LOGH1_swap_freezesLaterClaimant_andStrandsOldEscrowUsdc() public {
        uint256 aliceId = _setup();
        RedeemEscrow e1 = redeemEscrow;
        RedeemEscrow e2 = _newRedeemEscrow();

        int256 backingBefore = accountant.totalBackingSigned();
        vm.prank(admin); // Governor
        vault.setRedeemEscrow(address(e2));
        int256 backingAfter = accountant.totalBackingSigned();

        // (c) old escrow USDC drops out of backing immediately
        assertEq(backingBefore - backingAfter, int256(100e6), "E1 USDC excluded from totalBackingSigned");
        assertEq(e2.totalOwed(), 0, "obligations not migrated");

        // Bob redeems after the swap; operator funds the (new) escrow's shortfall.
        uint256 bobId = _request(bob, 200e6);
        vm.prank(operator);
        vault.fundRedemptions(0);
        assertEq(usdc.balanceOf(address(e2)), 200e6);
        assertEq(e2.totalOwed(), 200e6);

        vm.warp(block.timestamp + 3 days + 1);

        // Alice (pre-swap request) is paid out of E2, consuming Bob's funding.
        vm.prank(alice);
        vault.claimRedeem(aliceId);
        assertEq(usdc.balanceOf(address(e2)), 100e6);
        assertEq(e2.totalOwed(), 100e6);

        // (a) shortfall understated: Bob is owed 200 but the escrow reports 0, so
        // fundRedemptions is a no-op.
        assertEq(e2.shortfall(), 0, "shortfall understated");
        uint256 vaultBal = usdc.balanceOf(address(vault));
        vm.prank(operator);
        vault.fundRedemptions(0);
        assertEq(usdc.balanceOf(address(vault)), vaultBal, "fundRedemptions returned early");

        // (b) Bob's matured claim reverts.
        vm.prank(bob);
        vm.expectRevert("RedeemEscrow: insufficient liquidity");
        vault.claimRedeem(bobId);

        // Even topping the escrow up with plenty of USDC does not help: totalOwed underflows.
        usdc.mint(address(e2), 1_000e6);
        vm.prank(bob);
        vm.expectRevert(stdError.arithmeticError);
        vault.claimRedeem(bobId);

        // Bob's USDM remains locked in the Vault, his request still open.
        (address owner,, uint256 amt) = vault.redeemRequests(bobId);
        assertEq(owner, bob);
        assertEq(amt, 200e6);

        // Old escrow USDC is stranded: only the Vault can move it, and every Vault
        // path now targets E2.
        assertEq(usdc.balanceOf(address(e1)), 100e6, "E1 USDC stranded");
        assertEq(e1.totalOwed(), 100e6, "E1 phantom obligation");
        vm.prank(admin);
        vm.expectRevert("RedeemEscrow: caller is not vault");
        e1.reclaimTo(admin, 100e6);
        // The Vault's only reclaim path targets E2, and E2's understated totalOwed
        // (100 while Bob is owed 200) lets the Operator pull USDC down to 100,
        // below Bob's 200 obligation (INV-3b floor broken); E1 is untouched.
        vm.prank(operator);
        vault.reclaimFromRedeemEscrow(1_000e6);
        assertEq(usdc.balanceOf(address(e2)), 100e6, "E2 drained below Bob's 200 obligation");
        assertEq(usdc.balanceOf(address(e1)), 100e6, "E1 still stranded");
    }
}
