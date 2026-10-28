// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {SystemDeploy} from "./invariants/Base.sol";
import {IMarketController} from "../../src/Market/IMarketController.sol";

/// FZ-H3 (INV-14 break, dust): buyerPayment = floor(fill*price/1e4) per fill, the seller pays fill - that.
/// Splitting an order into partial fills shifts up to 1 unit per fill from buyer to seller and drives the
/// buyer's payment (and both fees) to 0 on tiny fills.
contract FZ_H3 is SystemDeploy {
    bytes32 constant Q = keccak256("FZ_H3");
    uint256 constant PK_A = 0xA11CE;
    uint256 constant PK_B = 0xB0B;
    uint256 constant PK_M = 0xDEAD;
    address alice;
    address bob;
    address matcherEOA;

    function setUp() public {
        _deploySystem();
        alice = vm.addr(PK_A);
        bob = vm.addr(PK_B);
        matcherEOA = vm.addr(PK_M);
        vm.prank(owner);
        controller.setAuthorizedMatcher(matcherEOA, true);
        vm.startPrank(matcherEOA);
        controller.setTreasury(treasury);
        controller.createMarket(Q, 2, 0, 0);
        controller.setTradeFeeRate(100);
        vm.stopPrank();
        for (uint256 i = 0; i < 2; i++) {
            address u = i == 0 ? alice : bob;
            usdc.mint(u, 1_000e6);
            vm.startPrank(u);
            usdc.approve(address(vault), 1_000e6);
            vault.depositCollateral(1_000e6);
            vm.stopPrank();
        }
    }

    function test_FZ_H3_splitFillsShiftCostToSeller() public {
        // shrunk fuzz counterexample: x = 9999, y = 3210, price = 2812
        uint256 x = 9999;
        uint256 y = 3210;
        IMarketController.Order memory b = IMarketController.Order(alice, Q, 1, x + y, 2812, 1, block.timestamp + 1 days, true);
        IMarketController.Order memory s = IMarketController.Order(bob, Q, 1, x + y, 2812, 2, block.timestamp + 1 days, false);
        bytes memory bs = _sign(PK_A, b);
        bytes memory ss = _sign(PK_B, s);

        uint256 a0 = vault.getAvailableBalance(alice);
        uint256 snap = vm.snapshotState();
        vm.prank(matcherEOA);
        controller.executeOrderMatch(b, s, bs, ss, x + y);
        uint256 oneShot = a0 - vault.getAvailableBalance(alice);
        vm.revertToState(snap);
        vm.startPrank(matcherEOA);
        controller.executeOrderMatch(b, s, bs, ss, x);
        controller.executeOrderMatch(b, s, bs, ss, y);
        vm.stopPrank();
        uint256 split = a0 - vault.getAvailableBalance(alice);
        assertEq(oneShot, 3714 + 37); // floor(13209*2812/1e4) + 1% fee
        assertEq(split, 2811 + 902 + 28 + 9, "buyer pays 1 unit less when the fill is split");
        assertLt(split, oneShot);
    }

    function test_FZ_H3_tinyFillsAreFreeForBuyer() public {
        IMarketController.Order memory b = IMarketController.Order(alice, Q, 1, 100, 9999, 3, block.timestamp + 1 days, true);
        IMarketController.Order memory s = IMarketController.Order(bob, Q, 1, 100, 9999, 4, block.timestamp + 1 days, false);
        bytes memory bs = _sign(PK_A, b);
        bytes memory ss = _sign(PK_B, s);
        uint256 a0 = vault.getAvailableBalance(alice);
        uint256 b0 = vault.getAvailableBalance(bob);
        vm.startPrank(matcherEOA);
        for (uint256 i = 0; i < 10; i++) controller.executeOrderMatch(b, s, bs, ss, 1);
        vm.stopPrank();
        bytes32 cid = market.getConditionId(oracle, Q, 2, 0);
        assertEq(positionTokens.balanceOf(alice, positionTokens.getTokenId(cid, 1)), 10);
        assertEq(a0 - vault.getAvailableBalance(alice), 0, "buyer got 10 YES at $0.9999 for free");
        assertEq(b0 - vault.getAvailableBalance(bob), 10, "seller paid the whole collateral");
    }
}
