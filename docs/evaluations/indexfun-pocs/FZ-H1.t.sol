// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {SystemDeploy} from "./invariants/Base.sol";
import {IMarketController} from "../../src/Market/IMarketController.sol";

/// FZ-H1 (INV-05 / INV-06 break): in swap mode and in executeSingleOrder the trade fee is computed at the
/// token BUYER's rate but deducted from the token SELLER's proceeds. The buyer pays no fee at all and a seller
/// with a lower (preferential) rate pays the buyer's higher fee.
contract FZ_H1 is SystemDeploy {
    bytes32 constant Q = keccak256("FZ_H1");
    uint256 constant PK_A = 0xA11CE; // buyer, default 1% trade fee
    uint256 constant PK_B = 0xB0B; // market maker, preferential 0.1% trade fee
    uint256 constant PK_C = 0xC0C;
    uint256 constant PK_M = 0xDEAD;
    address alice;
    address bob;
    address carol;
    address matcherEOA;

    function setUp() public {
        _deploySystem();
        alice = vm.addr(PK_A);
        bob = vm.addr(PK_B);
        carol = vm.addr(PK_C);
        matcherEOA = vm.addr(PK_M);
        vm.prank(owner);
        controller.setAuthorizedMatcher(matcherEOA, true);
        vm.startPrank(matcherEOA);
        controller.setTreasury(treasury);
        controller.createMarket(Q, 2, 0, 0);
        controller.setTradeFeeRate(100); // 1% default
        controller.setUserTradeFeeRate(bob, 10); // 0.1% for the market maker
        vm.stopPrank();
        _fund(alice, 10_000e6);
        _fund(bob, 10_000e6);
        _fund(carol, 10_000e6);
    }

    function _fund(address u, uint256 amt) internal {
        usdc.mint(u, amt);
        vm.startPrank(u);
        usdc.approve(address(vault), amt);
        vault.depositCollateral(amt);
        vm.stopPrank();
    }

    function _o(address u, uint256 amt, uint256 price, bool isBuy, uint256 nonce)
        internal
        view
        returns (IMarketController.Order memory)
    {
        return IMarketController.Order(u, Q, 1, amt, price, nonce, block.timestamp + 1 days, isBuy);
    }

    function _match(uint256 pkB, IMarketController.Order memory b, uint256 pkS, IMarketController.Order memory s, uint256 f)
        internal
    {
        bytes memory bs = _sign(pkB, b);
        bytes memory ss = _sign(pkS, s);
        vm.prank(matcherEOA);
        controller.executeOrderMatch(b, s, bs, ss, f);
    }

    function test_FZ_H1_swapFeeChargedToSellerAtBuyersRate() public {
        // Bob acquires 1000 YES via a JIT trade with Carol (Carol buys NO side).
        _match(PK_B, _o(bob, 1000e6, 5000, true, 1), PK_C, _o(carol, 1000e6, 5000, false, 2), 1000e6);
        uint256 yes = positionTokens.getTokenId(market.getConditionId(oracle, Q, 2, 0), 1);
        assertEq(positionTokens.balanceOf(bob, yes), 1000e6);

        // Bob (0.1% fee tier) sells his 1000 YES to Alice (1% tier) at $0.60 -> swap mode.
        uint256 aBefore = vault.getAvailableBalance(alice);
        uint256 bBefore = vault.getAvailableBalance(bob);
        uint256 tBefore = vault.getAvailableBalance(treasury);
        _match(PK_A, _o(alice, 1000e6, 6000, true, 3), PK_B, _o(bob, 1000e6, 6000, false, 4), 1000e6);

        uint256 alicePaid = aBefore - vault.getAvailableBalance(alice);
        uint256 bobGot = vault.getAvailableBalance(bob) - bBefore;
        uint256 fee = vault.getAvailableBalance(treasury) - tBefore;

        // README: "Trade fee collected from buyer" / "Alice paid $656.50 total (including fee)"
        assertEq(fee, 6e6, "fee computed at buyer's 1% rate");
        assertEq(alicePaid, 600e6, "buyer paid NO fee (should be 606)");
        assertEq(bobGot, 594e6, "seller bore the buyer's fee");
        // Bob's own 0.1% fee would have been 0.6 USDC: he lost 5.4 USDC more than his own fee tier allows
        uint256 bobOwnFee = (600e6 * 10) / 10000;
        assertLt(bobGot, 600e6 - bobOwnFee, "INV-05: seller received less than price - own fee");
    }

    function test_FZ_H1_singleOrderSellerPaysMatchersFee() public {
        // Matcher sets itself a 1% rate (default), user Bob has 0.1%.
        _fund(matcherEOA, 10_000e6);
        _match(PK_B, _o(bob, 1000e6, 5000, true, 1), PK_C, _o(carol, 1000e6, 5000, false, 2), 1000e6);
        IMarketController.Order memory sell = _o(bob, 1000e6, 6000, false, 7);
        bytes memory sig = _sign(PK_B, sell);
        uint256 bBefore = vault.getAvailableBalance(bob);
        uint256 mBefore = vault.getAvailableBalance(matcherEOA);
        vm.prank(matcherEOA);
        controller.executeSingleOrder(sell, sig, 1000e6, matcherEOA);
        assertEq(mBefore - vault.getAvailableBalance(matcherEOA), 600e6, "token buyer (matcher) paid no fee");
        assertEq(vault.getAvailableBalance(bob) - bBefore, 594e6, "user-seller paid the matcher's 1% fee");
    }
}
