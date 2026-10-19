// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import { Test, console } from "forge-std/Test.sol";
import { JackpotHandler } from "./invariants/JackpotHandler.sol";
import { Jackpot } from "../../contracts/Jackpot.sol";
import { IJackpot } from "../../contracts/interfaces/IJackpot.sol";
import { ScaledEntropyProviderMock } from "../../contracts/mocks/ScaledEntropyProviderMock.sol";
import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// FZ-H4: emergencyRefundTickets refunds current-drawing tickets without reducing
/// drawingState.lpEarnings, and scaledEntropyCallback is not blocked in emergency mode. If emergency
/// mode is enabled while a runJackpot entropy request is pending, ticket holders refund, then the
/// pending callback settles the drawing and credits the already-refunded ticket revenue to LPs again
/// (postDrawLpValue = lpPoolTotal + lpEarnings - ...). The accumulator is inflated beyond the USDC held,
/// so LP emergency withdrawals exceed the balance and the last LP cannot withdraw.
contract FZ_H4 is Test {
    JackpotHandler h;
    Jackpot jackpot;
    IERC20 usdc;
    ScaledEntropyProviderMock ent;

    function setUp() public {
        h = new JackpotHandler(true, false);
        jackpot = h.jackpot();
        usdc = IERC20(address(h.usdc()));
        ent = h.entropy();
    }

    function test_FZ_H4_refundThenPendingSettlementDoubleCountsRevenue() public {
        address buyer = h.buyers(0);
        address[] memory none = new address[](0);
        uint256[] memory ns = new uint256[](0);

        // 200 distinct tickets using normals 1..15, bonusball 1 (no referrers)
        uint256 n = 200;
        IJackpot.Ticket[] memory t = new IJackpot.Ticket[](n);
        uint256 k;
        for (uint8 a = 1; a <= 11 && k < n; a++)
            for (uint8 b = a + 1; b <= 12 && k < n; b++)
                for (uint8 c = b + 1; c <= 13 && k < n; c++)
                    for (uint8 d = c + 1; d <= 14 && k < n; d++)
                        for (uint8 e = d + 1; e <= 15 && k < n; e++) {
                            uint8[] memory nn = new uint8[](5);
                            nn[0] = a; nn[1] = b; nn[2] = c; nn[3] = d; nn[4] = e;
                            t[k++] = IJackpot.Ticket({ normals: nn, bonusball: 1 });
                        }
        vm.prank(buyer);
        uint256[] memory ids = jackpot.buyTickets(t, buyer, none, ns, bytes32(0));
        assertEq(usdc.balanceOf(address(jackpot)), 170_200e6);

        // keeper runs the due drawing: entropy request pending
        h.runJackpot(0);
        assertTrue(jackpot.getDrawingState(1).jackpotLock);

        // owner declares an emergency while the request is pending; buyer refunds every ticket
        vm.prank(address(h));
        jackpot.enableEmergencyMode();
        vm.prank(buyer);
        jackpot.emergencyRefundTickets(ids);
        assertEq(usdc.balanceOf(address(jackpot)), 170_000e6, "refunds paid out");
        assertEq(jackpot.getDrawingState(1).lpEarnings, 200e6, "lpEarnings still counts refunded revenue");

        // the pending Pyth callback arrives and settles anyway (no winners: numbers 26..30, bonusball 2)
        uint256[][] memory nums = new uint256[][](2);
        nums[0] = new uint256[](5);
        for (uint256 i = 0; i < 5; i++) nums[0][i] = 26 + i;
        nums[1] = new uint256[](1);
        nums[1][0] = 2;
        ent.randomnessCallback(nums);
        assertEq(jackpot.currentDrawingId(), 2, "settled during emergency mode");

        uint256 acc1 = h.lpManager().drawingAccumulator(1);
        uint256 lpValue = 170_000e6 * acc1 / 1e18;
        uint256 bal = usdc.balanceOf(address(jackpot));
        console.log("LP claim value", lpValue);
        console.log("jackpot balance", bal);
        assertGt(lpValue, bal + 190e6, "LP claims exceed balance by ~the refunded revenue");

        vm.prank(h.lps(0));
        jackpot.emergencyWithdrawLP();
        vm.prank(h.lps(1));
        jackpot.emergencyWithdrawLP();
        vm.prank(h.lps(2));
        vm.expectRevert();
        jackpot.emergencyWithdrawLP();
    }
}
