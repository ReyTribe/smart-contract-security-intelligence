// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import { Test, console } from "forge-std/Test.sol";
import { JackpotHandler } from "./invariants/JackpotHandler.sol";
import { Jackpot } from "../../contracts/Jackpot.sol";
import { IJackpot } from "../../contracts/interfaces/IJackpot.sol";
import { ScaledEntropyProviderMock } from "../../contracts/mocks/ScaledEntropyProviderMock.sol";
import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// FZ-H1: once LP value exceeds lpPoolCap through ordinary positive earnings (the pool was filled
/// to the cap by a permissionless deposit), _setNewDrawingState sizes bonusballMax = 226 while
/// ballMax = 30, so ballMax + bonusballMax = 256. TicketComboTracker computes
/// `1 << (_bonusball + _tracker.normalMax)` in uint8 arithmetic: for bonusball 226 the sum 256
/// overflows and panics. Consequences: (1) bonusball 226 cannot be bought (the LP edge sizing
/// counts it), (2) if the entropy draws bonusball 226 the settlement callback reverts with a panic,
/// so the drawing stays locked and cannot settle with the delivered randomness.
contract FZ_H1 is Test {
    JackpotHandler h;
    Jackpot jackpot;

    function setUp() public {
        h = new JackpotHandler(false, false);
        jackpot = h.jackpot();
    }

    function _ticket(uint8 a, uint8 b, uint8 c, uint8 d, uint8 e, uint8 bonus) internal pure returns (IJackpot.Ticket[] memory t) {
        t = new IJackpot.Ticket[](1);
        uint8[] memory n = new uint8[](5);
        n[0] = a; n[1] = b; n[2] = c; n[3] = d; n[4] = e;
        t[0] = IJackpot.Ticket({ normals: n, bonusball: bonus });
    }

    function _settle(uint256 n0, uint256 n1, uint256 n2, uint256 n3, uint256 n4, uint256 bonus) internal {
        h.runJackpot(0);
        uint256[][] memory nums = new uint256[][](2);
        nums[0] = new uint256[](5);
        nums[0][0] = n0; nums[0][1] = n1; nums[0][2] = n2; nums[0][3] = n3; nums[0][4] = n4;
        nums[1] = new uint256[](1);
        nums[1][0] = bonus;
        h.entropy().randomnessCallback(nums);
    }

    function test_FZ_H1_bonusballOverflowBlocksSettlement() public {
        address lp = h.lps(0);
        address buyer = h.buyers(0);
        address buyer2 = h.buyers(1);
        address[] memory noRefs = new address[](0);
        uint256[] memory noSplit = new uint256[](0);

        // Drawing 1: LPs fill the pool exactly to lpPoolCap (a permissionless deposit), tickets sell normally.
        uint256 cap = h.lpManager().lpPoolCap();
        uint256 room = cap - h.lpManager().getLPDrawingState(1).lpPoolTotal - h.lpManager().getLPDrawingState(1).pendingDeposits;
        vm.prank(lp);
        jackpot.lpDeposit(room);
        vm.prank(buyer);
        jackpot.buyTickets(_ticket(1, 2, 3, 4, 5, 1), buyer, noRefs, noSplit, bytes32(0));
        vm.prank(buyer);
        jackpot.buyTickets(_ticket(6, 7, 8, 9, 10, 2), buyer, noRefs, noSplit, bytes32(0));
        _settle(20, 21, 22, 23, 24, 3); // nobody wins, LP value = cap + ticket revenue

        Jackpot.DrawingState memory ds = jackpot.getDrawingState(2);
        console.log("drawing 2 ballMax", ds.ballMax, "bonusballMax", ds.bonusballMax);
        assertEq(ds.ballMax, 30);
        assertEq(ds.bonusballMax, 226, "bonusballMax pushed past 255 - ballMax");

        // Drawing 2: bonusball 226 is a valid pick (<= bonusballMax) but buying it panics.
        IJackpot.Ticket[] memory t226 = _ticket(1, 2, 3, 4, 5, 226);
        vm.prank(buyer);
        vm.expectRevert(abi.encodeWithSignature("Panic(uint256)", 0x11));
        jackpot.buyTickets(t226, buyer, noRefs, noSplit, bytes32(0));
        // bonusball 225 still works
        vm.prank(buyer);
        jackpot.buyTickets(_ticket(1, 2, 3, 4, 5, 225), buyer, noRefs, noSplit, bytes32(0));

        // The entropy provider draws bonusball 226 (probability 1/226 per drawing): settlement reverts.
        h.runJackpot(0);
        uint256[][] memory nums = new uint256[][](2);
        nums[0] = new uint256[](5);
        nums[0][0] = 1; nums[0][1] = 2; nums[0][2] = 3; nums[0][3] = 4; nums[0][4] = 5;
        nums[1] = new uint256[](1);
        nums[1][0] = 226;
        ScaledEntropyProviderMock ent = h.entropy();
        vm.expectRevert(abi.encodeWithSignature("Panic(uint256)", 0x11));
        ent.randomnessCallback(nums);
        assertEq(jackpot.currentDrawingId(), 2, "drawing 2 could not settle");
        assertTrue(jackpot.getDrawingState(2).jackpotLock, "drawing 2 stays locked");

        // any other bonusball settles fine, showing the revert is specific to the overflowing bit
        nums[1][0] = 225;
        ent.randomnessCallback(nums);
        assertEq(jackpot.currentDrawingId(), 3);
    }
}
