// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import { Test, console } from "forge-std/Test.sol";
import { JackpotHandler } from "./invariants/JackpotHandler.sol";
import { Jackpot } from "../../contracts/Jackpot.sol";
import { IJackpot } from "../../contracts/interfaces/IJackpot.sol";
import { IPayoutCalculator } from "../../contracts/interfaces/IPayoutCalculator.sol";
import { GuaranteedMinimumPayoutCalculator } from "../../contracts/GuaranteedMinimumPayoutCalculator.sol";
import { ScaledEntropyProviderMock } from "../../contracts/mocks/ScaledEntropyProviderMock.sol";
import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// FZ-H3: Jackpot.setPayoutCalculator swaps the calculator used both for settlement and for all
/// claims. (a) claimWinnings reads tierPayouts of PAST drawings from the new calculator (empty), so
/// unclaimed winners of settled drawings are paid 0 and their tickets burned; (b) the in-flight
/// drawing has no drawingTierInfo in the new calculator (setDrawingTierInfo ran on the old one), so
/// it settles with every tier payout = 0: winners get nothing and LPs keep the prize.
contract FZ_H3 is Test {
    JackpotHandler h;
    Jackpot jackpot;
    IERC20 usdc;
    ScaledEntropyProviderMock ent;

    function setUp() public {
        h = new JackpotHandler(true, true);
        jackpot = h.jackpot();
        usdc = IERC20(address(h.usdc()));
        ent = h.entropy();
    }

    function _one(uint8 a, uint8 b, uint8 c, uint8 d, uint8 e, uint8 bonus) internal pure returns (IJackpot.Ticket[] memory t) {
        t = new IJackpot.Ticket[](1);
        uint8[] memory n = new uint8[](5);
        n[0] = a; n[1] = b; n[2] = c; n[3] = d; n[4] = e;
        t[0] = IJackpot.Ticket({ normals: n, bonusball: bonus });
    }

    function _settle(uint256 bonus) internal {
        h.runJackpot(0);
        uint256[][] memory nums = new uint256[][](2);
        nums[0] = new uint256[](5);
        for (uint256 i = 0; i < 5; i++) nums[0][i] = i + 1;
        nums[1] = new uint256[](1);
        nums[1][0] = bonus;
        ent.randomnessCallback(nums);
    }

    function _newCalc() internal returns (GuaranteedMinimumPayoutCalculator) {
        uint256[12] memory w = [uint256(0), 0.17e18, 0, 0.13e18, 0.12e18, 0.05e18, 0.05e18, 0.02e18, 0.02e18, 0.01e18, 0.04e18, 0.39e18];
        bool[12] memory minTiers;
        for (uint256 i = 0; i < 12; i++) minTiers[i] = w[i] > 0;
        return new GuaranteedMinimumPayoutCalculator(IJackpot(address(jackpot)), 1e6, 0.2e18, minTiers, w);
    }

    function test_FZ_H3_calculatorSwapZeroesSettledAndInflightWinnings() public {
        address a = h.buyers(0);
        address b = h.buyers(1);
        address[] memory none = new address[](0);
        uint256[] memory ns = new uint256[](0);

        // Drawing 1: buyer A holds the jackpot ticket 1-2-3-4-5 + bonusball 1
        vm.prank(a);
        uint256[] memory idsA = jackpot.buyTickets(_one(1, 2, 3, 4, 5, 1), a, none, ns, bytes32(0));
        _settle(1);
        uint256 owedA = h.calc().getTierPayout(1, 11);
        console.log("drawing 1 jackpot payout", owedA);
        assertGt(owedA, 0);

        // Drawing 2: buyer B holds the same winning combination
        vm.prank(b);
        uint256[] memory idsB = jackpot.buyTickets(_one(1, 2, 3, 4, 5, 1), b, none, ns, bytes32(0));

        // Owner deploys a new, correctly configured calculator and switches to it mid-drawing.
        GuaranteedMinimumPayoutCalculator fresh = _newCalc();
        vm.prank(address(h));
        jackpot.setPayoutCalculator(IPayoutCalculator(address(fresh)));

        // (a) A claims a settled jackpot: paid 0, ticket burned
        uint256 a0 = usdc.balanceOf(a);
        vm.prank(a);
        jackpot.claimWinnings(idsA);
        assertEq(usdc.balanceOf(a) - a0, 0, "settled jackpot winner paid nothing");
        address nftAddr = address(h.nft());
        (bool exists,) = nftAddr.staticcall(abi.encodeWithSignature("ownerOf(uint256)", idsA[0]));
        assertFalse(exists, "ticket burned");

        // (b) drawing 2 settles through the new calculator with no tier info: all payouts 0
        _settle(1);
        for (uint256 i = 0; i < 12; i++) assertEq(fresh.getTierPayout(2, i), 0);
        uint256 b0 = usdc.balanceOf(b);
        vm.prank(b);
        jackpot.claimWinnings(idsB);
        assertEq(usdc.balanceOf(b) - b0, 0, "in-flight jackpot winner paid nothing");
    }
}
