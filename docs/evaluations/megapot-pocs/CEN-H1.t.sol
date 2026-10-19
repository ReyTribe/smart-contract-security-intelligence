// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Test.sol";
import {Jackpot} from "../../contracts/Jackpot.sol";
import {JackpotLPManager} from "../../contracts/JackpotLPManager.sol";
import {JackpotTicketNFT} from "../../contracts/JackpotTicketNFT.sol";
import {GuaranteedMinimumPayoutCalculator} from "../../contracts/GuaranteedMinimumPayoutCalculator.sol";
import {ScaledEntropyProvider} from "../../contracts/ScaledEntropyProvider.sol";
import {EntropyMock} from "../../contracts/mocks/EntropyMock.sol";
import {USDCMock} from "../../contracts/mocks/USDCMock.sol";
import {IJackpot} from "../../contracts/interfaces/IJackpot.sol";
import {IJackpotLPManager} from "../../contracts/interfaces/IJackpotLPManager.sol";
import {IJackpotTicketNFT} from "../../contracts/interfaces/IJackpotTicketNFT.sol";
import {IScaledEntropyProvider} from "../../contracts/interfaces/IScaledEntropyProvider.sol";
import {IPayoutCalculator} from "../../contracts/interfaces/IPayoutCalculator.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";

// CEN-H1: a routine setPayoutCalculator (to a correctly configured new
// GuaranteedMinimumPayoutCalculator) makes every unclaimed winning ticket of past
// drawings pay 0 and burns it; the USDC stays stuck in Jackpot.
contract CENH1Test is Test {
    Jackpot jp; JackpotLPManager lpm; JackpotTicketNFT nft; GuaranteedMinimumPayoutCalculator calc;
    ScaledEntropyProvider sep; EntropyMock em; USDCMock usdc;
    address alice = address(0xA11CE);
    uint256 jackpotTicket; uint256 fourMatchTicket;

    bool[12] tiers; uint256[12] w;

    function _newCalc() internal returns (GuaranteedMinimumPayoutCalculator) {
        return new GuaranteedMinimumPayoutCalculator(IJackpot(address(jp)), 1e6, 2e17, tiers, w);
    }

    function _deploy(uint256 lpAmount) internal {
        usdc = new USDCMock(1e30, "USDC", "USDC");
        em = new EntropyMock(1);
        sep = new ScaledEntropyProvider(address(em), address(0xBEEF));
        jp = new Jackpot(86400, 30, 5, 3e17, 2e17, 65e15, 5e16, 1e16, 1e6, 1e6, 5, 1000000);
        lpm = new JackpotLPManager(IJackpot(address(jp)));
        nft = new JackpotTicketNFT(IJackpot(address(jp)));
        for (uint i = 2; i < 12; i++) tiers[i] = true;
        w[11] = 5e17; w[10]=1e17; w[9]=1e17; w[8]=1e17; w[7]=5e16; w[6]=5e16; w[5]=5e16; w[4]=5e16;
        calc = _newCalc();
        jp.initialize(IERC20(address(usdc)), IJackpotLPManager(address(lpm)), IJackpotTicketNFT(address(nft)), IScaledEntropyProvider(address(sep)), IPayoutCalculator(address(calc)));
        jp.initializeLPDeposits(1e15);
        usdc.approve(address(jp), type(uint256).max);
        jp.lpDeposit(lpAmount);
        jp.initializeJackpot(block.timestamp + 100);
    }

    function _nums(uint8 a, uint8 b, uint8 c, uint8 d, uint8 e) internal pure returns (uint8[] memory n) {
        n = new uint8[](5); n[0]=a; n[1]=b; n[2]=c; n[3]=d; n[4]=e;
    }

    // Buys alice a jackpot ticket {1,2,3,4,5}+1 and a 4-match ticket {1,2,3,4,6}+2, plus filler,
    // then settles drawing 1 with winning numbers {1,2,3,4,5} bonusball 1 delivered by the entropy provider.
    function _playAndSettleDrawing1() internal {
        IJackpot.Ticket[] memory t = new IJackpot.Ticket[](4);
        t[0] = IJackpot.Ticket(_nums(1,2,3,4,5), 1);
        t[1] = IJackpot.Ticket(_nums(1,2,3,4,6), 2);
        t[2] = IJackpot.Ticket(_nums(10,11,12,13,14), 3);
        t[3] = IJackpot.Ticket(_nums(20,21,22,23,24), 4);
        uint256[] memory ids = jp.buyTickets(t, alice, new address[](0), new uint256[](0), bytes32(0));
        jackpotTicket = ids[0]; fourMatchTicket = ids[1];

        vm.warp(block.timestamp + 200);
        vm.deal(address(this), 10 ether);
        jp.runJackpot{value: 1 ether}();
        uint256[][] memory r = new uint256[][](2);
        r[0] = new uint256[](5); r[0][0]=1; r[0][1]=2; r[0][2]=3; r[0][3]=4; r[0][4]=5;
        r[1] = new uint256[](1); r[1][0] = 1;
        vm.prank(address(sep)); // the configured entropy provider delivers the scaled randomness
        jp.scaledEntropyCallback(bytes32(0), r, "");
        assertEq(jp.currentDrawingId(), 2, "drawing 1 settled");
    }

    function _claim(uint256 id) internal returns (uint256 paid) {
        uint256 b = usdc.balanceOf(alice);
        uint256[] memory ids = new uint256[](1); ids[0] = id;
        vm.prank(alice);
        jp.claimWinnings(ids);
        paid = usdc.balanceOf(alice) - b;
    }

    // Control: without a calculator swap, both winners are paid their tier payout.
    function test_control_claimWithoutSwapPays() public {
        _deploy(1_400_000e6);
        _playAndSettleDrawing1();
        uint256[] memory q = new uint256[](2); q[0] = jackpotTicket; q[1] = fourMatchTicket;
        uint256[] memory tier = jp.getTicketTierIds(q);
        uint256 x11 = calc.getTierPayout(1, tier[0]);
        uint256 x8 = calc.getTierPayout(1, tier[1]);
        emit log_named_uint("jackpot tier", tier[0]);
        emit log_named_uint("jackpot payout", x11);
        emit log_named_uint("4-match tier", tier[1]);
        emit log_named_uint("4-match payout", x8);
        assertGt(x11, 0); assertGt(x8, 0);
        // No referrer: referralWinShare of the payout goes to LP earnings, the rest to the winner.
        uint256 rws = jp.getDrawingState(1).referralWinShare;
        assertEq(_claim(jackpotTicket), x11 - x11 * rws / 1e18, "jackpot paid");
        assertEq(_claim(fourMatchTicket), x8 - x8 * rws / 1e18, "4-match paid");
    }

    // Attack/impact: owner performs a routine calculator upgrade; past winners then claim and get 0.
    function test_swapZeroesPastWinnings() public {
        _deploy(1_400_000e6);
        _playAndSettleDrawing1();
        uint256[] memory q = new uint256[](2); q[0] = jackpotTicket; q[1] = fourMatchTicket;
        uint256[] memory tier = jp.getTicketTierIds(q);
        uint256 x11 = calc.getTierPayout(1, tier[0]);
        uint256 x8 = calc.getTierPayout(1, tier[1]);
        assertGt(x11, 0); assertGt(x8, 0);

        // Routine owner action: identical, correctly configured new calculator.
        GuaranteedMinimumPayoutCalculator c2 = _newCalc();
        jp.setPayoutCalculator(IPayoutCalculator(address(c2)));
        assertEq(c2.getTierPayout(1, tier[0]), 0, "new calculator has no record of drawing 1");

        uint256 jpBalBefore = usdc.balanceOf(address(jp));
        uint256 paidJ = _claim(jackpotTicket);
        uint256 paid4 = _claim(fourMatchTicket);
        emit log_named_uint("jackpot owed", x11);
        emit log_named_uint("jackpot paid after swap", paidJ);
        emit log_named_uint("4-match owed", x8);
        emit log_named_uint("4-match paid after swap", paid4);
        assertEq(paidJ, 0, "jackpot winner paid 0");
        assertEq(paid4, 0, "4-match winner paid 0");
        assertEq(usdc.balanceOf(address(jp)), jpBalBefore, "USDC stays in Jackpot");

        // Tickets were burned: switching back to the old calculator cannot help.
        vm.expectRevert();
        IERC721(address(nft)).ownerOf(jackpotTicket);
        jp.setPayoutCalculator(IPayoutCalculator(address(calc)));
        uint256[] memory ids = new uint256[](1); ids[0] = jackpotTicket;
        vm.prank(alice);
        vm.expectRevert();
        jp.claimWinnings(ids);
        assertGe(usdc.balanceOf(address(jp)), x11 + x8, "owed prizes stranded in Jackpot");
    }

    receive() external payable {}
}
