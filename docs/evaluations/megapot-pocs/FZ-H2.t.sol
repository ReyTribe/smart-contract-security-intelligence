// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import { Test, console } from "forge-std/Test.sol";
import { JackpotHandler } from "./invariants/JackpotHandler.sol";
import { Jackpot } from "../../contracts/Jackpot.sol";
import { IJackpot } from "../../contracts/interfaces/IJackpot.sol";
import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// FZ-H2: emergencyRefundTickets refunds referred tickets at ticketPrice * (1 - referralFee) using the
/// LIVE global referralFee, while the referral fee actually charged at purchase (and already credited
/// to referrers) used the fee at purchase time. After a routine referralFee decrease, refunds +
/// credited referral fees exceed the USDC the tickets brought in, and the shortfall is taken from LP
/// capital: the last LP to emergency-withdraw cannot get its funds out.
contract FZ_H2 is Test {
    JackpotHandler h;
    Jackpot jackpot;
    IERC20 usdc;

    function setUp() public {
        h = new JackpotHandler(true, false);
        jackpot = h.jackpot();
        usdc = IERC20(address(h.usdc()));
    }

    function test_FZ_H2_liveReferralFeeRefundDrainsLPs() public {
        address buyer = h.buyers(0);
        address referrer = h.referrers(0);
        address[] memory refs = new address[](1);
        refs[0] = referrer;
        uint256[] memory split = new uint256[](1);
        split[0] = 1e18;

        // 200 referred tickets at 1 USDC with referralFee = 6.5%
        uint256 n = 200;
        IJackpot.Ticket[] memory t = new IJackpot.Ticket[](n);
        for (uint256 i = 0; i < n; i++) {
            uint8[] memory normals = new uint8[](5);
            for (uint256 j = 0; j < 5; j++) normals[j] = uint8(1 + j * 6 + (i + j) % 6);
            t[i] = IJackpot.Ticket({ normals: normals, bonusball: uint8(1 + i % 5) });
        }
        vm.prank(buyer);
        uint256[] memory ids = jackpot.buyTickets(t, buyer, refs, split, bytes32(0));
        uint256 credited = jackpot.referralFees(referrer);
        assertEq(credited, 13e6, "6.5% of 200 USDC credited to the referrer");

        // Owner lowers the referral fee (routine, applies to "future" purchases) and later an emergency is declared.
        vm.prank(address(h));
        jackpot.setReferralFee(0);
        vm.prank(address(h));
        jackpot.enableEmergencyMode();

        // Buyer refunds: gets the FULL ticket price, although 6.5% went to the referrer.
        uint256 b0 = usdc.balanceOf(buyer);
        vm.prank(buyer);
        jackpot.emergencyRefundTickets(ids);
        uint256 refunded = usdc.balanceOf(buyer) - b0;
        assertEq(refunded, 200e6, "refund at full price");

        vm.prank(referrer);
        jackpot.claimReferralFees();

        // LPs deposited 170,000 USDC; the jackpot now holds 13 USDC less than that.
        uint256 bal = usdc.balanceOf(address(jackpot));
        console.log("jackpot balance after refunds/referrals", bal);
        assertEq(bal, 170_000e6 - 13e6, "LP capital reduced by the referral fees paid twice");

        vm.prank(h.lps(0));
        jackpot.emergencyWithdrawLP();
        vm.prank(h.lps(1));
        jackpot.emergencyWithdrawLP();
        // last LP (20,000 USDC) cannot withdraw: insufficient balance
        vm.prank(h.lps(2));
        vm.expectRevert();
        jackpot.emergencyWithdrawLP();
        assertEq(usdc.balanceOf(address(jackpot)), 20_000e6 - 13e6);
    }
}
