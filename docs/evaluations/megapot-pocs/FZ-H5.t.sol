// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import { Test, console } from "forge-std/Test.sol";
import { BridgeHandler } from "./invariants/Bridge.inv.t.sol";
import { Jackpot } from "../../contracts/Jackpot.sol";
import { JackpotBridgeManager } from "../../contracts/JackpotBridgeManager.sol";
import { IJackpot } from "../../contracts/interfaces/IJackpot.sol";
import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// FZ-H5: JackpotBridgeManager.buyTickets charges the buyer jackpot.ticketPrice() (the GLOBAL price)
/// but Jackpot.buyTickets charges drawingState[current].ticketPrice (snapshotted at drawing start).
/// After a routine owner price increase (which by design only applies from the next drawing), every
/// bridge purchase in the current drawing over-charges the user; the difference is stranded in the
/// bridge forever (no sweep function) and an equal allowance to Jackpot is left behind. After a price
/// decrease, bridge purchases revert for the rest of the drawing.
contract FZ_H5 is Test {
    BridgeHandler b;
    Jackpot jackpot;
    JackpotBridgeManager bridge;
    IERC20 usdc;

    function setUp() public {
        b = new BridgeHandler(true);
        jackpot = b.jackpot();
        bridge = b.bridge();
        usdc = b.usdc();
    }

    function _tickets(uint256 n) internal pure returns (IJackpot.Ticket[] memory t) {
        t = new IJackpot.Ticket[](n);
        for (uint256 i = 0; i < n; i++) {
            uint8[] memory nn = new uint8[](5);
            for (uint256 j = 0; j < 5; j++) nn[j] = uint8(1 + j + i * 5);
            t[i] = IJackpot.Ticket({ normals: nn, bonusball: 1 });
        }
    }

    function test_FZ_H5_bridgeStrandsUsdcAfterPriceChange() public {
        address payer = b.payer();
        address user = b.users(0);

        // Owner raises the ticket price from 1 to 2 USDC for future drawings.
        vm.prank(address(b.h()));
        jackpot.setTicketPrice(2e6);
        assertEq(jackpot.getDrawingState(1).ticketPrice, 1e6, "current drawing keeps the 1 USDC price");

        uint256 p0 = usdc.balanceOf(payer);
        vm.prank(payer);
        bridge.buyTickets(_tickets(5), user, new address[](0), new uint256[](0), bytes32(0));
        uint256 charged = p0 - usdc.balanceOf(payer);
        console.log("user charged", charged);
        console.log("bridge stranded USDC", usdc.balanceOf(address(bridge)));
        assertEq(charged, 10e6, "bridge user charged the global price");
        assertEq(usdc.balanceOf(address(bridge)), 5e6, "5 USDC stranded in the bridge");
        assertEq(usdc.allowance(address(bridge), address(jackpot)), 5e6, "leftover allowance to Jackpot");

        // Price decrease: bridge purchases revert for the rest of the drawing.
        vm.prank(address(b.h()));
        jackpot.setTicketPrice(0.5e6);
        vm.prank(payer);
        vm.expectRevert();
        bridge.buyTickets(_tickets(1), user, new address[](0), new uint256[](0), bytes32(0));
    }
}
