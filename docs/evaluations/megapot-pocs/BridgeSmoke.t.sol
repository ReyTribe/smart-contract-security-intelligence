// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;
import { Test, console } from "forge-std/Test.sol";
import { BridgeHandler } from "./Bridge.inv.t.sol";
contract BridgeSmoke is Test {
    function test_bridgeHandlerProgress() public {
        BridgeHandler b = new BridgeHandler(false);
        for (uint256 i = 0; i < 40; i++) {
            b.buy(i, 4, i * 7);
            b.settle(i * 3 + 1);
            b.claimWinnings(i, i);
            b.claimTickets(i + 1, i, i);
        }
        console.log("buy", b.calls("buy.ok"), "settle", b.calls("settle.ok"));
        console.log("claim", b.calls("claim.ok"), "claimTickets", b.calls("claimTickets.ok"));
        assertEq(b.violations(17), 0, b.violationMsg(17));
        assertGt(b.calls("claim.ok"), 0);
    }
}
