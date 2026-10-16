// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {HelperLockSafe} from "../src/HelperLock.sol";

contract HelperLockGroundTruthTest is Test {
    function test_HelperLockSafe_reverts() public {
        HelperLockSafe implementation = new HelperLockSafe();
        vm.prank(address(0xBEEF));
        vm.expectRevert();
        implementation.initialize(address(0xBEEF));
    }
}
