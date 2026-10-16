// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {InheritedLockSafe, IndirectVulnerable} from "../src/Probes.sol";

contract ProbesGroundTruthTest is Test {
    address attacker = address(0xBEEF);

    function test_InheritedLockSafe_reverts() public {
        InheritedLockSafe implementation = new InheritedLockSafe();
        vm.prank(attacker);
        vm.expectRevert();
        implementation.initialize(attacker);
    }

    function test_IndirectVulnerable_initializable() public {
        IndirectVulnerable implementation = new IndirectVulnerable();
        vm.prank(attacker);
        implementation.initialize(attacker);
        assertEq(implementation.owner(), attacker);
    }
}
