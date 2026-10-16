pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {VulnerableUUPSImplementation} from "../src/VulnerableUUPSImplementation.sol";
import {SafeUUPSImplementation} from "../src/SafeUUPSImplementation.sol";


contract InitializationSecurityTest is Test {

    address attacker = address(0xBEEF);

    function test_VulnerableImplementation_CanBeInitializedByAttacker() public {
        VulnerableUUPSImplementation implementation =
            new VulnerableUUPSImplementation();

        vm.prank(attacker);

        implementation.initialize(attacker);

        assertEq(
            implementation.owner(),
            attacker
        );
    }

    function test_SafeImplementation_CannotBeInitializedByAttacker() public {
        SafeUUPSImplementation implementation =
            new SafeUUPSImplementation();

        vm.prank(attacker);

        vm.expectRevert();

        implementation.initialize(attacker);
    }
}
