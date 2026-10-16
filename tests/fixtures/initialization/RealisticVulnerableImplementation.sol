pragma solidity ^0.8.20;

contract RealisticVulnerableImplementation {
    address public owner;

    function initialize(address _owner) external {
        owner = _owner;
    }

    function upgradeTo(address newImplementation) external {
        require(msg.sender == owner, "not owner");
        // Upgrade logic would normally live here.
        newImplementation;
    }
}
