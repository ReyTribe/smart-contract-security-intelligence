pragma solidity ^0.8.20;

contract VulnerableImplementation {
    address public owner;

    function initialize(address _owner) external {
        owner = _owner;
    }
}
