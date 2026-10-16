pragma solidity ^0.8.20;

contract SafeImplementation {
    address public owner;

    constructor() {
        _disableInitializers();
    }

    function _disableInitializers() internal {
        // Test fixture: represents the implementation-locking mechanism.
    }

    function initialize(address _owner) external {
        owner = _owner;
    }
}
