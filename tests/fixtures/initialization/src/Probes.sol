// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

import {Initializable} from "../lib/openzeppelin-contracts/contracts/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "../lib/openzeppelin-contracts/contracts/proxy/utils/UUPSUpgradeable.sol";

// Detector regression probes for PAT-004A. Ground truth is established by
// test/Probes.t.sol, independently of the scanner.

// SAFE: the implementation lock lives in a parent constructor.
abstract contract LockedBase is Initializable {
    constructor() {
        _disableInitializers();
    }
}

contract InheritedLockSafe is LockedBase, UUPSUpgradeable {
    address public owner;

    function initialize(address _owner) external initializer {
        owner = _owner;
    }

    function _authorizeUpgrade(address) internal view override {
        require(msg.sender == owner, "not owner");
    }
}

// VULNERABLE: UUPS and Initializable arrive through an intermediate base
// and nothing locks the implementation.
abstract contract MyUpgradeableBase is Initializable, UUPSUpgradeable {}

contract IndirectVulnerable is MyUpgradeableBase {
    address public owner;

    function initialize(address _owner) external initializer {
        owner = _owner;
    }

    function _authorizeUpgrade(address) internal view override {
        require(msg.sender == owner, "not owner");
    }
}
