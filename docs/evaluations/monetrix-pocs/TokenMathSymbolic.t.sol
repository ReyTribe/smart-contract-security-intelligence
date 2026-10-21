// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Test.sol";
import "../../../src/core/TokenMath.sol";

contract TokenMathHarness {
    function evmToL1(uint256 a) external pure returns (uint64) { return TokenMath.usdcEvmToL1Wei(a); }
    function l1ToEvm(uint64 a) external pure returns (uint256) { return TokenMath.usdcL1WeiToEvm(a); }
    function spotPerp(uint64 b, uint64 px, uint8 w, uint8 sz) external pure returns (uint256) {
        return TokenMath.spotNotionalUsdcFromPerpPx(b, px, w, sz);
    }
    function genToL1(uint256 a, int8 e) external pure returns (uint64) { return TokenMath.evmToL1Wei(a, e); }
    function genToEvm(uint64 a, int8 e) external pure returns (uint256) { return TokenMath.l1WeiToEvm(a, e); }
}

/// INV-09: unit conversions exact / round in the protocol-favourable direction, no silent truncation.
contract TokenMathSymbolic is Test {
    TokenMathHarness t = new TokenMathHarness();

    /// EVM 6dp -> L1 8dp -> EVM round-trips exactly for every amount that fits uint64 on L1.
    function check_INV_09_usdc_roundtrip(uint64 a) public view {
        vm.assume(uint256(a) * 100 <= type(uint64).max);
        uint64 l1 = t.evmToL1(a);
        assert(uint256(l1) == uint256(a) * 100);
        assert(t.l1ToEvm(l1) == a);
    }

    /// No silent truncation: an EVM amount whose L1 value overflows uint64 must revert.
    function check_INV_09_usdc_no_silent_truncation(uint128 a) public view {
        vm.assume(uint256(a) * 100 > type(uint64).max);
        try t.evmToL1(a) returns (uint64) {
            assert(false);
        } catch {}
    }

    /// L1 -> EVM floors (never credits more than held).
    function check_INV_09_l1ToEvm_floors(uint64 w) public view {
        uint256 e = t.l1ToEvm(w);
        assert(e * 100 <= w);
        assert((e + 1) * 100 > w);
    }

    /// Generic conversions with negative extra decimals: L1 -> EVM never over-credits.
    function check_INV_09_generic_no_overcredit(uint64 w) public view {
        uint256 e = t.genToEvm(w, -2);
        assert(e * 100 <= w);
    }

    /// Spot notional is monotone in balance (more tokens never value lower).
    function check_INV_09_spot_notional_monotone(uint16 b1, uint16 b2, uint16 px) public view {
        vm.assume(b1 <= b2);
        uint256 n1 = t.spotPerp(b1, px, 8, 3);
        uint256 n2 = t.spotPerp(b2, px, 8, 3);
        assert(n1 <= n2);
    }
}
