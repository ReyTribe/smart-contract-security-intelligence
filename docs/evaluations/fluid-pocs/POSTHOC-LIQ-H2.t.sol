// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.21;

import { MoneyMarketTest } from "../foundry/moneyMarket/main.sol";
import { LiquidateParams } from "../../contracts/protocols/moneyMarket/core/other/structs.sol";
import { FluidMoneyMarketError } from "../../contracts/protocols/moneyMarket/core/other/error.sol";

/// LIQ-H2 (INV-17 boundary): liquidating the whole debt of an unhealthy, adequately collateralised position
/// reverts. The debt position is deleted, _getHfInfo returns type(uint256).max for zero debt
/// (other/helpers.sol) and the post-liquidation check `hf > hfLimit_` (liquidateModule/main.sol:626) fails.
contract LIQ_H2 is MoneyMarketTest {
    address liq = makeAddr("liqH2Liquidator");
    uint256 constant HF_LIMIT_EXCEEDED = 301004; // ErrorTypes.LiquidateModule__HfLimitExceeded

    function _unhealthyPosition() internal returns (uint256 nftId) {
        _listUSDC();
        (nftId, ) = moneyMarket.operate{ value: 1 ether }(0, 0, abi.encode(1, 1, 1 ether)); // 1 ETH collateral
        moneyMarket.operate(nftId, 0, abi.encode(2, 2, 2600e6, address(this))); // borrow 2,600 USDC
        oracle.setPrice(NATIVE_TOKEN_ADDRESS, 3000 * 1e18); // HF = 3000*0.8/2600 = 0.92
        deal(address(USDC), liq, 100_000e6);
        vm.prank(liq);
        USDC.approve(address(moneyMarket), type(uint256).max);
    }

    function _liquidate(uint256 nftId, uint256 payback) internal returns (bool ok, bytes memory err) {
        vm.prank(liq);
        try moneyMarket.liquidate(
            LiquidateParams({ nftId: nftId, paybackPositionIndex: 2, withdrawPositionIndex: 1, to: liq, estimate: false,
                paybackData: abi.encode(payback) })
        ) {
            ok = true;
        } catch (bytes memory e) {
            err = e;
        }
    }

    function test_LIQ_H2_fullLiquidationReverts() public {
        uint256 nftId = _unhealthyPosition();
        bytes memory expected = abi.encodeWithSelector(FluidMoneyMarketError.selector, HF_LIMIT_EXCEEDED);

        // Seized collateral covers the whole debt plus penalty: $3,000 of ETH vs $2,600 debt.
        (bool okMax, bytes memory errMax) = _liquidate(nftId, type(uint256).max);
        assertFalse(okMax, "max-uint full liquidation should succeed but reverts");
        assertEq(errMax, expected, "reverts with HfLimitExceeded");

        (bool okExact, bytes memory errExact) = _liquidate(nftId, 2600e6 + 1);
        assertFalse(okExact, "exact-debt liquidation reverts too");
        assertEq(errExact, expected, "exact-debt: HfLimitExceeded");

        // Control: a partial liquidation of the same position succeeds, so eligibility is not the cause.
        uint256 ethBefore = liq.balance;
        (bool okPartial, ) = _liquidate(nftId, 1000e6);
        assertTrue(okPartial, "partial liquidation succeeds");
        assertGt(liq.balance, ethBefore, "liquidator received collateral");
    }
}
