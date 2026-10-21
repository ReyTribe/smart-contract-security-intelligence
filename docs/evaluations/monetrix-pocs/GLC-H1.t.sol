// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import "../Monetrix.t.sol";
import "../../src/core/ActionEncoder.sol";
import "../../src/core/PrecompileReader.sol";

/// @title GLC-H1 PoC: removeTradeableAsset with an open hedge
/// @notice Reuses the project's full-system setup (MonetrixV2Test: real Vault,
///         Accountant, Config, USDM, sUSDM behind proxies; mock HyperCore
///         precompiles via vm.etch; mock CoreWriter).
///
///         Scenario: 100k USDC deposited and bridged to L1. The Operator opens
///         a delta-neutral ETH hedge (spot 10 ETH @ $3,000 = $30k bought on
///         0x801, perp short on the perp account). The protocol has earned
///         $1,000 (bridged back to EVM). The Governor then routinely delists
///         ETH via `removeTradeableAsset(4)` while the hedge is still open.
///
///         Impact asserted:
///           - totalBackingSigned drops by exactly the spot leg ($30k);
///             surplus goes from +$1,000 to -$29,000.
///           - settle() reverts at Gate 3 ("no distributable surplus").
///           - closeHedge / repairHedge (both legs) revert for ETH, so the
///             Operator cannot unwind the orphaned position.
///         Control: identical position without the removal -> backing intact,
///         settle succeeds, closeHedge succeeds.
contract GLC_H1_Test is MonetrixV2Test {
    uint32 constant ETH_PERP = 4;
    uint32 constant ETH_SPOT_TOKEN = 221;
    uint32 constant ETH_PAIR_ASSET = 10151;

    uint8 constant ETH_WEI_DEC = 8;
    uint8 constant ETH_SZ_DEC = 4;

    uint256 constant DEPOSIT = 100_000e6;
    uint256 constant SPOT_LEG_USDC = 30_000e6; // 10 ETH @ $3,000
    uint256 constant EARNED = 1_000e6; // yield already bridged back to EVM
    uint256 constant PROPOSED_YIELD = 20e6; // under the 12% APR / 21h cap (~28.8 USDC)

    function _setupOpenHedge() internal {
        // Extra precompiles needed for spot-leg valuation (not etched by the base setUp).
        vm.etch(HyperCoreConstants.PRECOMPILE_TOKEN_INFO, address(new MockPrecompile()).code);
        vm.etch(HyperCoreConstants.PRECOMPILE_PERP_ASSET_INFO, address(new MockPrecompile()).code);
        vm.etch(HyperCoreConstants.CORE_WRITER, address(new MockCoreWriter()).code);

        // Governor lists ETH (mainnet-like indices used elsewhere in the suite).
        vm.prank(admin);
        config.addTradeableAsset(
            MonetrixConfig.TradeableAsset({perpIndex: ETH_PERP, spotIndex: ETH_SPOT_TOKEN, spotPairAssetId: ETH_PAIR_ASSET})
        );

        // 100k deposited and bridged to L1.
        _depositAs(user1, DEPOSIT);
        vm.warp(block.timestamp + 6 hours);
        vm.prank(operator);
        vault.keeperBridge(MonetrixVault.BridgeTarget.Vault);
        assertEq(usdc.balanceOf(address(vault)), 0, "all EVM USDC bridged");
        _syncPerpBacking();

        vm.prank(admin);
        accountant.initializeSettlement();

        // Operator opens the hedge through the code-bounded path.
        ActionEncoder.HedgeParams memory hp = ActionEncoder.HedgeParams({
            spotAsset: ETH_PAIR_ASSET,
            perpAsset: ETH_PERP,
            size: 10e8,
            spotPrice: 3000e8,
            perpPrice: 3000e8,
            cloid: 0,
            tif: uint8(3),
            spotReduceOnly: false,
            perpReduceOnly: false
        });
        vm.prank(operator);
        vault.executeHedge(1, hp);

        // ─ Mirror the resulting L1 state into the precompile mocks ─
        // Token/perp metadata for ETH.
        PrecompileReader.TokenInfo memory ti = PrecompileReader.TokenInfo({
            name: "UETH",
            spots: new uint64[](0),
            deployerTradingFeeShare: 0,
            deployer: address(0),
            evmContract: address(0),
            szDecimals: ETH_SZ_DEC,
            weiDecimals: ETH_WEI_DEC,
            evmExtraWeiDecimals: 0
        });
        MockPrecompile(payable(HyperCoreConstants.PRECOMPILE_TOKEN_INFO)).setResponse(
            abi.encode(ETH_SPOT_TOKEN), abi.encode(ti)
        );
        PrecompileReader.PerpAssetInfo memory pi = PrecompileReader.PerpAssetInfo({
            coin: "ETH",
            marginTableId: 0,
            szDecimals: ETH_SZ_DEC,
            maxLeverage: 25,
            onlyIsolated: false
        });
        MockPrecompile(payable(HyperCoreConstants.PRECOMPILE_PERP_ASSET_INFO)).setResponse(
            abi.encode(ETH_PERP), abi.encode(pi)
        );
        // Oracle: $3,000 → rawPx = 3000 * 10^(6-4) = 300_000.
        MockPrecompile(payable(HyperCoreConstants.PRECOMPILE_ORACLE_PX)).setResponse(
            abi.encode(ETH_PERP), abi.encode(uint64(300_000))
        );
        // Spot leg: 10 ETH (weiDecimals 8) on 0x801.
        MockPrecompile(payable(HyperCoreConstants.PRECOMPILE_SPOT_BALANCE)).setResponse(
            abi.encode(address(vault), uint64(ETH_SPOT_TOKEN)), abi.encode(uint64(10e8), uint64(0), uint64(0))
        );
        // Perp account: 100k - 30k spent on spot - 1k bridged back as yield + 1k earned = 70k
        // (short PnL is flat at entry price; earned funding already moved to EVM).
        MockPrecompile(payable(HyperCoreConstants.PRECOMPILE_ACCOUNT_MARGIN_SUMMARY)).setResponse(
            abi.encode(uint32(0), address(vault)),
            abi.encode(int64(int256(DEPOSIT - SPOT_LEG_USDC)), uint64(0), uint64(0), int64(0))
        );
        // Earned yield bridged back to the EVM Vault (bridgeYieldFromL1 analogue).
        usdc.mint(address(vault), EARNED);

        // Sanity: the hedge is fully counted: 70k perp + 30k spot + 1k EVM = 101k.
        assertEq(accountant.totalBackingSigned(), int256(DEPOSIT + EARNED), "pre: backing = 101k");
        assertEq(accountant.surplus(), int256(EARNED), "pre: surplus = +1k");

        vm.warp(block.timestamp + 21 hours);
    }

    function _closeParams() internal pure returns (ActionEncoder.CloseParams memory) {
        return ActionEncoder.CloseParams({
            positionId: 1,
            spotAsset: ETH_PAIR_ASSET,
            perpAsset: ETH_PERP,
            size: 10e8,
            spotPrice: 3000e8,
            perpPrice: 3000e8,
            cloid: 0,
            tif: uint8(3),
            spotReduceOnly: false,
            perpReduceOnly: true
        });
    }

    function _repairParams(uint32 asset, bool isPerp) internal pure returns (ActionEncoder.RepairParams memory) {
        return ActionEncoder.RepairParams({
            asset: asset,
            isPerp: isPerp,
            isBuy: isPerp, // buy back the short / sell the spot
            reduceOnly: true,
            size: 10e8,
            price: 3000e8,
            residualBps: 0,
            cloid: 0,
            tif: uint8(3)
        });
    }

    // ─────────────────────────── Control ───────────────────────────

    function test_GLCH1_control_noRemoval_backingIntact_settleAndCloseWork() public {
        _setupOpenHedge();

        int256 backing = accountant.totalBackingSigned();
        assertEq(backing, int256(DEPOSIT + EARNED), "control: backing counts spot leg");
        assertGt(accountant.distributableSurplus(), 0, "control: distributable > 0");

        // Settlement goes through.
        vm.prank(operator);
        vault.settle(PROPOSED_YIELD);
        assertEq(accountant.totalSettledYield(), PROPOSED_YIELD, "control: yield settled");

        // Operator can unwind the hedge and repair either leg.
        vm.prank(operator);
        vault.closeHedge(_closeParams());
        vm.prank(operator);
        vault.repairHedge(1, _repairParams(ETH_PERP, true));
        vm.prank(operator);
        vault.repairHedge(1, _repairParams(ETH_PAIR_ASSET, false));
    }

    // ─────────────────────────── Exploit path ───────────────────────────

    function test_GLCH1_removeWithOpenHedge_dropsSpotLeg_bricksSettle_and_blocksClose() public {
        _setupOpenHedge();

        int256 backingBefore = accountant.totalBackingSigned();
        int256 surplusBefore = accountant.surplus();

        // Governor routinely delists ETH while the Vault still holds the hedge.
        vm.prank(admin);
        config.removeTradeableAsset(ETH_PERP);

        // L1 state is unchanged: the Vault still holds 10 ETH on 0x801 and the short.
        int256 backingAfter = accountant.totalBackingSigned();
        emit log_named_int("backing before", backingBefore);
        emit log_named_int("backing after ", backingAfter);
        emit log_named_int("surplus before", surplusBefore);
        emit log_named_int("surplus after ", accountant.surplus());

        // (1) Backing drops by exactly the spot notional; the perp leg is still counted.
        assertEq(backingBefore - backingAfter, int256(SPOT_LEG_USDC), "backing dropped by spot leg");
        assertEq(accountant.surplus(), int256(EARNED) - int256(SPOT_LEG_USDC), "surplus = -29k");
        assertLt(accountant.distributableSurplus(), 0, "distributable negative");
        assertEq(accountant.totalBacking() < usdm.totalSupply(), true, "views report insolvency");

        // (2) Daily settlement is bricked at Gate 3 despite +1k real surplus.
        vm.prank(operator);
        vm.expectRevert("Accountant: no distributable surplus");
        vault.settle(PROPOSED_YIELD);

        // (3) The Operator cannot unwind the orphaned hedge through the bounded path.
        vm.prank(operator);
        vm.expectRevert("perp not whitelisted");
        vault.closeHedge(_closeParams());

        vm.prank(operator);
        vm.expectRevert("perp not whitelisted");
        vault.repairHedge(1, _repairParams(ETH_PERP, true));

        vm.prank(operator);
        vm.expectRevert("spot pair not wl");
        vault.repairHedge(1, _repairParams(ETH_PAIR_ASSET, false));

        // (4) The understatement grows as price rises: the uncounted spot leg
        //     gains while the counted short loses. ETH +10% -> short loses $3k.
        MockPrecompile(payable(HyperCoreConstants.PRECOMPILE_ORACLE_PX)).setResponse(
            abi.encode(ETH_PERP), abi.encode(uint64(330_000))
        );
        MockPrecompile(payable(HyperCoreConstants.PRECOMPILE_ACCOUNT_MARGIN_SUMMARY)).setResponse(
            abi.encode(uint32(0), address(vault)),
            abi.encode(int64(int256(DEPOSIT - SPOT_LEG_USDC - 3_000e6)), uint64(0), uint64(0), int64(0))
        );
        assertEq(
            accountant.totalBackingSigned(), backingAfter - 3_000e6, "measured backing keeps falling on a price rise"
        );
        // True economic backing is unchanged (delta-neutral): 67k perp + 33k spot + 1k EVM = 101k.
    }
}
