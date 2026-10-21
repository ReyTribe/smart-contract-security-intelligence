// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "../simulator/SimulatorBase.sol";
import {CoreSimulatorLib} from "@hyper-evm-lib/test/simulation/CoreSimulatorLib.sol";
import {PrecompileLib} from "@hyper-evm-lib/src/PrecompileLib.sol";
import {HLConstants} from "@hyper-evm-lib/src/common/HLConstants.sol";
import {MockCoreDepositWallet} from "../mocks/MockCoreDepositWallet.sol";

/// WDR-H1: settle() pays yield out of Vault EVM USDC (fresh deposit principal) while the
/// realized profit stays on L1. keeperBridge then records only what left the Vault, so
/// outstandingL1Principal < L1 USDC owed to holders. In a full redemption, the last
/// claimant's USDC sits on L1 with no code-bounded route back to EVM.
contract WDR_H1 is SimulatorBase {
    address alice = address(0xA11CE);
    address bob = address(0xB0B);
    uint256 constant PROFIT = 1_000e6;

    function setUp() public {
        vm.warp(1_750_000_000);
        setUpSimulator();
        PrecompileLib.TokenInfo memory usdcInfo = PrecompileLib.TokenInfo({
            name: "USDC",
            spots: new uint64[](0),
            deployerTradingFeeShare: 0,
            deployer: address(0),
            evmContract: address(usdc),
            szDecimals: 8,
            weiDecimals: 8,
            evmExtraWeiDecimals: -2
        });
        hyperCore.registerTokenInfo(0, usdcInfo);
        MockCoreDepositWallet w = new MockCoreDepositWallet(address(usdc));
        vm.etch(HLConstants.CORE_DEPOSIT_WALLET, address(w).code);
        vm.startPrank(admin);
        accountant.setMinSettlementInterval(1 hours);
        accountant.initializeSettlement();
        vm.stopPrank();
    }

    /// External wrapper: a fresh call frame re-reads TIMESTAMP (avoids the optimizer
    /// caching block.timestamp across vm.warp inside one test function).
    function nb() external {
        CoreSimulatorLib.nextBlock();
    }

    function _spot() internal view returns (uint256) {
        return uint256(_readSpot(address(vault), USDC_TOKEN)) / 100;
    }

    function _keeperBridge() internal {
        vm.warp(vm.getBlockTimestamp() + 7 hours);
        uint256 amt = vault.netBridgeable();
        vm.prank(operator);
        vault.keeperBridge(MonetrixVault.BridgeTarget.Vault);
        this.nb();
        // CoreDepositWallet L1 credit (not modelled by the simulator)
        CoreSimulatorLib.forceSpotBalance(address(vault), 0, uint64((_spot() + amt) * 100));
    }

    function _redeemAll() internal returns (uint256 idA, uint256 idB) {
        uint256 a = usdm.balanceOf(alice);
        uint256 b = usdm.balanceOf(bob);
        vm.startPrank(alice);
        usdm.approve(address(vault), a);
        idA = vault.requestRedeem(a);
        vm.stopPrank();
        vm.startPrank(bob);
        usdm.approve(address(vault), b);
        idB = vault.requestRedeem(b);
        vm.stopPrank();
    }

    function test_WDR_H1_yieldFromDepositUsdc_strandsLastRedeemer() public {
        usdc.mint(alice, 1_000_000e6);
        _deposit(alice, 1_000_000e6);
        _keeperBridge();
        assertEq(vault.outstandingL1Principal(), 1_000_000e6);

        // Strategy realizes 1,000 USDC profit on L1.
        CoreSimulatorLib.forceSpotBalance(address(vault), 0, uint64((_spot() + PROFIT) * 100));

        // Bob deposits; operator settles the yield out of Bob's deposit USDC (allowed by settle()).
        usdc.mint(bob, 500_000e6);
        _deposit(bob, 500_000e6);
        vm.warp(vm.getBlockTimestamp() + 30 days);
        vm.startPrank(operator);
        vault.settle(PROFIT);
        vault.distributeYield();
        vm.stopPrank();

        _keeperBridge();
        uint256 supply = usdm.totalSupply();
        assertEq(supply, 1_500_000e6);
        assertEq(_spot(), 1_500_000e6, "L1 holds full backing");
        assertEq(vault.outstandingL1Principal(), 1_499_000e6, "ledger short by settled yield");

        (uint256 idA, uint256 idB) = _redeemAll();
        assertEq(vault.redemptionShortfall(), 1_500_000e6);

        uint256 out = vault.outstandingL1Principal();
        vm.prank(operator);
        vault.bridgePrincipalFromL1(out);
        this.nb();
        vm.prank(operator);
        vault.fundRedemptions(0);
        assertEq(vault.redemptionShortfall(), PROFIT);
        assertEq(_spot(), PROFIT, "gap still on L1");

        vm.prank(operator);
        vm.expectRevert("invalid bridge amount");
        vault.bridgePrincipalFromL1(1);
        vm.prank(admin);
        vm.expectRevert("invalid bridge amount");
        vault.emergencyBridgePrincipalFromL1(1);
        assertEq(vault.yieldShortfall(), 0, "surplus is zero");
        vm.prank(operator);
        vm.expectRevert("yield shortfall");
        vault.bridgeYieldFromL1(1);

        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.prank(alice);
        vault.claimRedeem(idA);
        assertEq(usdc.balanceOf(alice), 1_000_000e6);
        vm.prank(bob);
        vm.expectRevert("RedeemEscrow: insufficient liquidity");
        vault.claimRedeem(idB);
        assertEq(_spot(), PROFIT, "bob's last 1,000 USDC stranded on L1");
    }

    /// Control: same economics, but yield is first bridged from L1 via bridgeYieldFromL1 and
    /// settled from that; outstandingL1Principal tracks L1 principal and everyone is paid.
    function test_WDR_H1_control_yieldBridgedFromL1() public {
        usdc.mint(alice, 1_000_000e6);
        _deposit(alice, 1_000_000e6);
        _keeperBridge();
        CoreSimulatorLib.forceSpotBalance(address(vault), 0, uint64((_spot() + PROFIT) * 100));

        vm.prank(operator);
        vault.bridgeYieldFromL1(PROFIT);
        this.nb();
        vm.warp(vm.getBlockTimestamp() + 30 days);
        vm.startPrank(operator);
        vault.settle(PROFIT);
        vault.distributeYield();
        vm.stopPrank();

        usdc.mint(bob, 500_000e6);
        _deposit(bob, 500_000e6);
        _keeperBridge();
        assertEq(vault.outstandingL1Principal(), 1_500_000e6);
        assertEq(_spot(), 1_500_000e6);

        (uint256 idA, uint256 idB) = _redeemAll();
        vm.prank(operator);
        vault.bridgePrincipalFromL1(1_500_000e6);
        this.nb();
        vm.prank(operator);
        vault.fundRedemptions(0);

        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.prank(alice);
        vault.claimRedeem(idA);
        vm.prank(bob);
        vault.claimRedeem(idB);
        assertEq(usdc.balanceOf(alice), 1_000_000e6);
        assertEq(usdc.balanceOf(bob), 500_000e6);
        assertEq(_spot(), 0);
    }
}
