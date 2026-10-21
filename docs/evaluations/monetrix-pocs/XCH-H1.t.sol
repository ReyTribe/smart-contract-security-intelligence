// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "../simulator/SimulatorBase.sol";
import {CoreSimulatorLib} from "@hyper-evm-lib/test/simulation/CoreSimulatorLib.sol";
import {PrecompileLib} from "@hyper-evm-lib/src/PrecompileLib.sol";
import {HLConstants} from "@hyper-evm-lib/src/common/HLConstants.sol";
import {MockCoreDepositWallet} from "../mocks/MockCoreDepositWallet.sol";

/// XCH-H1: outstandingL1Principal is decremented on EVM before the async SEND_ASSET
/// executes on HyperCore. Two bridgePrincipalFromL1 calls in the same EVM block both pass
/// the stale 0x801 balance check; HyperCore drops the second send (insufficient balance),
/// but the ledger was already reduced. Later, with principal back on L1 spot, neither
/// bridgePrincipalFromL1 nor emergencyBridgePrincipalFromL1 can fund the matured redemption.
contract XCH_H1 is SimulatorBase {
    address alice = address(0xA11CE);
    address bob = address(0xB0B);

    function setUp() public {
        vm.warp(1_750_000_000);
        setUpSimulator();
        // Real HyperCore does not revert the EVM tx when an L1 action fails: it drops it.
        CoreSimulatorLib.setRevertOnFailure(false);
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
    }

    /// External wrapper: a fresh call frame re-reads TIMESTAMP (avoids the optimizer
    /// caching block.timestamp across vm.warp inside one test function).
    function nb() external {
        CoreSimulatorLib.nextBlock();
    }

    function _spot() internal view returns (uint256) {
        return uint256(_readSpot(address(vault), USDC_TOKEN)) / 100; // 6dp
    }

    /// Common setup: 100k deposited and bridged; 60k idle on L1 spot, 40k deployed in hedge;
    /// alice and bob each request 50k redemption.
    function _scenario() internal returns (uint256 idA, uint256 idB) {
        usdc.mint(alice, 50_000e6);
        usdc.mint(bob, 50_000e6);
        _deposit(alice, 50_000e6);
        _deposit(bob, 50_000e6);

        vm.prank(operator);
        vault.keeperBridge(MonetrixVault.BridgeTarget.Vault);
        this.nb();
        // CoreDepositWallet credit (not modelled by simulator): 60k spot, 40k sits in the hedge.
        CoreSimulatorLib.forceSpotBalance(address(vault), 0, uint64(60_000e6 * 100));
        assertEq(vault.outstandingL1Principal(), 100_000e6);

        vm.startPrank(alice);
        usdm.approve(address(vault), 50_000e6);
        idA = vault.requestRedeem(50_000e6);
        vm.stopPrank();
        vm.startPrank(bob);
        usdm.approve(address(vault), 50_000e6);
        idB = vault.requestRedeem(50_000e6);
        vm.stopPrank();
        assertEq(vault.redemptionShortfall(), 100_000e6);
    }

    function test_XCH_H1_sameBlockDoubleBridge_strandsPrincipal() public {
        (uint256 idA, uint256 idB) = _scenario();

        // Block N: keeper sends two 50k principal bridges (retry / second batch: the
        // EVM shortfall has not moved yet). Both pass against the same stale 60k L1 read.
        vm.startPrank(operator);
        vault.bridgePrincipalFromL1(50_000e6);
        assertEq(vault.redemptionShortfall(), 100_000e6, "shortfall unchanged in-block");
        vault.bridgePrincipalFromL1(50_000e6);
        vm.stopPrank();
        assertEq(vault.outstandingL1Principal(), 0, "ledger fully debited");

        // Block N+1: HyperCore executes first send, drops the second (insufficient balance).
        this.nb();
        assertEq(usdc.balanceOf(address(vault)), 50_000e6, "only one send delivered");
        assertEq(_spot(), 10_000e6, "second send dropped on L1");

        vm.prank(operator);
        vault.fundRedemptions(0);
        assertEq(vault.redemptionShortfall(), 50_000e6);

        // Operator unwinds the hedge: 40k returns to spot -> 50k principal idle on L1.
        CoreSimulatorLib.forceSpotBalance(address(vault), 0, uint64(50_000e6 * 100));
        assertEq(_spot(), 50_000e6, "principal sits on L1");

        // No code-bounded route can bring it back.
        vm.prank(operator);
        vm.expectRevert("invalid bridge amount");
        vault.bridgePrincipalFromL1(1);
        vm.prank(admin);
        vm.expectRevert("invalid bridge amount");
        vault.emergencyBridgePrincipalFromL1(1);
        vm.prank(operator);
        vm.expectRevert("yield shortfall");
        vault.bridgeYieldFromL1(1);
        vm.warp(vm.getBlockTimestamp() + 7 hours);
        vm.prank(operator);
        vm.expectRevert("nothing to bridge");
        vault.keeperBridge(MonetrixVault.BridgeTarget.Vault);

        // Matured redemptions: first is paid, second cannot be funded.
        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.prank(alice);
        vault.claimRedeem(idA);
        assertEq(usdc.balanceOf(alice), 50_000e6);
        vm.prank(bob);
        vm.expectRevert("RedeemEscrow: insufficient liquidity");
        vault.claimRedeem(idB);
        assertEq(_spot(), 50_000e6, "bob's 50k principal stranded on L1");
    }

    /// Control: the same bridges in separate blocks. The second is caught by the
    /// _sendL1Bridge check until the hedge is unwound, then succeeds; both redeemers paid.
    function test_XCH_H1_control_separateBlocks() public {
        (uint256 idA, uint256 idB) = _scenario();

        vm.prank(operator);
        vault.bridgePrincipalFromL1(50_000e6);
        this.nb();
        vm.prank(operator);
        vault.fundRedemptions(0);
        assertEq(_spot(), 10_000e6);

        vm.prank(operator);
        vm.expectRevert("L1 USDC insufficient (unwind hedge or wait for settlement)");
        vault.bridgePrincipalFromL1(50_000e6);
        assertEq(vault.outstandingL1Principal(), 50_000e6, "ledger intact");

        CoreSimulatorLib.forceSpotBalance(address(vault), 0, uint64(50_000e6 * 100)); // hedge unwound
        vm.prank(operator);
        vault.bridgePrincipalFromL1(50_000e6);
        this.nb();
        vm.prank(operator);
        vault.fundRedemptions(0);

        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.prank(alice);
        vault.claimRedeem(idA);
        vm.prank(bob);
        vault.claimRedeem(idB);
        assertEq(usdc.balanceOf(alice), 50_000e6);
        assertEq(usdc.balanceOf(bob), 50_000e6);
        assertEq(_spot(), 0);
    }
}
