// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import { DebtToken } from "../../contracts/lendingPool/tokens/DebtToken.sol";
import { VaultLogic } from "../../contracts/vault/libraries/VaultLogic.sol";
import { TestDeployer } from "../deploy/TestDeployer.sol";
import { console } from "forge-std/console.sol";

/// GLC-H2: pausing an asset in the Vault (CapToken.pauseAsset) freezes Lender.repay and Lender.liquidate
/// for that asset, because BorrowLogic.realizeRestakerInterest (run first in repay) calls
/// IVault.borrow(asset, realized, delegation) whenever accrued restaker interest > 0, and
/// VaultLogic.borrow is `whenNotPaused($, asset)`. VaultLogic.repay intentionally has no per-asset pause check.
contract GLC_H2_Test is TestDeployer {
    address agent;
    DebtToken debtToken;

    // Mock backing network: the Sepolia fork RPC used by the default harness is unavailable.
    function useMockBackingNetwork() internal pure override returns (bool) {
        return true;
    }

    function setUp() public {
        _deployCapTestEnvironment();
        _initTestVaultLiquidity(usdVault);

        agent = _getRandomAgent();

        debtToken = DebtToken(usdVault.debtTokens[_getAssetIndex(usdVault, address(usdc))]);
    }

    function _borrowAndPause() internal {
        vm.prank(agent);
        lender.borrow(address(usdc), 3000e6, agent);
        assertEq(usdc.balanceOf(agent), 3000e6);

        // restaker interest accrues (agent has restakerRate > 0 per TestDeployer)
        _timeTravel(1 hours);
        assertGt(lender.accruedRestakerInterest(agent, address(usdc)), 0, "restaker interest accrued");

        // designed incident response: vault_config_admin pauses USDC in the vault (e.g. depeg)
        vm.prank(env.users.vault_config_admin);
        cUSD.pauseAsset(address(usdc));
        assertTrue(cUSD.paused(address(usdc)));
    }

    function test_GLC_H2_repay_blocked_by_vault_asset_pause() public {
        _borrowAndPause();

        // 1) Lender.repay reverts with VaultLogic.AssetPaused (from Vault.borrow inside realizeRestakerInterest)
        deal(address(usdc), agent, 10_000e6);
        vm.startPrank(agent);
        usdc.approve(address(lender), type(uint256).max);
        uint256 debtBefore = debtToken.balanceOf(agent);
        try lender.repay(address(usdc), debtBefore, agent) {
            fail();
        } catch (bytes memory reason) {
            console.log("repay revert reason:");
            console.logBytes(reason);
            assertEq(reason, abi.encodeWithSelector(VaultLogic.AssetPaused.selector, address(usdc)));
        }
        vm.stopPrank();

        // Third party repay also blocked
        deal(address(usdc), env.testUsers.liquidator, 10_000e6);
        vm.startPrank(env.testUsers.liquidator);
        usdc.approve(address(lender), type(uint256).max);
        vm.expectRevert(abi.encodeWithSelector(VaultLogic.AssetPaused.selector, address(usdc)));
        lender.repay(address(usdc), 1000e6, agent);
        vm.stopPrank();

        // 2) Vault.repay on its own is designed to ignore the per-asset pause
        //    (VaultLogic.repay has only updateIndex, no whenNotPaused($, asset)).
        {
            uint256 snap = vm.snapshotState();
            deal(address(usdc), address(lender), 100e6);
            uint256 tbBefore = cUSD.totalBorrows(address(usdc));
            vm.startPrank(address(lender));
            usdc.approve(address(cUSD), 100e6);
            cUSD.repay(address(usdc), 100e6); // succeeds while asset paused
            vm.stopPrank();
            assertEq(cUSD.totalBorrows(address(usdc)), tbBefore - 100e6, "Vault.repay works while paused");
            vm.revertToState(snap);
        }

        // 3) Debt keeps compounding during the pause, agent cannot stop it
        _timeTravel(30 days);
        assertGt(debtToken.balanceOf(agent) + lender.accruedRestakerInterest(agent, address(usdc)), debtBefore);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(VaultLogic.AssetPaused.selector, address(usdc)));
        lender.repay(address(usdc), 10_000e6, agent);

        // Control: unpause -> repay succeeds and clears the debt
        vm.prank(env.users.vault_config_admin);
        cUSD.unpauseAsset(address(usdc));
        vm.startPrank(agent);
        lender.repay(address(usdc), type(uint256).max, agent);
        vm.stopPrank();
        assertEq(debtToken.balanceOf(agent), 0, "control: full repay after unpause");
    }

    function test_GLC_H2_liquidation_blocked_by_vault_asset_pause() public {
        _borrowAndPause();

        // Make agent unhealthy: coverage drops to $3500 (liq threshold 0.7 -> health ~0.82)
        _setMockNetworkMiddlewareAgentCoverage(env, agent, 3500e8);
        (,,,,, uint256 health) = lender.agent(agent);
        assertLt(health, 1e27, "agent unhealthy");

        // openLiquidation does not touch the Vault, so it still works
        vm.startPrank(env.testUsers.liquidator);
        lender.openLiquidation(agent);
        _timeTravel(lender.grace() + 1);

        deal(address(usdc), env.testUsers.liquidator, 1000e6);
        usdc.approve(address(lender), type(uint256).max);
        uint256 debtBefore = debtToken.balanceOf(agent);
        try lender.liquidate(agent, address(usdc), 1000e6) {
            fail();
        } catch (bytes memory reason) {
            console.log("liquidate revert reason:");
            console.logBytes(reason);
            assertEq(reason, abi.encodeWithSelector(VaultLogic.AssetPaused.selector, address(usdc)));
        }
        vm.stopPrank();
        assertEq(usdc.balanceOf(env.testUsers.liquidator), 1000e6, "liquidator funds untouched");
        assertEq(debtToken.balanceOf(agent), debtBefore, "debt not reduced");

        // Control: unpause -> liquidation succeeds
        vm.prank(env.users.vault_config_admin);
        cUSD.unpauseAsset(address(usdc));
        vm.prank(env.testUsers.liquidator);
        lender.liquidate(agent, address(usdc), 1000e6);
        assertLt(debtToken.balanceOf(agent), debtBefore, "control: liquidation reduced debt");
        assertLt(usdc.balanceOf(env.testUsers.liquidator), 1000e6, "control: liquidator paid debt");
    }
}
