// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import { IDelegation } from "../../contracts/interfaces/IDelegation.sol";
import { IOracle } from "../../contracts/interfaces/IOracle.sol";
import { DebtToken } from "../../contracts/lendingPool/tokens/DebtToken.sol";
import { ValidationLogic } from "../../contracts/lendingPool/libraries/ValidationLogic.sol";
import { TestDeployer } from "../deploy/TestDeployer.sol";
import { PausableUpgradeable } from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import { console } from "forge-std/console.sol";

/// LOG-H1: CapToken.pauseProtocol() gates Vault.borrow AND Vault.repay (whenNotPaused), so every
/// Lender.repay / Lender.liquidate path reverts with EnforcedPause during a protocol pause. But
/// Lender.openLiquidation does not touch the Vault, the grace/expiry clock runs on wall-clock time, and
/// debt + restaker interest keep accruing. An agent that becomes unhealthy during a pause cannot cure by
/// repaying; its grace period burns while paused, and at unpause a liquidator liquidates in the same
/// block with a bonus that has already ramped up - slashed from the agent's restakers.
contract LOG_H1_Test is TestDeployer {
    address agent;
    DebtToken debtToken;
    IDelegation deleg;

    uint256 constant BORROW = 3000e6;
    uint256 constant DROPPED_COVERAGE = 4000e8; // health = 4000*0.7/3000 ~ 0.93 (< 1, not emergency)
    uint256 constant PAUSE_LENGTH = 12 hours; // > grace (1h), < expiry (1d)

    function useMockBackingNetwork() internal pure override returns (bool) {
        return true;
    }

    function setUp() public {
        _deployCapTestEnvironment();
        _initTestVaultLiquidity(usdVault);
        agent = _getRandomAgent();
        debtToken = DebtToken(usdVault.debtTokens[_getAssetIndex(usdVault, address(usdc))]);
        deleg = IDelegation(env.infra.delegation);

        vm.prank(agent);
        lender.borrow(address(usdc), BORROW, agent);
        _timeTravel(1 hours);

        // agent has funds ready to cure at any time
        deal(address(usdc), agent, 10_000e6);
        vm.prank(agent);
        usdc.approve(address(lender), type(uint256).max);
        deal(address(usdc), env.testUsers.liquidator, 10_000e6);
        vm.prank(env.testUsers.liquidator);
        usdc.approve(address(lender), type(uint256).max);
    }

    function _health() internal view returns (uint256 h) {
        (,,,,, h) = lender.agent(agent);
    }

    function _debt() internal view returns (uint256) {
        return lender.debt(agent, address(usdc));
    }

    /// Restaker collateral drop (USD, 8 dec) minus the face value of debt repaid = the bonus paid.
    function _liquidateMaxAndMeasure() internal returns (uint256 collateralSlashed, uint256 debtRepaidValue) {
        uint256 collBefore = deleg.slashableCollateral(agent);
        uint256 liqBalBefore = usdc.balanceOf(env.testUsers.liquidator);
        vm.prank(env.testUsers.liquidator);
        lender.liquidate(agent, address(usdc), type(uint256).max);
        uint256 repaid = liqBalBefore - usdc.balanceOf(env.testUsers.liquidator);
        (uint256 price,) = IOracle(env.infra.oracle).getPrice(address(usdc));
        debtRepaidValue = repaid * price / 1e6;
        collateralSlashed = collBefore - deleg.slashableCollateral(agent);
    }

    function test_LOG_H1_pause_burns_grace_and_forces_bonus_liquidation() public {
        console.log("grace", lender.grace(), "expiry", lender.expiry());
        console.log("bonusCap", lender.bonusCap(), "emergencyThreshold", lender.emergencyLiquidationThreshold());
        assertGt(_health(), 1e27, "healthy before pause");

        // 1) Incident: vault_config_admin pauses the whole protocol (documented emergency tool)
        vm.prank(env.users.vault_config_admin);
        cUSD.pauseProtocol();

        // 2) During the pause, collateral value drops -> agent unhealthy (not emergency)
        _setMockNetworkMiddlewareAgentCoverage(env, agent, DROPPED_COVERAGE);
        uint256 h0 = _health();
        assertLt(h0, 1e27, "agent unhealthy");
        uint256 debt0 = _debt();

        // 3) openLiquidation works during the pause (no Vault call)
        vm.prank(env.testUsers.liquidator);
        lender.openLiquidation(agent);
        uint256 start = lender.liquidationStart(agent);
        assertEq(start, block.timestamp, "window opened during pause");

        // 4) Agent tries to cure through every repay path -> EnforcedPause, throughout the whole grace period
        for (uint256 i = 0; i < 4; i++) {
            vm.prank(agent);
            vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
            lender.repay(address(usdc), 1000e6, agent);
            vm.prank(agent);
            vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
            lender.repay(address(usdc), type(uint256).max, agent);
            _timeTravel(lender.grace() / 4);
        }
        // 5) pause continues; interest keeps accruing and health keeps worsening
        vm.warp(start + PAUSE_LENGTH);
        uint256 debt1 = _debt();
        uint256 h1 = _health();
        console.log("debt at pause start", debt0, "debt at unpause", debt1);
        console.log("health at pause start", h0, "health at unpause", h1);
        assertGt(debt1, debt0, "debt accrued while repay impossible");
        assertLt(h1, h0, "health worsened during pause");
        assertGt(block.timestamp, start + lender.grace(), "grace fully elapsed during pause");
        // still no way to cure; liquidation is also blocked only by the pause (grace already over)
        vm.prank(agent);
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        lender.repay(address(usdc), type(uint256).max, agent);
        vm.prank(env.testUsers.liquidator);
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        lender.liquidate(agent, address(usdc), type(uint256).max);

        // 6) Unpause -> same block, liquidator liquidates with an already-ramped bonus
        vm.prank(env.users.vault_config_admin);
        cUSD.unpauseProtocol();
        uint256 bonus = lender.bonus(agent);
        console.log("bonus at unpause (ray)", bonus);
        uint256 expected = lender.bonusCap() * (PAUSE_LENGTH - lender.grace()) / (lender.expiry() - lender.grace());
        assertEq(bonus, expected, "bonus ramped during pause");
        assertGt(bonus, 0.04e27, "bonus > 4%");

        (uint256 slashed, uint256 repaidValue) = _liquidateMaxAndMeasure();
        uint256 bonusPaid = slashed - repaidValue;
        console.log("restaker collateral slashed (USD 8dec)", slashed);
        console.log("debt value repaid by liquidator (USD 8dec)", repaidValue);
        console.log("unavoidable bonus loss (USD 8dec)", bonusPaid);
        assertGt(repaidValue, 0, "liquidation happened");
        assertGt(bonusPaid, 0, "agent/restakers paid a bonus");
        assertApproxEqRel(bonusPaid, repaidValue * bonus / 1e27, 0.001e18, "bonus = repaid * ramped bonus");
    }

    /// Control: identical scenario, no pause. The agent repays inside the grace period, the liquidation
    /// window is cured, and the restakers lose nothing.
    function test_LOG_H1_control_no_pause_agent_cures_within_grace() public {
        _setMockNetworkMiddlewareAgentCoverage(env, agent, DROPPED_COVERAGE);
        assertLt(_health(), 1e27);
        vm.prank(env.testUsers.liquidator);
        lender.openLiquidation(agent);

        _timeTravel(lender.grace() / 2);
        vm.prank(agent);
        lender.repay(address(usdc), 1500e6, agent);
        assertGe(_health(), 1e27, "agent cured within grace");

        vm.warp(lender.liquidationStart(agent) + PAUSE_LENGTH);
        uint256 collBefore = deleg.slashableCollateral(agent);
        vm.prank(env.testUsers.liquidator);
        vm.expectRevert(ValidationLogic.HealthFactorNotBelowThreshold.selector);
        lender.liquidate(agent, address(usdc), type(uint256).max);
        assertEq(deleg.slashableCollateral(agent), collBefore, "no slash without pause");
    }
}
