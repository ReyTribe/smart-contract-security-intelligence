// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import { DebtToken } from "../../contracts/lendingPool/tokens/DebtToken.sol";
import { IDefaultStakerRewards } from
    "@symbioticfi/rewards/src/interfaces/defaultStakerRewards/IDefaultStakerRewards.sol";
import { TestDeployer } from "../deploy/TestDeployer.sol";
import { Delegation } from "../../contracts/delegation/Delegation.sol";
import { SymbioticNetworkMiddleware } from
    "../../contracts/delegation/providers/symbiotic/SymbioticNetworkMiddleware.sol";
import { FeeConfig, VaultConfig } from "../../contracts/deploy/interfaces/DeployConfigs.sol";

import { MockChainlinkPriceFeed } from "../mocks/MockChainlinkPriceFeed.sol";

import { AccessControl } from "../../contracts/access/AccessControl.sol";
import { SymbioticVaultParams } from "../../contracts/deploy/interfaces/SymbioticsDeployConfigs.sol";
import { SymbioticNetworkAdapterParams } from "../../contracts/deploy/interfaces/SymbioticsDeployConfigs.sol";
import {
    SymbioticNetworkRewardsConfig,
    SymbioticUsersConfig,
    SymbioticVaultConfig
} from "../../contracts/deploy/interfaces/SymbioticsDeployConfigs.sol";
import { ConfigureAccessControl } from "../../contracts/deploy/service/ConfigureAccessControl.sol";
import { ConfigureDelegation } from "../../contracts/deploy/service/ConfigureDelegation.sol";
import { ConfigureOracle } from "../../contracts/deploy/service/ConfigureOracle.sol";
import { DeployImplems } from "../../contracts/deploy/service/DeployImplems.sol";
import { DeployInfra } from "../../contracts/deploy/service/DeployInfra.sol";
import { DeployLibs } from "../../contracts/deploy/service/DeployLibs.sol";
import { DeployVault } from "../../contracts/deploy/service/DeployVault.sol";
import { ConfigureSymbioticOptIns } from
    "../../contracts/deploy/service/providers/symbiotic/ConfigureSymbioticOptIns.sol";
import { DeployCapNetworkAdapter } from "../../contracts/deploy/service/providers/symbiotic/DeployCapNetworkAdapter.sol";
import { DeploySymbioticVault } from "../../contracts/deploy/service/providers/symbiotic/DeploySymbioticVault.sol";
import { ProxyUtils } from "../../contracts/deploy/utils/ProxyUtils.sol";
import { SymbioticAddressbook, SymbioticUtils } from "../../contracts/deploy/utils/SymbioticUtils.sol";
import { FeeAuction } from "../../contracts/feeAuction/FeeAuction.sol";
import { Lender } from "../../contracts/lendingPool/Lender.sol";
import { CapToken } from "../../contracts/token/CapToken.sol";
import { StakedCap } from "../../contracts/token/StakedCap.sol";
import { MockERC20 } from "../mocks/MockERC20.sol";
import { SymbioticTestEnvConfig, TestEnvConfig } from "../deploy/interfaces/TestDeployConfig.sol";
import { VaultConfigHelpers } from "../deploy/service/VaultConfigHelpers.sol";

import { LzAddressbook, LzUtils } from "../../contracts/deploy/utils/LzUtils.sol";
import { ZapAddressbook, ZapUtils } from "../../contracts/deploy/utils/ZapUtils.sol";
import { DeployMocks } from "../deploy/service/DeployMocks.sol";
import { DeployTestUsers } from "../deploy/service/DeployTestUsers.sol";
import { InitTestVaultLiquidity } from "../deploy/service/InitTestVaultLiquidity.sol";
import { InitSymbioticVaultLiquidity } from "../deploy/service/provider/symbiotic/InitSymbioticVaultLiquidity.sol";
import { TimeUtils } from "../deploy/utils/TimeUtils.sol";

import { IERC20Metadata } from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import { Test } from "forge-std/Test.sol";
import { Vm } from "forge-std/Vm.sol";
import { console } from "forge-std/console.sol";


/// GLC-H1: repay / liquidate revert with InsufficientReward when realizable restaker interest is 0
/// but accrued restaker interest > 0 (vault availableBalance == 0, or Lender reserve paused).
contract GLC_H1_Test is TestDeployer {
    address agentA; // victim / liquidated agent
    address agentB; // drains USDC availability (any agent or organic demand)
    DebtToken debtToken;

    function setUp() public {
        _deployCapTestEnvironmentAltRpc();
        _initTestVaultLiquidity(usdVault);
        _initSymbioticVaultsLiquidity(env);

        agentA = env.testUsers.agents[0];
        agentB = env.testUsers.agents[1];

        vm.startPrank(env.symbiotic.users.vault_admin);
        _symbioticVaultDelegateToAgent(symbioticWethVault, env.symbiotic.networkAdapter, agentA, 2.385e18);
        _symbioticVaultDelegateToAgent(symbioticWethVault, env.symbiotic.networkAdapter, agentB, 20e18);
        vm.stopPrank();

        debtToken = DebtToken(usdVault.debtTokens[_getAssetIndex(usdVault, address(usdc))]);
    }

    /// @dev Verbatim copy of TestDeployer._deployCapTestEnvironment; only the Sepolia archive RPC URL is
    /// changed because the hard-coded blastapi endpoint is shut down (HTTP 403). Same fork block 7699085.
    function _deployCapTestEnvironmentAltRpc() internal {
        if (useMockBackingNetwork()) {
            console.log("using MOCK blockchain");
            vm.chainId(11155111);
        } else {
            console.log("using sepolia as the test blockchain");
            // we need to fork the sepolia network to deploy the symbiotic network adapter
            // hardcoding the block number to benefit from the anvil cache
            vm.createSelectFork("https://gateway.tenderly.co/public/sepolia", 7699085);
        }

        (env.users, env.testUsers) = _deployTestUsers();

        /// DEPLOY
        vm.startPrank(env.users.deployer);

        lzAb = _getLzAddressbook();
        symbioticAb = _getSymbioticAddressbook();
        zapAb = _getZapAddressbook();

        env.implems = _deployImplementations();
        env.libs = _deployLibs();
        env.infra = _deployInfra(env.implems, env.users, 1 days);

        env.usdMocks = _deployUSDMocks();
        env.ethMocks = _deployEthMocks();

        env.usdOracleMocks = _deployOracleMocks(env.usdMocks);
        env.ethOracleMocks = _deployOracleMocks(env.ethMocks);

        console.log("deploying usdVault");
        env.usdVault =
            _deployVault(env.implems, env.infra, "Cap USD", "cUSD", env.usdOracleMocks.assets, env.users.insurance_fund);

        console.log("deploying ethVault");
        env.ethVault =
            _deployVault(env.implems, env.infra, "Cap ETH", "cETH", env.ethOracleMocks.assets, env.users.insurance_fund);

        if (useMockBackingNetwork()) {
            console.log("skipping lzperiphery");
        } else {
            console.log("deploying lzperiphery");
            env.usdVault.lzperiphery = _deployVaultLzPeriphery(lzAb, zapAb, env.usdVault, env.users);
            env.ethVault.lzperiphery = _deployVaultLzPeriphery(lzAb, zapAb, env.ethVault, env.users);
        }

        /// ACCESS CONTROL
        console.log("deploying access control");
        vm.startPrank(env.users.access_control_admin);
        _initInfraAccessControl(env.infra, env.users);
        _initVaultAccessControl(env.infra, env.usdVault, env.users);
        _initVaultAccessControl(env.infra, env.ethVault, env.users);

        /// ORACLE
        console.log("deploying oracle");
        vm.startPrank(env.users.oracle_admin);
        _initOracleMocks(env.usdOracleMocks, 1e8, uint256(0.1e27)); // $1.00 with 8 decimals & 10% Annualized in ray decimals
        _initOracleMocks(env.ethOracleMocks, 2600e8, uint256(0.1e27)); // $2600 with 8 decimals & 10% Annualized in ray decimals
        _initVaultOracle(env.libs, env.infra, env.usdVault);
        _initVaultOracle(env.libs, env.infra, env.ethVault);
        for (uint256 i = 0; i < env.usdVault.assets.length; i++) {
            address asset = env.usdVault.assets[i];
            address priceFeed = env.usdOracleMocks.chainlinkPriceFeeds[i];
            _initChainlinkPriceOracle(env.libs, env.infra, asset, priceFeed);
        }
        for (uint256 i = 0; i < env.ethOracleMocks.assets.length; i++) {
            address asset = env.ethOracleMocks.assets[i];
            address priceFeed = env.ethOracleMocks.chainlinkPriceFeeds[i];
            _initChainlinkPriceOracle(env.libs, env.infra, asset, priceFeed);
        }

        console.log("deploying rate oracle");
        vm.startPrank(env.users.rate_oracle_admin);
        for (uint256 i = 0; i < env.usdVault.assets.length; i++) {
            _initAaveRateOracle(env.libs, env.infra, env.usdVault.assets[i], env.usdOracleMocks.aaveDataProviders[i]);
        }
        for (uint256 i = 0; i < env.ethVault.assets.length; i++) {
            _initAaveRateOracle(env.libs, env.infra, env.ethVault.assets[i], env.ethOracleMocks.aaveDataProviders[i]);
        }
        for (uint256 i = 0; i < env.testUsers.agents.length; i++) {
            /// 0.05e27 is 5% per year
            uint256 increment = (i + 1) * 0.0001e27; // Vary the restakers rate by 1% each
            _initRestakerRateForAgent(env.infra, env.testUsers.agents[i], uint256(0.05e27 + increment)); // Restakers rate is annualized in ray
        }

        /// LENDER
        console.log("deploying lender");
        vm.startPrank(env.users.lender_admin);

        FeeConfig memory fee = FeeConfig({
            minMintFee: 0.005e27, // 0.5% minimum mint fee
            slope0: 0, // allow liquidity to be added without fee
            slope1: 0, // allow liquidity to be added without fee to start with
            mintKinkRatio: 0.85e27,
            burnKinkRatio: 0.15e27,
            optimalRatio: 0.33e27
        });

        _initVaultLender(env.usdVault, env.infra, fee);
        _initVaultLender(env.ethVault, env.infra, fee);

        if (useMockBackingNetwork()) {
            vm.startPrank(env.users.middleware_admin);
            address networkMock = _deployDelegationNetworkMock();
            env.symbiotic.networkAdapter.networkMiddleware = networkMock;
            vm.stopPrank();

            _configureMockNetworkMiddleware(env, networkMock);

            for (uint256 i = 0; i < env.testUsers.agents.length; i++) {
                _setMockNetworkMiddlewareAgentCoverage(env, env.testUsers.agents[i], 1_000_000e8);
            }
        } else {
            /// SYMBIOTIC NETWORK ADAPTER
            console.log("deploying symbiotic cap network address");
            env.symbiotic.users.vault_admin = makeAddr("vault_admin");

            console.log("deploying symbiotic network adapter");
            vm.startPrank(env.users.deployer);
            env.symbiotic.networkAdapterImplems = _deploySymbioticNetworkAdapterImplems();
            env.symbiotic.networkAdapter = _deploySymbioticNetworkAdapterInfra(
                env.infra,
                symbioticAb,
                env.symbiotic.networkAdapterImplems,
                SymbioticNetworkAdapterParams({ vaultEpochDuration: 7 days, feeAllowed: 1000 })
            );

            console.log("registering delegation network");
            vm.startPrank(env.users.delegation_admin);
            _registerNetworkForCapDelegation(env.infra, env.symbiotic.networkAdapter.networkMiddleware);

            console.log("access control mgmt");
            vm.startPrank(env.users.access_control_admin);
            _initSymbioticNetworkAdapterAccessControl(env.infra, env.symbiotic.networkAdapter, env.users);

            console.log("registering symbiotic network");
            vm.startPrank(env.users.middleware_admin);
            _registerCapNetwork(symbioticAb, env.symbiotic.networkAdapter);

            console.log("registering agents as operator");
            for (uint256 i = 0; i < env.testUsers.agents.length; i++) {
                vm.startPrank(env.testUsers.agents[i]);
                _agentRegisterAsOperator(symbioticAb);
                _agentOptInToSymbioticNetwork(symbioticAb, env.symbiotic.networkAdapter);
            }

            console.log("init agent delegation for symbiotic network");
            vm.startPrank(env.users.delegation_admin);
            for (uint256 i = 0; i < env.testUsers.agents.length; i++) {
                address agent = env.testUsers.agents[i];
                _addAgentToDelegationContract(env.infra, agent, env.symbiotic.networkAdapter.networkMiddleware);
            }

            console.log("deploying symbiotic WETH vault");
            (SymbioticVaultConfig memory _vault, SymbioticNetworkRewardsConfig memory _rewards) =
                _deployAndConfigureTestnetSymbioticVault(env.ethMocks[0], "WETH");
            _symbioticVaultConfigToEnv(_vault);
            _symbioticNetworkRewardsConfigToEnv(_rewards);

            vm.stopPrank();
        }

        // change  epoch
        _timeTravel(28 days);

        _unwrapEnvToMakeTestsReadable();
        _applyTestnetLabels();

        vm.stopPrank();
    }

    function _logState(string memory tag) internal view {
        console.log(tag);
        console.log("  vault availableBalance(usdc)", cUSD.availableBalance(address(usdc)));
        console.log("  agentA accruedRestakerInterest", lender.accruedRestakerInterest(agentA, address(usdc)));
        (uint256 r, uint256 u) = lender.maxRestakerRealization(agentA, address(usdc));
        console.log("  agentA maxRestakerRealization realized", r);
        console.log("  agentA maxRestakerRealization unrealized", u);
        console.log("  agentA debt", lender.debt(agentA, address(usdc)));
        console.log("  agentA coverage", delegation.coverage(agentA));
    }

    function _drainAvailability() internal {
        uint256 avail = cUSD.availableBalance(address(usdc));
        vm.prank(agentB);
        lender.borrow(address(usdc), avail, agentB);
        assertEq(cUSD.availableBalance(address(usdc)), 0, "availability drained");
    }

    /// Control: with availableBalance > 0 repay works and restaker interest is distributed.
    function test_control_repay_works_with_liquidity() public {
        vm.prank(agentA);
        lender.borrow(address(usdc), 3000e6, agentA);
        _timeTravel(1 days);
        _logState("[control] before repay");
        assertGt(lender.accruedRestakerInterest(agentA, address(usdc)), 0);
        assertGt(cUSD.availableBalance(address(usdc)), 0);

        usdc.mint(agentA, 1000e6);
        vm.startPrank(agentA);
        usdc.approve(address(lender), type(uint256).max);
        uint256 repaid = lender.repay(address(usdc), 1000e6, agentA);
        vm.stopPrank();
        console.log("[control] repaid", repaid);
        assertEq(repaid, 1000e6);
    }

    /// availableBalance == 0 -> repay and liquidate revert with InsufficientReward
    function test_repay_and_liquidate_revert_when_vault_drained() public {
        vm.prank(agentA);
        lender.borrow(address(usdc), 3000e6, agentA);
        _timeTravel(1 days);

        // anyone (here another agent) takes the remaining USDC liquidity
        _drainAvailability();
        _logState("[drained] after drain");

        uint256 accrued0 = lender.accruedRestakerInterest(agentA, address(usdc));
        (uint256 realizable, uint256 unrealized) = lender.maxRestakerRealization(agentA, address(usdc));
        assertGt(accrued0, 0, "accrued > 0");
        assertEq(realizable, 0, "realizable == 0");
        assertEq(unrealized, accrued0);

        // agent A tries to repay -> reverts with InsufficientReward
        usdc.mint(agentA, 3000e6);
        vm.startPrank(agentA);
        usdc.approve(address(lender), type(uint256).max);
        vm.expectRevert(IDefaultStakerRewards.InsufficientReward.selector);
        lender.repay(address(usdc), 1000e6, agentA);
        vm.stopPrank();

        // a third party repaying on behalf of A also reverts
        address helper = makeAddr("helper");
        usdc.mint(helper, 3000e6);
        vm.startPrank(helper);
        usdc.approve(address(lender), type(uint256).max);
        vm.expectRevert(IDefaultStakerRewards.InsufficientReward.selector);
        lender.repay(address(usdc), 3000e6, agentA);
        vm.stopPrank();

        // even the agent that drained the liquidity cannot repay (to restore liquidity) once it accrues
        _timeTravel(1);
        usdc.mint(agentB, 100_000e6);
        vm.startPrank(agentB);
        usdc.approve(address(lender), type(uint256).max);
        vm.expectRevert(IDefaultStakerRewards.InsufficientReward.selector);
        lender.repay(address(usdc), 1000e6, agentB);
        vm.stopPrank();

        // make A unhealthy and attempt liquidation
        vm.prank(env.users.delegation_admin);
        Delegation(env.infra.delegation).modifyAgent(agentA, 0, 0.01e8);
        _setAssetOraclePrice(address(weth), 1000e8);

        vm.startPrank(env.testUsers.liquidator);
        lender.openLiquidation(agentA);
        _timeTravel(lender.grace() + 1);
        (,,,,, uint256 health) = lender.agent(agentA);
        console.log("[drained] agentA health (ray)", health);
        assertLt(health, 1e27, "agent unhealthy");
        console.log("[drained] maxLiquidatable", lender.maxLiquidatable(agentA, address(usdc)));
        assertGt(lender.maxLiquidatable(agentA, address(usdc)), 0);

        deal(address(usdc), env.testUsers.liquidator, 3000e6);
        usdc.approve(address(lender), type(uint256).max);
        vm.expectRevert(IDefaultStakerRewards.InsufficientReward.selector);
        lender.liquidate(agentA, address(usdc), 1000e6);
        vm.stopPrank();

        // interest keeps accruing while repay/liquidate are blocked
        uint256 debtBefore = lender.debt(agentA, address(usdc));
        uint256 accruedBefore = lender.accruedRestakerInterest(agentA, address(usdc));
        _timeTravel(7 days);
        uint256 debtAfter = lender.debt(agentA, address(usdc));
        uint256 accruedAfter = lender.accruedRestakerInterest(agentA, address(usdc));
        _logState("[drained] after 7 more days");
        assertGt(debtAfter, debtBefore, "debt keeps growing");
        assertGt(accruedAfter, accruedBefore, "restaker interest keeps accruing");

        vm.startPrank(env.testUsers.liquidator);
        vm.expectRevert(IDefaultStakerRewards.InsufficientReward.selector);
        lender.liquidate(agentA, address(usdc), 1000e6);
        vm.stopPrank();
        vm.prank(agentA);
        vm.expectRevert(IDefaultStakerRewards.InsufficientReward.selector);
        lender.repay(address(usdc), 1000e6, agentA);
    }

    /// Lender reserve paused -> repay reverts with InsufficientReward even with full liquidity
    function test_repay_reverts_when_reserve_paused() public {
        vm.prank(agentA);
        lender.borrow(address(usdc), 3000e6, agentA);
        _timeTravel(1 days);

        vm.prank(env.users.lender_admin);
        lender.pauseAsset(address(usdc), true);
        _logState("[paused] after pause");
        (uint256 realizable,) = lender.maxRestakerRealization(agentA, address(usdc));
        assertGt(cUSD.availableBalance(address(usdc)), 0);
        assertEq(realizable, 0);

        usdc.mint(agentA, 3000e6);
        vm.startPrank(agentA);
        usdc.approve(address(lender), type(uint256).max);
        vm.expectRevert(IDefaultStakerRewards.InsufficientReward.selector);
        lender.repay(address(usdc), 1000e6, agentA);
        vm.stopPrank();

        // liquidation also blocked while paused
        vm.prank(env.users.delegation_admin);
        Delegation(env.infra.delegation).modifyAgent(agentA, 0, 0.01e8);
        _setAssetOraclePrice(address(weth), 1000e8);
        vm.startPrank(env.testUsers.liquidator);
        lender.openLiquidation(agentA);
        _timeTravel(lender.grace() + 1);
        deal(address(usdc), env.testUsers.liquidator, 3000e6);
        usdc.approve(address(lender), type(uint256).max);
        vm.expectRevert(IDefaultStakerRewards.InsufficientReward.selector);
        lender.liquidate(agentA, address(usdc), 1000e6);
        vm.stopPrank();
    }
}
