// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import { TestDeployer } from "../deploy/TestDeployer.sol";
import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import { DebtToken } from "../../contracts/lendingPool/tokens/DebtToken.sol";
import { console } from "forge-std/console.sol";

/// @dev Minimal network middleware that mirrors the real SymbioticNetworkMiddleware.distributeRewards
///      routing: it forwards its whole token balance to the staker rewarder of the vault bound to `_agent`.
///      Coverage / slashable collateral are settable to simulate restakers withdrawing.
///      (The project's Sepolia fork RPC is dead, so the mock backing network mode of TestDeployer is used.)
contract RoutingNetworkMiddleware {
    mapping(address => uint256) public cov;
    mapping(address => address) public rewarderOf;

    function setCoverage(address agent, uint256 c) external { cov[agent] = c; }
    function setRewarder(address agent, address r) external { rewarderOf[agent] = r; }

    function coverage(address agent) external view returns (uint256) { return cov[agent]; }
    function slashableCollateral(address agent, uint48) external view returns (uint256) { return cov[agent]; }

    function distributeRewards(address agent, address token) external {
        uint256 bal = IERC20(token).balanceOf(address(this));
        IERC20(token).transfer(rewarderOf[agent], bal);
    }

    function slash(address, address, uint256, uint48) external { }
}

contract LST_H2_Test is TestDeployer {
    RoutingNetworkMiddleware net;
    address agentA;
    address agentB;
    address rewarderA; // staker rewarder of A's restaking vault
    address rewarderB; // staker rewarder of B's restaking vault
    DebtToken debtToken;

    function useMockBackingNetwork() internal pure override returns (bool) {
        return true;
    }

    function setUp() public {
        _deployCapTestEnvironment();
        _initTestVaultLiquidity(usdVault);

        agentA = makeAddr("agentA");
        agentB = makeAddr("agentB");
        rewarderA = makeAddr("rewarderA");
        rewarderB = makeAddr("rewarderB");

        net = new RoutingNetworkMiddleware();
        net.setRewarder(agentA, rewarderA);
        net.setRewarder(agentB, rewarderB);
        net.setCoverage(agentA, 1_000_000e8);
        net.setCoverage(agentB, 1_000_000e8);

        vm.startPrank(env.users.delegation_admin);
        delegation.registerNetwork(address(net));
        delegation.addAgent(agentA, address(net), 0.5e27, 0.7e27);
        delegation.addAgent(agentB, address(net), 0.5e27, 0.7e27);
        vm.stopPrank();

        vm.startPrank(env.users.rate_oracle_admin);
        _initRestakerRateForAgent(env.infra, agentA, 0.05e27);
        _initRestakerRateForAgent(env.infra, agentB, 0.05e27);
        vm.stopPrank();

        uint256 assetIndex = _getAssetIndex(usdVault, address(usdc));
        debtToken = DebtToken(usdVault.debtTokens[assetIndex]);
    }

    function test_LST_H2_stranded_restaker_interest_swept_to_other_agent() public {
        // Both agents borrow
        vm.prank(agentA);
        lender.borrow(address(usdc), 2000e6, agentA);
        vm.prank(agentB);
        lender.borrow(address(usdc), 1000e6, agentB);

        // Agent A's restakers withdraw everything -> coverage(A) == 0 while A still has debt
        net.setCoverage(agentA, 0);
        assertEq(delegation.coverage(agentA), 0, "A coverage not zero");
        assertGt(debtToken.balanceOf(agentA), 0, "A has no debt");

        _timeTravel(30 days);

        uint256 vaultUsdcBefore = usdc.balanceOf(address(cUSD));
        uint256 delegationBefore = usdc.balanceOf(address(delegation));
        uint256 debtABefore = debtToken.balanceOf(agentA);

        // Anyone realizes A's restaker interest
        vm.prank(makeAddr("anyone"));
        uint256 realized = lender.realizeRestakerInterest(agentA, address(usdc));

        uint256 vaultUsdcAfter = usdc.balanceOf(address(cUSD));
        uint256 stranded = usdc.balanceOf(address(delegation)) - delegationBefore;

        console.log("A debt before realize      ", debtABefore);
        console.log("A debt after realize       ", debtToken.balanceOf(agentA));
        console.log("realized restaker interest ", realized);
        console.log("vault USDC pulled          ", vaultUsdcBefore - vaultUsdcAfter);
        console.log("stranded in Delegation     ", stranded);

        assertGt(realized, 0, "nothing realized");
        assertEq(vaultUsdcBefore - vaultUsdcAfter, realized, "vault funds not pulled");
        assertEq(stranded, realized, "interest not stranded in Delegation");
        assertEq(usdc.balanceOf(rewarderA), 0, "A restakers got paid");

        // Attacker (e.g. a restaker of B) sweeps the stranded balance to B's restakers
        uint256 rewB0 = usdc.balanceOf(rewarderB);
        vm.prank(makeAddr("attacker"));
        delegation.distributeRewards(agentB, address(usdc));
        uint256 rewB1 = usdc.balanceOf(rewarderB);

        console.log("B rewarder received        ", rewB1 - rewB0);
        console.log("A rewarder received        ", usdc.balanceOf(rewarderA));
        console.log("Delegation balance after   ", usdc.balanceOf(address(delegation)));

        assertEq(rewB1 - rewB0, realized, "B restakers did not receive A's interest");
        assertEq(usdc.balanceOf(rewarderA), 0, "A restakers received something");
        assertEq(usdc.balanceOf(address(delegation)), 0, "Delegation not emptied");
    }
}
