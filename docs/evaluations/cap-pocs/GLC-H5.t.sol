// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import { IOracleTypes } from "../../contracts/interfaces/IOracleTypes.sol";
import { IVaultAdapter } from "../../contracts/interfaces/IVaultAdapter.sol";
import { DebtToken } from "../../contracts/lendingPool/tokens/DebtToken.sol";
import { Oracle } from "../../contracts/oracle/Oracle.sol";
import { VaultAdapter } from "../../contracts/oracle/libraries/VaultAdapter.sol";
import { TestDeployer } from "../deploy/TestDeployer.sol";
import { ERC1967Proxy } from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import { console } from "forge-std/console.sol";

/// GLC-H5: VaultAdapter.UtilizationData.multiplier starts at 0 for every (vault, asset) pair and nothing
/// initializes it. In _applySlopes the above-kink branch only multiplies the stored multiplier and clamps to
/// maxMultiplier, so if the first rate() call for the pair happens with utilization > kink the multiplier
/// stays 0 and the utilization rate is 0 (slope0 included) for as long as utilization stays above the kink.
/// The first rate() call happens in DebtToken.mint during the first Lender.borrow, after Vault.borrow has
/// already raised utilization.
///
/// The real VaultAdapter (behind an ERC1967 proxy) is wired as the utilization oracle for USDC in the
/// TestDeployer environment (which uses the Aave mock by default). Everything else is the real deployment.
contract GLC_H5_Test is TestDeployer {
    address agent;
    DebtToken debtToken;
    VaultAdapter adapter;

    uint256 constant KINK = 0.8e27;
    uint256 constant SLOPE0 = 0.1e27; // 10% APR at the kink
    uint256 constant SLOPE1 = 1e27; // +100% APR per 100% of utilization above the kink (scaled by excess)
    uint256 constant MIN_MULT = 1e27;
    uint256 constant MAX_MULT = 10e27;
    uint256 constant MULT_RATE = uint256(1e27) / 1 days;

    function useMockBackingNetwork() internal pure override returns (bool) {
        return true;
    }

    function setUp() public {
        _deployCapTestEnvironment();
        _initTestVaultLiquidity(usdVault);

        agent = _getRandomAgent();
        debtToken = DebtToken(usdVault.debtTokens[_getAssetIndex(usdVault, address(usdc))]);

        // Deploy the real VaultAdapter behind a proxy
        VaultAdapter impl = new VaultAdapter();
        adapter = VaultAdapter(
            address(
                new ERC1967Proxy(address(impl), abi.encodeCall(VaultAdapter.initialize, (address(accessControl))))
            )
        );
        _grantAccess(VaultAdapter.setSlopes.selector, address(adapter), address(this));
        _grantAccess(VaultAdapter.setLimits.selector, address(adapter), address(this));
        adapter.setSlopes(address(usdc), IVaultAdapter.SlopeData({ kink: KINK, slope0: SLOPE0, slope1: SLOPE1 }));
        adapter.setLimits(MAX_MULT, MIN_MULT, MULT_RATE);

        // Use it as USDC's utilization rate oracle
        vm.prank(env.users.rate_oracle_admin);
        Oracle(env.infra.oracle).setUtilizationOracleData(
            address(usdc),
            IOracleTypes.OracleData({
                adapter: address(adapter),
                payload: abi.encodeCall(VaultAdapter.rate, (address(cUSD), address(usdc)))
            })
        );
    }

    /// Borrow 90% of USDC supply (kink 80%), hold for 30 days, return debt accrued.
    function _borrow90AndHold() internal returns (uint256 borrowed, uint256 debtAfter) {
        uint256 supply = cUSD.totalSupplies(address(usdc));
        borrowed = supply * 9 / 10 - cUSD.totalBorrows(address(usdc));
        vm.prank(agent);
        lender.borrow(address(usdc), borrowed, agent);
        assertEq(cUSD.utilization(address(usdc)), 0.9e27, "utilization 90% > kink 80%");

        _timeTravel(30 days);
        debtAfter = debtToken.balanceOf(agent);
    }

    function test_GLC_H5_firstCallAboveKink_zeroesUtilizationPremium() public {
        (uint256 borrowed, uint256 debtAfter) = _borrow90AndHold();
        uint256 interest = debtAfter - borrowed;

        // Utilization stays at 90%, yet the adapter keeps returning 0 every time it is polled
        uint256 r1 = adapter.rate(address(cUSD), address(usdc));
        _timeTravel(30 days);
        uint256 r2 = adapter.rate(address(cUSD), address(usdc));
        console.log("borrowed (USDC 6d)            ", borrowed);
        console.log("interest after 30d (bug)      ", interest);
        console.log("adapter.rate after 30d / 60d  ", r1, r2);
        assertEq(r1, 0, "utilization premium 0 at 90% utilization");
        assertEq(r2, 0, "still 0 after 60 days above kink");

        // Recovery only happens once a call sees utilization <= kink: multiplier clamps up to minMultiplier
        deal(address(usdc), agent, 1_000_000e6);
        vm.startPrank(agent);
        usdc.approve(address(lender), type(uint256).max);
        lender.repay(address(usdc), borrowed / 2, agent);
        vm.stopPrank();
        _timeTravel(1);
        // utilization below kink now; average over 1s is the spot value
        uint256 r3 = adapter.rate(address(cUSD), address(usdc));
        console.log("adapter.rate once below kink  ", r3);
        assertGt(r3, 0, "multiplier recovers only below kink");
    }

    /// Control: identical scenario, but someone pokes rate() once while utilization is 0 before the
    /// first borrow, so the multiplier is clamped to minMultiplier (1x) as intended.
    function test_GLC_H5_control_initializedMultiplier() public {
        uint256 snap = vm.snapshotState();
        (uint256 borrowedBug, uint256 debtBug) = _borrow90AndHold();
        uint256 interestBug = debtBug - borrowedBug;
        vm.revertToState(snap);

        assertEq(adapter.rate(address(cUSD), address(usdc)), 0, "0 utilization -> 0 rate, but multiplier now 1x");
        (uint256 borrowed, uint256 debtAfter) = _borrow90AndHold();
        uint256 interest = debtAfter - borrowed;

        uint256 r = adapter.rate(address(cUSD), address(usdc));
        // expected: (slope0 + slope1 * excess) * multiplier; excess 0.1 -> 10% + 10% = 20% APR at 1x+
        console.log("interest after 30d (bug)      ", interestBug);
        console.log("interest after 30d (expected) ", interest);
        console.log("lost interest (USDC 6d)       ", interest - interestBug);
        console.log("adapter.rate after 30d (ctrl) ", r);
        assertGe(r, 0.2e27, "premium >= 20% APR when initialized");
        assertEq(borrowed, borrowedBug);
        // Expected 15% benchmark + 20% premium vs 15% only: lender side loses >half of the interest
        assertGt(interest, interestBug * 2, "bug loses more than half of the expected interest");
    }
}
