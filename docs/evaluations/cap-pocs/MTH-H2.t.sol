// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import { IAccessControl } from "../../contracts/interfaces/IAccessControl.sol";
import { IVaultAdapter } from "../../contracts/interfaces/IVaultAdapter.sol";
import { VaultAdapter } from "../../contracts/oracle/libraries/VaultAdapter.sol";
import { TestDeployer } from "../deploy/TestDeployer.sol";
import { ERC1967Proxy } from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import { console } from "forge-std/console.sol";

/// Minimal vault exposing the two views VaultAdapter reads. Utilization is piecewise constant and the
/// index is its time integral (same semantics as VaultLogic.currentUtilizationIndex: ray * seconds).
contract MockUtilVault {
    uint256 public util;
    uint256 public idx;
    uint256 public last;

    function setUtil(uint256 _u) external {
        idx = currentUtilizationIndex(address(0));
        last = block.timestamp;
        util = _u;
    }

    function utilization(address) external view returns (uint256) {
        return util;
    }

    function currentUtilizationIndex(address) public view returns (uint256) {
        return idx + util * (block.timestamp - last);
    }
}

/// MTH-H2: VaultAdapter._applySlopes computes the multiplier step as
///   normExcess * (elapsed * rate / 1e27)
/// i.e. floor(elapsed*rate/1e27) BEFORE multiplying by normExcess. For any gradual rate (< 1e27/elapsed)
/// the growth factor floors to 0, so with regular (or attacker-forced, rate() is permissionless) updates the
/// utilization multiplier never moves and the over-utilization premium is never charged.
contract MTH_H2_Test is TestDeployer {
    VaultAdapter adapter;
    MockUtilVault mv;
    address constant ASSET = address(0xA55E7);

    uint256 constant RAY = 1e27;
    uint256 constant KINK = 0.8e27;
    uint256 constant SLOPE0 = 0.1e27; // 10% APR
    uint256 constant SLOPE1 = 0.5e27; // +50% APR per unit excess
    uint256 constant MAX_M = 10e27;
    uint256 constant MIN_M = 1e27;
    // multiplier should grow by normExcess * 100% per DAY (doubling per day at full excess)
    uint256 constant RATE = uint256(1e27) / 86400;
    uint256 constant HIGH_UTIL = 0.95e27; // normExcess = 0.75
    uint256 constant DEBT = 10_000_000e6; // 10M USDC of agent debt priced off this rate

    function useMockBackingNetwork() internal pure override returns (bool) {
        return true;
    }

    function setUp() public {
        _deployCapTestEnvironment();

        VaultAdapter impl = new VaultAdapter();
        adapter = VaultAdapter(
            address(new ERC1967Proxy(address(impl), abi.encodeCall(VaultAdapter.initialize, (env.infra.accessControl))))
        );
        vm.startPrank(env.users.access_control_admin);
        IAccessControl(env.infra.accessControl).grantAccess(adapter.setSlopes.selector, address(adapter), address(this));
        IAccessControl(env.infra.accessControl).grantAccess(adapter.setLimits.selector, address(adapter), address(this));
        vm.stopPrank();

        adapter.setSlopes(ASSET, IVaultAdapter.SlopeData({ kink: KINK, slope0: SLOPE0, slope1: SLOPE1 }));
        adapter.setLimits(MAX_M, MIN_M, RATE);

        mv = new MockUtilVault();
        // bootstrap: first update below kink initialises multiplier to minMultiplier (1e27)
        mv.setUtil(0.5e27);
        adapter.rate(address(mv), ASSET);
        assertEq(_mult(), MIN_M, "bootstrapped multiplier");

        // utilization jumps above the kink and stays there
        vm.warp(block.timestamp + 1);
        mv.setUtil(HIGH_UTIL);
        adapter.rate(address(mv), ASSET);
        assertEq(_mult(), MIN_M);
    }

    function _mult() internal view returns (uint256 m) {
        // VaultAdapterStorage slot base; utilizationData mapping is field index 1
        bytes32 base = 0x2b1d5d801322d1007f654ac87d8072a5f5ca4203517edc869ef2aa54addad600;
        bytes32 inner = keccak256(abi.encode(address(mv), uint256(base) + 1));
        bytes32 slot = keccak256(abi.encode(ASSET, inner));
        m = uint256(vm.load(address(adapter), slot)); // UtilizationData.multiplier
    }

    /// Independent reference: same per-update formula but multiplication before division (no floor of the
    /// time term). Returns the new multiplier and the interest rate for the following interval.
    function _refStep(uint256 m, uint256 elapsed) internal pure returns (uint256 mNew, uint256 r) {
        uint256 excess = HIGH_UTIL - KINK;
        uint256 normExcess = RAY * excess / (RAY - KINK);
        mNew = m * (RAY + normExcess * elapsed * RATE / RAY) / RAY;
        if (mNew > MAX_M) mNew = MAX_M;
        r = (SLOPE0 + SLOPE1 * excess / RAY) * mNew / RAY;
    }

    /// Run `n` updates spaced `dt` apart; returns final multipliers and interest (6 dp USDC) charged on DEBT.
    function _simulate(uint256 dt, uint256 n)
        internal
        returns (uint256 mBug, uint256 mRef, uint256 intBug, uint256 intRef)
    {
        uint256 rBug = adapter.rate(address(mv), ASSET); // same-block, elapsed = 0
        mRef = _mult();
        uint256 rRef = rBug;
        for (uint256 i; i < n; ++i) {
            intBug += DEBT * rBug * dt / (365 days) / RAY;
            intRef += DEBT * rRef * dt / (365 days) / RAY;
            vm.warp(block.timestamp + dt);
            rBug = adapter.rate(address(mv), ASSET);
            (mRef, rRef) = _refStep(mRef, dt);
        }
        mBug = _mult();
    }

    /// Hypothesis PoC plan: 300 permissionless pokes 12s apart (1 hour) -> multiplier frozen at 1.0.
    function test_blockLevelPokesFreezeMultiplier() public {
        (uint256 mBug, uint256 mRef,,) = _simulate(12, 300);
        console.log("after 1h of 12s pokes: contract multiplier (ray)", mBug);
        console.log("after 1h of 12s pokes: reference multiplier    ", mRef);
        assertEq(mBug, MIN_M, "multiplier frozen by floor");
        assertGt(mRef, MIN_M * 103 / 100, "reference grows >3% in 1h");
    }

    /// Realistic: one rate() per hour (any borrow/repay/realizeRestakerInterest does it) for 7 days at 95% util.
    function test_hourlyUpdatesOverAWeek_premiumLost() public {
        (uint256 mBug, uint256 mRef, uint256 intBug, uint256 intRef) = _simulate(1 hours, 7 * 24);
        console.log("7d hourly: contract multiplier (ray)", mBug);
        console.log("7d hourly: reference multiplier     ", mRef);
        console.log("7d interest charged on 10M USDC debt (contract, USDC 6dp)", intBug);
        console.log("7d interest expected (reference, USDC 6dp)               ", intRef);
        console.log("under-charged interest lost by restakers/cUSD (6dp)      ", intRef - intBug);

        assertEq(mBug, MIN_M, "multiplier never moved in 168 updates");
        assertEq(mRef, MAX_M, "reference multiplier saturates at max (10x)");
        // contract charges flat 17.5% APR premium; expected premium approaches 175% APR
        assertGt(intRef, intBug * 5, "expected interest > 5x what is charged");
        assertGt(intRef - intBug, 100_000e6, "> $100k under-charged in one week on $10M debt");
    }

    /// Control: the very same contract state with ONE update after a full day does move the multiplier,
    /// proving the freeze comes from the per-update floor and not from the parameters.
    function test_control_singleDailyUpdateMoves() public {
        vm.warp(block.timestamp + 1 days);
        adapter.rate(address(mv), ASSET);
        // floor(86400 * (1e27/86400) / 1e27) = floor(0.99999..) = 0 -> still frozen, even at exactly 1 day
        assertEq(_mult(), MIN_M, "rate truncation: even 1 day floors to 0");
        vm.warp(block.timestamp + 2 days);
        adapter.rate(address(mv), ASSET);
        // floor(172800*RATE/1e27) = 1 -> factor 1 + 0.75*1 = 1.75 (reference would be 1 + 0.75*2 = 2.5)
        console.log("single update after 2 days: multiplier", _mult());
        assertEq(_mult(), 1.75e27, "only whole multiples of 1/rate count");
        (uint256 mRef,) = _refStep(MIN_M, 2 days);
        console.log("reference after 2 days                ", mRef);
        assertApproxEqRel(mRef, 2.5e27, 1e12);
    }
}
