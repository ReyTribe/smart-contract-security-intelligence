// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import { IOracleTypes } from "../../contracts/interfaces/IOracleTypes.sol";
import { DebtToken } from "../../contracts/lendingPool/tokens/DebtToken.sol";
import { Oracle } from "../../contracts/oracle/Oracle.sol";
import { AaveAdapter } from "../../contracts/oracle/libraries/AaveAdapter.sol";
import { TestDeployer } from "../deploy/TestDeployer.sol";
import { console } from "forge-std/console.sol";

/// Minimal Aave v3 reserve model exposing the same getReserveData() as the Aave PoolDataProvider.
/// currentVariableBorrowRate is recomputed on every borrow/repay from utilization with Aave's
/// two-slope IRM (USDC-like params: optimal 90%, base 0, slope1 4%, slope2 60%), exactly like
/// Aave's ReserveLogic.updateInterestRates does on every action.
contract MockAaveReserve {
    uint256 public totalSupplied;
    uint256 public totalBorrowed;
    uint256 public currentVariableBorrowRate;
    mapping(address => uint256) public debtOf;

    uint256 constant OPTIMAL = 0.9e27;
    uint256 constant SLOPE1 = 0.04e27;
    uint256 constant SLOPE2 = 0.6e27;

    constructor(uint256 _supplied, uint256 _borrowed) {
        totalSupplied = _supplied;
        totalBorrowed = _borrowed;
        _updateRate();
    }

    function borrow(uint256 amount) external {
        require(totalBorrowed + amount <= totalSupplied, "no liquidity");
        totalBorrowed += amount;
        debtOf[msg.sender] += amount;
        _updateRate();
    }

    function repay(uint256 amount) external {
        totalBorrowed -= amount;
        debtOf[msg.sender] -= amount;
        _updateRate();
    }

    function utilization() public view returns (uint256) {
        return totalBorrowed * 1e27 / totalSupplied;
    }

    function _updateRate() internal {
        uint256 u = utilization();
        if (u <= OPTIMAL) currentVariableBorrowRate = SLOPE1 * u / OPTIMAL;
        else currentVariableBorrowRate = SLOPE1 + SLOPE2 * (u - OPTIMAL) / (1e27 - OPTIMAL);
    }

    function getReserveData(address)
        external
        view
        returns (
            uint256,
            uint256,
            uint256,
            uint256,
            uint256,
            uint256,
            uint256,
            uint256,
            uint256,
            uint256,
            uint256,
            uint40
        )
    {
        return (0, 0, totalSupplied, 0, totalBorrowed, 0, currentVariableBorrowRate, 0, 0, 0, 0, uint40(block.timestamp));
    }
}

/// ORC-H2: DebtToken._updateIndex stores max(AaveRate, benchmark) + utilizationRate (the deploy config
/// wires the Aave adapter as BOTH market and utilization oracle) and that rate is applied to all debt of the
/// reserve until the next DebtToken mint/burn. Anyone can force a refresh with Lender.repay(asset, 1, agent).
/// An attacker who spikes Aave's spot borrow rate for one block and pokes Cap in that block locks the
/// spiked rate in for every agent until the next interaction.
contract ORC_H2_Test is TestDeployer {
    address agent;
    address attacker = makeAddr("attacker");
    DebtToken debtToken;
    MockAaveReserve aave;

    // Aave USDC-like market: 1B supplied, 85% utilized (rate ~3.78%)
    uint256 constant AAVE_SUPPLY = 1_000_000_000e6;
    uint256 constant AAVE_BORROWED = 850_000_000e6;
    uint256 constant AGENT_DEBT = 5_000e6;
    uint256 constant HOLD = 1 days;
    uint256 constant BLOCK = 12;

    function useMockBackingNetwork() internal pure override returns (bool) {
        return true;
    }

    function setUp() public {
        _deployCapTestEnvironment();
        _initTestVaultLiquidity(usdVault);

        agent = _getRandomAgent();
        debtToken = DebtToken(usdVault.debtTokens[_getAssetIndex(usdVault, address(usdc))]);

        // Wire the real AaveAdapter (same as ConfigureOracle._initAaveRateOracle) to the IRM-driven Aave model
        aave = new MockAaveReserve(AAVE_SUPPLY, AAVE_BORROWED);
        IOracleTypes.OracleData memory data = IOracleTypes.OracleData({
            adapter: env.libs.aaveAdapter,
            payload: abi.encodeWithSelector(AaveAdapter.rate.selector, address(aave), address(usdc))
        });
        vm.startPrank(env.users.rate_oracle_admin);
        Oracle(env.infra.oracle).setMarketOracleData(address(usdc), data);
        Oracle(env.infra.oracle).setUtilizationOracleData(address(usdc), data);
        vm.stopPrank();

        // Agent borrows at the normal rate
        vm.prank(agent);
        lender.borrow(address(usdc), AGENT_DEBT, agent);
        _timeTravel(1 hours);

        usdc.mint(attacker, 10e6);
        vm.prank(attacker);
        usdc.approve(address(lender), type(uint256).max);
    }

    function _poke() internal {
        vm.prank(attacker);
        lender.repay(address(usdc), 1, agent);
    }

    /// Runs the scenario; returns (agent debt growth over HOLD, implied stored APR in ray, attacker one-block cost)
    function _scenario(bool spike) internal returns (uint256 growth, uint256 impliedApr, uint256 attackerCost) {
        uint256 flashBorrow = AAVE_SUPPLY - AAVE_BORROWED; // all remaining Aave liquidity
        uint256 aaveRateBefore = aave.currentVariableBorrowRate();

        // Block N: attacker borrows all Aave liquidity, then pokes Cap
        if (spike) {
            vm.prank(attacker);
            aave.borrow(flashBorrow);
            console.log("aave util/rate during spike (ray)", aave.utilization(), aave.currentVariableBorrowRate());
        }
        _poke();
        uint256 rateDuring = aave.currentVariableBorrowRate();

        // Block N+1: attacker repays Aave; Aave rate back to normal. Cost = one block of Aave interest.
        _timeTravel(BLOCK);
        if (spike) {
            attackerCost = flashBorrow * rateDuring * BLOCK / (365 days * 1e27);
            vm.prank(attacker);
            aave.repay(flashBorrow);
        }
        assertEq(aave.currentVariableBorrowRate(), aaveRateBefore, "Aave rate back to normal");

        // No Cap interaction for HOLD: debt compounds at the stored rate
        uint256 debt0 = debtToken.balanceOf(agent);
        uint256 idx0 = debtToken.index();
        _timeTravel(HOLD);
        uint256 debt1 = debtToken.balanceOf(agent);
        uint256 idx1 = debtToken.index();
        growth = debt1 - debt0;
        impliedApr = (idx1 * 1e27 / idx0 - 1e27) * 365 days / HOLD;
    }

    function test_ORC_H2_spikeLockedInUntilNextInteraction() public {
        uint256 snap = vm.snapshotState();
        (uint256 ctrlGrowth, uint256 ctrlApr,) = _scenario(false);
        // vault-side interest realized to the FeeAuction (-> cUSD/stcUSD holders)
        uint256 ctrlRealized = lender.realizeInterest(address(usdc));
        vm.revertToState(snap);

        (uint256 growth, uint256 apr, uint256 cost) = _scenario(true);
        uint256 realized = lender.realizeInterest(address(usdc));

        console.log("control: stored APR (ray, ~)       ", ctrlApr);
        console.log("spike:   stored APR (ray, ~)       ", apr);
        console.log("control: agent debt growth 1d (6d) ", ctrlGrowth);
        console.log("spike:   agent debt growth 1d (6d) ", growth);
        console.log("extra interest per 5k USDC per day ", growth - ctrlGrowth);
        console.log("control realized to FeeAuction     ", ctrlRealized);
        console.log("spike realized to FeeAuction       ", realized);
        console.log("attacker cost: 1 block Aave int (6d)", cost);
        // scale: extra interest per day per 100M USDC of Cap debt
        console.log("extra/day per 100M Cap debt (USD)  ", (growth - ctrlGrowth) * 100_000_000e6 / AGENT_DEBT / 1e6);

        // Normal: max(3.78%, 15%) + 3.78% = 18.78%. Spike: 64% + 64% = 128% APR persists for the whole day.
        assertApproxEqRel(ctrlApr, 0.1878e27, 0.02e18);
        assertGt(apr, 1.2e27, "spiked ~128% APR stays stored after Aave normalized");
        assertGt(growth, ctrlGrowth * 6, "agents pay > 6x the interest for the hold period");
        assertGt(realized, ctrlRealized * 6, "FeeAuction (stcUSD holders) receives the excess");
    }

    /// The spike only lasts until the next DebtToken mint/burn: any party can reset with a 1-wei repay.
    function test_ORC_H2_anyInteractionResets() public {
        vm.prank(attacker);
        aave.borrow(AAVE_SUPPLY - AAVE_BORROWED);
        _poke();
        _timeTravel(BLOCK);
        vm.prank(attacker);
        aave.repay(AAVE_SUPPLY - AAVE_BORROWED);

        _poke(); // keeper / agent refresh
        uint256 idx0 = debtToken.index();
        _timeTravel(HOLD);
        uint256 apr = (debtToken.index() * 1e27 / idx0 - 1e27) * 365 days / HOLD;
        console.log("APR after a refresh (ray)          ", apr);
        assertApproxEqRel(apr, 0.1878e27, 0.02e18);
    }
}
