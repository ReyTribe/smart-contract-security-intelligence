// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import { DebtToken } from "../../contracts/lendingPool/tokens/DebtToken.sol";
import { TestDeployer } from "../deploy/TestDeployer.sol";
import { console } from "forge-std/console.sol";

/// FEE-H1: FeeAuction.currentPrice depends only on time since the last buy (start = max(2*lastPrice, minStartPrice),
/// linear decay to 10% of start over `duration`, then flat). buy() hands over the ENTIRE balance at that price.
/// When vault-interest realization is blocked (Lender.pauseAsset -> maxRealization = 0, or availableBalance == 0)
/// longer than the auction duration, the backlog is realized in one jump and sold at the floor price.
/// Competition cannot fix this: every competitor faces the same deterministic price in that block, so the surplus
/// goes to the fastest searcher / block builder, never to stcUSD holders.
contract FEE_H1_Test is TestDeployer {
    address agent;
    DebtToken debtToken;
    address[] assets;
    uint256[] mins;

    uint256 rampValue;
    uint256 steadyValue;
    uint256 dailyInterest;
    uint256 constant BORROW = 10_000_000e6; // 10M USDC lent to one agent

    function useMockBackingNetwork() internal pure override returns (bool) {
        return true;
    }

    function setUp() public {
        _deployCapTestEnvironment();
        _initTestVaultLiquidity(usdVault);

        agent = _getRandomAgent();
        debtToken = DebtToken(usdVault.debtTokens[_getAssetIndex(usdVault, address(usdc))]);

        // deep USDC liquidity in cUSD
        address lp = makeAddr("big_lp");
        vm.startPrank(lp);
        _initTestUserMintCapToken(usdVault, address(usdc), lp, 20_000_000e6);
        vm.stopPrank();

        _setMockNetworkMiddlewareAgentCoverage(env, agent, 100_000_000e8);
        vm.prank(agent);
        lender.borrow(address(usdc), BORROW, agent);

        assets.push(address(usdc));
        mins.push(0);
    }

    function _fundCap(address who, uint256 usdtAmount) internal {
        vm.startPrank(who);
        _initTestUserMintCapToken(usdVault, address(usdt), who, usdtAmount);
        cUSD.approve(address(cUSDFeeAuction), type(uint256).max);
        vm.stopPrank();
    }

    /// value of what a buyer could get right now (auction balance + permissionlessly realizable interest), 18 dec
    function _lotValue() internal view returns (uint256) {
        return (usdc.balanceOf(address(cUSDFeeAuction)) + lender.maxRealization(address(usdc))) * 1e12;
    }

    /// buyer realizes (if possible) and buys everything; returns (pricePaid, lotValue) in cUSD 18 dec
    function _realizeAndBuy(address buyer) internal returns (uint256 price, uint256 value) {
        vm.startPrank(buyer);
        if (lender.maxRealization(address(usdc)) > 0) lender.realizeInterest(address(usdc));
        value = usdc.balanceOf(address(cUSDFeeAuction)) * 1e12;
        price = cUSDFeeAuction.currentPrice();
        uint256 capBefore = cUSD.balanceOf(buyer);
        uint256 usdcBefore = usdc.balanceOf(buyer);
        cUSDFeeAuction.buy(price, assets, mins, buyer, block.timestamp);
        assertEq(capBefore - cUSD.balanceOf(buyer), price, "paid price");
        assertEq((usdc.balanceOf(buyer) - usdcBefore) * 1e12, value, "got whole lot");
        vm.stopPrank();
    }

    /// Competitive bots: every `step`, if price <= lot value, a bot realizes and buys. Returns (sumPaid, sumValue).
    function _competitiveMarket(address bot, uint256 totalTime, uint256 step, bool log)
        internal
        returns (uint256 paid, uint256 value, uint256 buys)
    {
        for (uint256 t; t < totalTime; t += step) {
            _timeTravel(step);
            uint256 lv = _lotValue();
            if (lv > 0 && cUSDFeeAuction.currentPrice() <= lv) {
                (uint256 p, uint256 v) = _realizeAndBuy(bot);
                paid += p;
                value += v;
                buys++;
                if (log) console.log("  buy: paid / lot value (cUSD wei)", p, v);
            }
        }
    }

    /// Control + attack in one timeline.
    function test_FEE_H1_backlog_sold_at_floor_price() public {
        address bot = makeAddr("competitive_bot");
        address attacker = makeAddr("attacker");
        _fundCap(bot, 1_000_000e6);
        _fundCap(attacker, 1_000_000e6);

        // ---- Phase 1: ramp-up from minStartPrice (1 cUSD), price doubles per buy ----
        {
            (uint256 rp, uint256 rv, uint256 rb) = _competitiveMarket(bot, 3 days, 10 minutes, false);
            console.log("ramp-up 3d: buys / paid / value", rb, rp, rv);
            rampValue = rv;
        }
        // realistic accrual: one day of vault interest at the configured rates (10% market + utilization premium)
        {
            uint256 snap = vm.snapshotState();
            uint256 r0 = lender.maxRealization(address(usdc));
            _timeTravel(1 days);
            uint256 d = lender.maxRealization(address(usdc)) - r0;
            vm.revertToState(snap); // also reverts test-contract storage, so assign afterwards
            dailyInterest = d;
            console.log("vault interest per day on 10M USDC borrow (USDC 6dec):", dailyInterest);
            console.log("  => annualized bps:", dailyInterest * 365 * 10_000 / BORROW);
        }

        // ---- Phase 2 (CONTROL): competitive steady state, lots accrue continuously ----
        {
            (uint256 sp, uint256 sv, uint256 sb) = _competitiveMarket(bot, 4 days, 10 minutes, false);
            console.log("CONTROL steady 4d: buys", sb);
            console.log("  paid (cUSD wei)      ", sp);
            console.log("  lot value (cUSD wei) ", sv);
            console.log("  efficiency bps       ", sp * 10_000 / sv);
            assertGt(sp * 10_000 / sv, 9_000, "control: competition prices continuous lots near fair value");
            steadyValue = sv;
        }

        uint256 startBefore = cUSDFeeAuction.startPrice();
        console.log("auction startPrice before pause (cUSD wei):", startBefore);

        // ---- Phase 3: realization blocked (routine admin pause of USDC reserve) for 7 days ----
        vm.prank(env.users.lender_admin);
        lender.pauseAsset(address(usdc), true);
        // bots keep watching every 10 min, but nothing is buyable (lot == 0, realize reverts)
        {
            (,, uint256 pausedBuys) = _competitiveMarket(bot, 7 days, 10 minutes, false);
            assertEq(pausedBuys, 0, "nothing to buy while paused");
        }
        uint256 floorPrice = cUSDFeeAuction.currentPrice();
        assertEq(floorPrice, startBefore / 10, "price sits at the 10% floor");

        // ---- Phase 4: unpause; in the very same block the first searcher realizes + buys ----
        vm.prank(env.users.lender_admin);
        lender.pauseAsset(address(usdc), false);
        uint256 lv0 = _lotValue();
        // Every competitor sees the identical price this block: competition cannot raise it.
        assertEq(cUSDFeeAuction.currentPrice(), floorPrice);
        (uint256 paid, uint256 value) = _realizeAndBuy(attacker);
        assertEq(value, lv0);
        uint256 extracted = value - paid;
        console.log("ATTACK after 7d pause:");
        console.log("  backlog lot value (cUSD wei)", value);
        console.log("  price paid (cUSD wei)       ", paid);
        console.log("  value lost by stcUSD (wei)  ", extracted);
        console.log("  paid / value bps            ", paid * 10_000 / value);

        // restart price does not track the lot: 2 * floor
        console.log("  new startPrice (cUSD wei)   ", cUSDFeeAuction.startPrice());
        assertEq(cUSDFeeAuction.startPrice(), paid * 2 < 1e18 ? 1e18 : paid * 2);
        assertLt(cUSDFeeAuction.startPrice(), value / 5, "restart price is unrelated to the lot just sold");

        // impact: >95% of 7 days of protocol interest leaks; vs. control >90% captured
        assertLt(paid * 10_000 / value, 500, "backlog sold for <5% of value");
        assertGt(extracted, 6 * dailyInterest * 1e12, ">6 days of interest extracted");

        // README: yield loss >0.01% of stcUSD yield is Medium. Loss relative to the 7d+ of yield in the window:
        console.log("  loss as bps of the whole 14-day window's yield", extracted * 10_000 / (rampValue + steadyValue + value));
    }

    /// Full-utilization variant: no admin action. availableBalance(USDC) == 0 blocks realization; liquidity
    /// returns via a permissionless mint, and the minter atomically realizes + buys at the floor.
    function test_FEE_H1_full_utilization_variant() public {
        address bot = makeAddr("competitive_bot");
        address attacker = makeAddr("attacker");
        _fundCap(bot, 1_000_000e6);
        _fundCap(attacker, 1_000_000e6);

        // reach steady state
        _competitiveMarket(bot, 5 days, 10 minutes, false);
        uint256 startBefore = cUSDFeeAuction.startPrice();

        // agent borrows the remaining idle USDC (full utilization)
        _setMockNetworkMiddlewareAgentCoverage(env, agent, 1_000_000_000e8);
        vm.prank(agent);
        lender.borrow(address(usdc), type(uint256).max, agent);
        uint256 rest = cUSD.availableBalance(address(usdc));
        if (rest > 0) {
            vm.prank(agent);
            lender.borrow(address(usdc), rest, agent);
        }
        assertEq(cUSD.availableBalance(address(usdc)), 0, "100% utilization");

        (,, uint256 buys) = _competitiveMarket(bot, 7 days, 10 minutes, false);
        assertEq(buys, 0, "nothing realizable at 100% utilization");
        assertEq(cUSDFeeAuction.currentPrice(), startBefore / 10);

        // attacker supplies USDC (mint cUSD), then realize + buy in the same tx sequence
        vm.startPrank(attacker);
        _initTestUserMintCapToken(usdVault, address(usdc), attacker, 1_000_000e6);
        vm.stopPrank();
        (uint256 paid, uint256 value) = _realizeAndBuy(attacker);
        console.log("UTILIZATION variant: lot value / paid (cUSD wei)", value, paid);
        console.log("  paid / value bps", paid * 10_000 / value);
        assertLt(paid * 10_000 / value, 500);
    }
}
