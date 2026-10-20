// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import {Covenant, MarketId, MarketParams} from "../../src/Covenant.sol";
import {LatentSwapLEX} from "../../src/lex/latentswap/LatentSwapLEX.sol";
import {LSErrors} from "../../src/lex/latentswap/libraries/LSErrors.sol";
import {FixedPoint} from "../../src/lex/latentswap/libraries/FixedPoint.sol";
import {IERC20, AssetType, RedeemParams, MintParams, SwapParams} from "../../src/interfaces/ICovenant.sol";
import {ILatentSwapLEX} from "../../src/lex/latentswap/interfaces/ILatentSwapLEX.sol";
import {SynthTokens} from "../../src/interfaces/ILiquidExchangeModel.sol";
import {MockOracle} from "../mocks/MockOracle.sol";
import {MockERC20} from "../mocks/MockERC20.sol";
import {LatentSwapLib} from "../../src/periphery/libraries/LatentSwapLib.sol";

/// DOS-H1: lastETWAPBaseSupply is not reset when a full redeem empties a market.
/// Newcomers who enter the emptied market cannot make any partial redeem or
/// synth->BASE swap (E_LEX_RedeemCapExceeded) for hours, while the same
/// newcomers in a market that was never large can exit immediately.
contract DOS_H1 is Test {
    uint160 internal constant P_MAX = uint160((1095445 * FixedPoint.Q96) / 1000000);
    uint160 internal constant P_MIN = uint160(FixedPoint.Q192 / P_MAX);

    Covenant covenant;
    LatentSwapLEX lex;
    MarketId mid;
    MarketParams mp;
    address base;
    address quote;
    address oracle;
    address aT;
    address zT;
    address whale = address(0xA11CE);
    address bob = address(0xB0B);
    address eve = address(0xE7E);

    function setUp() public {
        oracle = address(new MockOracle(address(this)));
        base = address(new MockERC20(address(this), "B", "B", 18));
        quote = address(new MockERC20(address(this), "Q", "Q", 18));
        covenant = new Covenant(address(this));
        lex = new LatentSwapLEX(address(this), address(covenant), P_MAX, P_MIN,
            LatentSwapLib.getSqrtPriceFromLTVX96(P_MIN, P_MAX, 9500),
            LatentSwapLib.getSqrtPriceFromLTVX96(P_MIN, P_MAX, 9999),
            5012540000000000, 30 days, 0);
        covenant.setEnabledLEX(address(lex), true);
        covenant.setEnabledCurator(oracle, true);
        mp = MarketParams({baseToken: base, quoteToken: quote, curator: oracle, lex: address(lex)});
        mid = covenant.createMarket(mp, hex"");
        SynthTokens memory s = ILatentSwapLEX(address(lex)).getSynthTokens(mid);
        aT = s.aToken;
        zT = s.zToken;
        address[3] memory us = [whale, bob, eve];
        for (uint256 i; i < 3; i++) {
            MockERC20(base).mint(us[i], 1e30);
            vm.prank(us[i]);
            IERC20(base).approve(address(covenant), type(uint256).max);
        }
    }

    // ---------------- helpers ----------------
    function _mint(address u, uint256 amt) internal {
        MintParams memory p = MintParams({marketId: mid, marketParams: mp, baseAmountIn: amt, to: u,
            minATokenAmountOut: 0, minZTokenAmountOut: 0, data: hex"", msgValue: 0});
        vm.prank(u);
        covenant.mint(p);
    }

    function _tryMint(address u, uint256 amt) internal returns (bool ok) {
        MintParams memory p = MintParams({marketId: mid, marketParams: mp, baseAmountIn: amt, to: u,
            minATokenAmountOut: 0, minZTokenAmountOut: 0, data: hex"", msgValue: 0});
        vm.prank(u);
        try covenant.mint(p) { ok = true; } catch { ok = false; }
    }

    function _redeemParams(address u, uint256 a, uint256 z) internal view returns (RedeemParams memory) {
        return RedeemParams({marketId: mid, marketParams: mp, aTokenAmountIn: a, zTokenAmountIn: z, to: u,
            minAmountOut: 0, data: hex"", msgValue: 0});
    }

    function _swapParams(address u, AssetType i, uint256 amt) internal view returns (SwapParams memory) {
        return SwapParams({marketId: mid, marketParams: mp, assetIn: i, assetOut: AssetType.BASE, to: u,
            amountSpecified: amt, amountLimit: 0, isExactIn: true, data: hex"", msgValue: 0});
    }

    function _tryRedeem(address u, uint256 a, uint256 z) internal returns (bool ok) {
        RedeemParams memory p = _redeemParams(u, a, z);
        vm.prank(u);
        try covenant.redeem(p) { ok = true; } catch { ok = false; }
    }

    function _tick(uint256 dt) internal {
        vm.warp(block.timestamp + dt);
        vm.roll(block.number + dt / 12);
        covenant.updateState(mid, mp, hex"", 0);
    }

    function _etwap() internal view returns (uint256) {
        return ILatentSwapLEX(address(lex)).getLexState(mid).lastETWAPBaseSupply;
    }

    function _baseSupply() internal view returns (uint256) {
        return covenant.getMarketState(mid).baseSupply;
    }

    /// Newcomers enter with an identical schedule in both scenarios: one minute after the previous step bob
    /// deposits 10 BASE; after one hour (updateState every 5 min) eve deposits 4 BASE. The schedule is chosen so it
    /// also respects the mint cap of a genuinely fresh market (eve's deposit must fit under 2*ETWAP there).
    function _newcomersEnter() internal {
        _tick(1 minutes);
        _mint(bob, 10e18);
        for (uint256 i; i < 12; i++) _tick(5 minutes);
        _mint(eve, 4e18);
        assertEq(_baseSupply(), 14e18, "newcomers own the whole market");
    }

    /// Asserts bob can (or cannot) reduce his position by 10% via redeem and via zToken->BASE / aToken->BASE swaps.
    function _bobPartialExitWorks() internal returns (bool redeemOk, bool swapZOk, bool swapAOk) {
        uint256 a = IERC20(aT).balanceOf(bob) / 10;
        uint256 z = IERC20(zT).balanceOf(bob) / 10;
        uint256 snap = vm.snapshot();
        redeemOk = _tryRedeem(bob, a, z);
        vm.revertTo(snap);
        snap = vm.snapshot();
        SwapParams memory sz = _swapParams(bob, AssetType.DEBT, z);
        vm.prank(bob);
        try covenant.swap(sz) { swapZOk = true; } catch { swapZOk = false; }
        vm.revertTo(snap);
        snap = vm.snapshot();
        SwapParams memory sa = _swapParams(bob, AssetType.LEVERAGE, a);
        vm.prank(bob);
        try covenant.swap(sa) { swapAOk = true; } catch { swapAOk = false; }
        vm.revertTo(snap);
    }

    // ---------------- attack ----------------
    function test_DOS_H1_staleEtwapFreezesNewcomers() public {
        // 1. Whale is the sole holder of a 1000-BASE market for 6 hours (updateState every 5 min) -> ETWAP ~ 1000.
        _mint(whale, 1000e18);
        for (uint256 i; i < 72; i++) _tick(5 minutes);
        uint256 etwapBefore = _etwap();
        emit log_named_decimal_uint("ETWAP before whale exit", etwapBefore, 18);

        // 2. Whale fully redeems: no redeem cap, market empties, ETWAP is NOT reset.
        RedeemParams memory full = _redeemParams(whale, IERC20(aT).balanceOf(whale), IERC20(zT).balanceOf(whale));
        vm.prank(whale);
        covenant.redeem(full);
        assertEq(_baseSupply(), 0, "market emptied");
        assertGt(_etwap(), 900e18, "ETWAP still reflects the old 1000-BASE market");

        // 3. Newcomers enter the empty market.
        _newcomersEnter();
        emit log_named_decimal_uint("ETWAP after newcomers enter", _etwap(), 18);

        // 4. IMPACT: every partial exit reverts with E_LEX_RedeemCapExceeded.
        uint256 a = IERC20(aT).balanceOf(bob) / 10;
        uint256 z = IERC20(zT).balanceOf(bob) / 10;
        RedeemParams memory rp = _redeemParams(bob, a, z);
        RedeemParams memory dust = _redeemParams(bob, 1, 1);
        SwapParams memory spZ = _swapParams(bob, AssetType.DEBT, z);
        SwapParams memory spA = _swapParams(bob, AssetType.LEVERAGE, a);
        vm.prank(bob);
        vm.expectRevert(LSErrors.E_LEX_RedeemCapExceeded.selector);
        covenant.redeem(rp);
        vm.prank(bob);
        vm.expectRevert(LSErrors.E_LEX_RedeemCapExceeded.selector);
        covenant.redeem(dust); // even a dust redeem
        vm.prank(bob);
        vm.expectRevert(LSErrors.E_LEX_RedeemCapExceeded.selector);
        covenant.swap(spZ);
        vm.prank(bob);
        vm.expectRevert(LSErrors.E_LEX_RedeemCapExceeded.selector);
        covenant.swap(spA);

        // 5. Neither newcomer can leave fully either (each holds only half), so funds are frozen.
        assertFalse(_tryRedeem(eve, IERC20(aT).balanceOf(eve), IERC20(zT).balanceOf(eve)), "eve full exit blocked");

        // 6. Measure the freeze: poke updateState every 5 minutes until bob's 10% redeem goes through.
        uint256 t0 = block.timestamp;
        bool ok;
        for (uint256 i; i < 120 && !ok; i++) {
            _tick(5 minutes);
            (ok,,) = _bobPartialExitWorks();
        }
        assertTrue(ok, "eventually unfrozen within 10h");
        uint256 frozenMinutes = (block.timestamp - t0) / 60;
        emit log_named_uint("minutes bob's 10% redeem stayed frozen", frozenMinutes);
        assertGe(frozenMinutes, 120, "newcomers frozen for at least 2 hours");
    }

    // ---------------- control ----------------
    /// Same newcomers, same deposits, same timing, in a market that was never large: exit works immediately.
    function test_DOS_H1_control_neverLargeMarket() public {
        // Same 6h of elapsed time and pokes as the attack scenario, but nobody ever deposited.
        for (uint256 i; i < 72; i++) _tick(5 minutes);
        assertEq(_etwap(), 0, "fresh market ETWAP");
        assertEq(_baseSupply(), 0, "market empty, as after the whale exit");
        _newcomersEnter();
        emit log_named_decimal_uint("control ETWAP after newcomers enter", _etwap(), 18);
        (bool redeemOk, bool swapZOk, bool swapAOk) = _bobPartialExitWorks();
        assertTrue(redeemOk, "control: 10% redeem works");
        assertTrue(swapZOk, "control: zToken->BASE swap works");
        assertTrue(swapAOk, "control: aToken->BASE swap works");
        assertTrue(_tryRedeem(bob, IERC20(aT).balanceOf(bob) / 10, IERC20(zT).balanceOf(bob) / 10), "control: redeem executes");
    }
}
