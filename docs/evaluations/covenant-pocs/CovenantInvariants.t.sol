// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import {Covenant, MarketId, MarketParams, MarketState} from "../../../src/Covenant.sol";
import {LatentSwapLEX} from "../../../src/lex/latentswap/LatentSwapLEX.sol";
import {SynthTokens} from "../../../src/interfaces/ICovenant.sol";
import {FixedPoint} from "../../../src/lex/latentswap/libraries/FixedPoint.sol";
import {MockOracle} from "../../mocks/MockOracle.sol";
import {MockERC20} from "../../mocks/MockERC20.sol";
import {LatentSwapLib} from "../../../src/periphery/libraries/LatentSwapLib.sol";
import {UtilsLib} from "../../../src/libraries/Utils.sol";
import {IERC20} from "@openzeppelin/token/ERC20/IERC20.sol";
import {CovHandler} from "./CovenantHandler.sol";

contract CovenantInvariants is Test {
    uint160 internal constant P_MAX = uint160((1095445 * FixedPoint.Q96) / 1000000);
    uint160 internal constant P_MIN = uint160(FixedPoint.Q192 / P_MAX);
    uint32 internal constant DURATION = 30 * 24 * 60 * 60;
    int64 internal constant LN_RATE_BIAS = 5012540000000000;

    Covenant cov;
    MockOracle oracle;
    MockERC20 base;
    CovHandler h;
    MarketId[3] ids;
    address[3] aTok;
    address[3] zTok;

    function setUp() public {
        vm.warp(1_700_000_000);
        uint160 limH = LatentSwapLib.getSqrtPriceFromLTVX96(P_MIN, P_MAX, 9500);
        uint160 limMax = LatentSwapLib.getSqrtPriceFromLTVX96(P_MIN, P_MAX, 9999);

        oracle = new MockOracle(address(this));
        oracle.setPrice(2000e18);
        base = new MockERC20(address(this), "Wrapped Ether", "WETH", 18);
        MockERC20 quoteA = new MockERC20(address(this), "Dai", "DAI", 18);
        MockERC20 quoteB = new MockERC20(address(this), "USD Coin", "USDC", 6);

        cov = new Covenant(address(this));
        cov.setDefaultFee(UtilsLib.encodeFee(1000, 100)); // 10% of yield, 1% tvl / yr

        LatentSwapLEX lex0 = new LatentSwapLEX(address(this), address(cov), P_MAX, P_MIN, limH, limMax, LN_RATE_BIAS, DURATION, 0);
        LatentSwapLEX lex1 = new LatentSwapLEX(address(this), address(cov), P_MAX, P_MIN, limH, limMax, LN_RATE_BIAS, DURATION, 30);
        cov.setEnabledLEX(address(lex0), true);
        cov.setEnabledLEX(address(lex1), true);
        cov.setEnabledCurator(address(oracle), true);

        MarketParams[3] memory mps;
        mps[0] = MarketParams(address(base), address(quoteA), address(oracle), address(lex0));
        mps[1] = MarketParams(address(base), address(quoteB), address(oracle), address(lex1));
        mps[2] = MarketParams(address(base), address(quoteB), address(oracle), address(lex0));
        for (uint256 i; i < 3; i++) {
            ids[i] = cov.createMarket(mps[i], hex"");
            SynthTokens memory st = LatentSwapLEX(mps[i].lex).getSynthTokens(ids[i]);
            aTok[i] = st.aToken;
            zTok[i] = st.zToken;
        }
        lex0.setMarketNoCapLimit(ids[0], 255); // market 0: no mint/redeem caps

        for (uint256 i; i < 4; i++) base.mint(address(uint160(0xA11CE0 + i)), 1e30);
        h = new CovHandler(cov, oracle, base, address(this), mps, ids, aTok, zTok);
        base.transferOwnership(address(h));
        oracle.transferOwnership(address(h));

        targetContract(address(h));
        bytes4[] memory sels = new bytes4[](27);
        sels[0] = CovHandler.mint.selector;
        sels[1] = CovHandler.mint.selector;
        sels[2] = CovHandler.redeem.selector;
        sels[3] = CovHandler.exitAll.selector;
        sels[4] = CovHandler.swap.selector;
        sels[5] = CovHandler.swap.selector;
        sels[6] = CovHandler.attackerTinySwap.selector;
        sels[7] = CovHandler.attackerTinySwap.selector;
        sels[8] = CovHandler.attackerEmptyAndReenter.selector;
        sels[9] = CovHandler.attackerCycle.selector;
        sels[10] = CovHandler.attackerCycle.selector;
        sels[11] = CovHandler.splitVsWhole.selector;
        sels[12] = CovHandler.routeEquivalence.selector;
        sels[13] = CovHandler.pathIndependence.selector;
        sels[14] = CovHandler.warp.selector;
        sels[15] = CovHandler.movePrice.selector;
        sels[16] = CovHandler.updateState.selector;
        sels[17] = CovHandler.ownerSetFee.selector;
        sels[18] = CovHandler.ownerCollect.selector;
        sels[19] = CovHandler.donate.selector;
        sels[20] = CovHandler.ethMulticall.selector;
        sels[21] = CovHandler.pauseToggle.selector;
        sels[22] = CovHandler.flashSameBlock.selector;
        sels[23] = CovHandler.exitAll.selector;
        sels[24] = CovHandler.transferSynth.selector;
        sels[25] = CovHandler.attackerRedeemAllButDust.selector;
        sels[26] = CovHandler.transferSynth.selector;
        targetSelector(FuzzSelector(address(h), sels));
    }

    function _noBreak(uint256 inv) internal view {
        if (h.breakCount(inv) > 0) {
            console.log("INV broken:", inv, h.breakMsg(inv));
        }
        assertEq(h.breakCount(inv), 0, h.breakMsg(inv));
    }

    function invariant_INV01_solvency() public view {
        uint256 sum;
        for (uint256 m; m < 3; m++) {
            MarketState memory s = cov.getMarketState(ids[m]);
            sum += s.baseSupply + s.protocolFeeGrowth;
        }
        uint256 bal = base.balanceOf(address(cov));
        assertGe(bal, sum, "INV-01: balance < sum(baseSupply + fees)");
        assertEq(bal, sum + h.donated(), "INV-01: unexplained base balance");
    }

    function invariant_INV02_silo() public view {
        _noBreak(2);
        // market 2 is used only by the attacker: he can never take out more than he put in
        assertLe(h.attackerOutC(), h.attackerInC(), "INV-02/05: sandbox market paid out more than deposited");
    }

    function invariant_INV03_feeConservation() public view {
        for (uint256 m; m < 3; m++) {
            MarketState memory s = cov.getMarketState(ids[m]);
            assertEq(int256(s.baseSupply + s.protocolFeeGrowth), h.net(m), "INV-03: baseSupply+fees != net user flow");
        }
    }

    function invariant_INV05_noCircularArb() public view {
        _noBreak(5);
    }

    function invariant_INV06_splitVsWhole() public view {
        _noBreak(6);
    }

    function invariant_INV07_routeEquivalence() public view {
        _noBreak(7);
    }

    function invariant_INV08_fullRedeemOnlyDust() public view {
        _noBreak(8);
    }

    function invariant_INV09_undercollatProRata() public view {
        _noBreak(9);
    }

    function invariant_INV10_priceBounds() public view {
        _noBreak(10);
        for (uint256 m; m < 3; m++) {
            (MarketParams memory mp, MarketId id, , ) = h.market(m);
            uint160 p = LatentSwapLEX(mp.lex).getLexState(id).lastSqrtPriceX96;
            assertGe(p, P_MIN, "INV-10 low");
            assertLe(p, P_MAX, "INV-10 high");
        }
    }

    function invariant_INV11_liveness() public {
        _noBreak(11);
        string memory err = h.checkLiveness();
        assertEq(bytes(err).length, 0, err);
    }

    function invariant_INV12_accrualPath() public view {
        _noBreak(12);
    }

    function invariant_INV13_caps() public view {
        _noBreak(13);
    }

    function invariant_INV14_synthSupply() public view {
        _noBreak(14);
        address[] memory hs = h.holders();
        for (uint256 m; m < 3; m++) {
            uint256 sa;
            uint256 sz;
            for (uint256 i; i < hs.length; i++) {
                sa += IERC20(aTok[m]).balanceOf(hs[i]);
                sz += IERC20(zTok[m]).balanceOf(hs[i]);
            }
            assertEq(sa, IERC20(aTok[m]).totalSupply(), "INV-14 aToken supply != sum of holders");
            assertEq(sz, IERC20(zTok[m]).totalSupply(), "INV-14 zToken supply != sum of holders");
        }
    }

    function invariant_INV16_eth() public view {
        _noBreak(16);
        assertEq(address(cov).balance, 0, "INV-16 Covenant holds ETH");
        for (uint256 m; m < 3; m++) {
            (MarketParams memory mp, , , ) = h.market(m);
            assertEq(mp.lex.balance, 0, "INV-16 LEX holds ETH");
        }
    }

    function invariant_INV18_feeNotRetroactive() public view {
        _noBreak(18);
    }

    function invariant_INV19_lifecycle() public view {
        _noBreak(19);
    }

    function afterInvariant() public view {
        if (!vm.envOr("SCSI_STATS", false)) return;
        string memory st = string.concat(
            "cycles=", vm.toString(h.cycleRuns()), " maxCycleProfit=", vm.toString(h.maxCycleProfit()),
            " tiny=", vm.toString(h.tinySwapCount()), " reentries=", vm.toString(h.reentryCount()),
            " emptied=", vm.toString(h.emptiedCount()), " nearFull=", vm.toString(h.nearFullCount()), " selfDustFull=", vm.toString(h.selfDustFullCount())
        );
        st = string.concat(
            st,
            " splitEx=", vm.toString(h.maxSplitExcess()), " splitPpm=", vm.toString(h.maxSplitPpm()), " splitOver1e-12=", vm.toString(h.splitBreaks()), " notionalPathPpm=", vm.toString(h.maxPathDevBps()),
            " feePathPpm=", vm.toString(h.maxFeePathDevPpm()), " pathNormal1d=", vm.toString(h.maxPathDevNormalPpm()), " pathOfGrowth=", vm.toString(h.maxPathDevOfGrowthPpm()), " ucSeen=", vm.toString(h.ucSeen()), " orphanSkips=", vm.toString(h.orphanSkips()), " inv09=", vm.toString(h.inv09Checks()), " mint/redeem/swap=",
            string.concat(vm.toString(h.calls("mint")), "/", vm.toString(h.calls("redeem")), "/", vm.toString(h.calls("swap")))
        );
        revert(st);
    }
}
