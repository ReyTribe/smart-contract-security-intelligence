// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import {Covenant, MarketId, MarketParams, MarketState} from "../../../src/Covenant.sol";
import {LatentSwapLEX} from "../../../src/lex/latentswap/LatentSwapLEX.sol";
import {LexState, LexParams} from "../../../src/lex/latentswap/interfaces/ILatentSwapLEX.sol";
import {LSErrors} from "../../../src/lex/latentswap/libraries/LSErrors.sol";
import {FixedPoint} from "../../../src/lex/latentswap/libraries/FixedPoint.sol";
import {AssetType, SwapParams, RedeemParams, MintParams, TokenPrices} from "../../../src/interfaces/ICovenant.sol";
import {MockOracle} from "../../mocks/MockOracle.sol";
import {MockERC20} from "../../mocks/MockERC20.sol";
import {UtilsLib} from "../../../src/libraries/Utils.sol";
import {IERC20} from "@openzeppelin/token/ERC20/IERC20.sol";

/// @notice Invariant handler for Covenant core + LatentSwapLEX.
/// Markets: 0 = no caps / fee 0, 1 = default caps / fee 30bps / 6-dec quote, 2 = attacker sandbox (only attacker uses it).
contract CovHandler is Test {
    Covenant public cov;
    MockOracle public oracle;
    MockERC20 public base;
    address public owner;
    MarketParams[3] internal mps;
    MarketId[3] public ids;
    address[3] public aTok;
    address[3] public zTok;
    LexParams[3] internal lps;

    address[] public actors; // 0..2 users, 3 attacker
    address public attacker;
    address public feeSink = address(0xFEE5);

    uint256 public price; // oracle price (WAD)

    // ghosts
    int256[3] public net; // base in - base out per market (fee collection counted as out)
    uint256 public donated;
    uint256 public attackerInC;
    uint256 public attackerOutC;
    bool[3] public paused;

    mapping(uint256 => uint256) public breakCount;
    mapping(uint256 => string) public breakMsg;
    mapping(bytes32 => uint256) public calls;

    uint256 public maxCycleProfit;
    uint256 public cycleRuns;
    uint256 public maxSplitExcess;
    uint256 public maxSplitPpm;
    uint256 public splitBreaks;
    uint256 public maxPathDevBps;
    uint256 public maxFeePathDevPpm;
    uint256 public maxPathDevNormalPpm;
    uint256 public maxPathDevOfGrowthPpm;
    uint256 public emptiedCount;
    uint256 public reentryCount;
    uint256 public tinySwapCount;
    uint256 public nearFullCount;
    uint256 public selfDustFullCount;
    uint256 public ucSeen;
    uint256 public orphanSkips;
    uint256 public inv09Checks;

    struct MS {
        uint256 bs;
        uint128 pfg;
        bytes32 lexHash;
        uint256 aS;
        uint256 zS;
        uint160 sqrtP;
        uint256 etwap;
        uint256 notional;
        uint96 ts;
    }

    constructor(
        Covenant cov_,
        MockOracle oracle_,
        MockERC20 base_,
        address owner_,
        MarketParams[3] memory mps_,
        MarketId[3] memory ids_,
        address[3] memory aTok_,
        address[3] memory zTok_
    ) {
        cov = cov_;
        oracle = oracle_;
        base = base_;
        owner = owner_;
        for (uint256 i; i < 3; i++) {
            mps[i] = mps_[i];
            ids[i] = ids_[i];
            aTok[i] = aTok_[i];
            zTok[i] = zTok_[i];
            lps[i] = LatentSwapLEX(mps_[i].lex).getLexParams();
        }
        price = 2000e18;
        for (uint256 i; i < 4; i++) {
            address a = address(uint160(0xA11CE0 + i));
            actors.push(a);
            vm.prank(a);
            base.approve(address(cov), type(uint256).max);
            vm.deal(a, 100 ether);
        }
        attacker = actors[3];
    }

    // ------------------------------------------------------------------ helpers

    function _brk(uint256 inv, string memory m) internal {
        breakCount[inv]++;
        if (bytes(breakMsg[inv]).length == 0) breakMsg[inv] = m;
    }

    function _actor(uint256 s) internal view returns (address) {
        return actors[s % actors.length];
    }

    function _mkt(uint256 s, address who) internal pure returns (uint256) {
        return who == address(uint160(0xA11CE0 + 3)) ? s % 3 : s % 2;
    }

    function _amt(uint256 s, uint256 maxExp) internal pure returns (uint256) {
        uint256 e = s % (maxExp + 1);
        return _bound(uint256(keccak256(abi.encode(s))), 1, 10 ** e);
    }

    function _lex(uint256 m) internal view returns (LatentSwapLEX) {
        return LatentSwapLEX(mps[m].lex);
    }

    function _snap(uint256 m) internal view returns (MS memory s) {
        MarketState memory st = cov.getMarketState(ids[m]);
        LexState memory ls = _lex(m).getLexState(ids[m]);
        s.bs = st.baseSupply;
        s.pfg = st.protocolFeeGrowth;
        s.lexHash = keccak256(abi.encode(ls));
        s.aS = IERC20(aTok[m]).totalSupply();
        s.zS = IERC20(zTok[m]).totalSupply();
        s.sqrtP = ls.lastSqrtPriceX96;
        s.etwap = ls.lastETWAPBaseSupply;
        s.notional = ls.lastDebtNotionalPrice;
        s.ts = ls.lastUpdateTimestamp;
    }

    function _snapAll() internal view returns (MS[3] memory s) {
        for (uint256 i; i < 3; i++) s[i] = _snap(i);
    }

    function _post(uint256 m, MS[3] memory pre, string memory what) internal {
        // INV-02 siloing: other markets untouched
        for (uint256 i; i < 3; i++) {
            if (i == m) continue;
            MS memory s = _snap(i);
            if (s.bs != pre[i].bs || s.pfg != pre[i].pfg || s.lexHash != pre[i].lexHash || s.aS != pre[i].aS || s.zS != pre[i].zS)
                _brk(2, string.concat(what, ": touched another market"));
        }
        // INV-10 price bounds
        MS memory p = _snap(m);
        if (p.sqrtP == lps[m].edgeSqrtPriceX96_B) ucSeen++;
        if (p.sqrtP < lps[m].edgeSqrtPriceX96_A || p.sqrtP > lps[m].edgeSqrtPriceX96_B)
            _brk(10, string.concat(what, ": price out of [A,B] ", vm.toString(uint256(p.sqrtP))));
        // INV-19 pause blocks value-moving calls
        if (paused[m]) _brk(19, string.concat(what, ": succeeded on paused market"));
        // INV-13 ETWAP must not move within the same block
        if (pre[m].ts == block.timestamp && pre[m].etwap != p.etwap)
            _brk(13, string.concat(what, ": ETWAP moved within one block"));
        // INV-11 helper: track emptied markets
        if (p.bs == 0 && pre[m].bs > 0) emptiedCount++;
    }


    function _bal(address t, address who) internal view returns (uint256) {
        return IERC20(t).balanceOf(who);
    }

    function _mintP(uint256 m, uint256 amt, address to) internal view returns (MintParams memory) {
        return MintParams(ids[m], mps[m], amt, to, 0, 0, "", 0);
    }

    function _redeemP(uint256 m, uint256 a, uint256 z, address to) internal view returns (RedeemParams memory) {
        return RedeemParams(ids[m], mps[m], a, z, to, 0, "", 0);
    }

    function _swapP(
        uint256 m,
        AssetType i,
        AssetType o,
        uint256 amt,
        bool exactIn,
        address to
    ) internal view returns (SwapParams memory p) {
        p.marketId = ids[m];
        p.marketParams = mps[m];
        p.assetIn = i;
        p.assetOut = o;
        p.to = to;
        p.amountSpecified = amt;
        p.amountLimit = exactIn ? 0 : type(uint256).max;
        p.isExactIn = exactIn;
    }

    function _synth(uint256 m, AssetType t) internal view returns (address) {
        return t == AssetType.DEBT ? zTok[m] : aTok[m];
    }

    // ------------------------------------------------------------------ actions

    function mint(uint256 aSeed, uint256 mSeed, uint256 amtSeed) public {
        address who = _actor(aSeed);
        uint256 m = _mkt(mSeed, who);
        uint256 amt = _amt(amtSeed, 24);
        MS[3] memory pre = _snapAll();
        uint256 ab = _bal(aTok[m], who);
        uint256 zb = _bal(zTok[m], who);
        vm.prank(who);
        try cov.mint(_mintP(m, amt, who)) returns (uint256 a, uint256 z) {
            calls["mint"]++;
            net[m] += int256(amt);
            if (m == 2) attackerInC += amt;
            if (_bal(aTok[m], who) != ab + a || _bal(zTok[m], who) != zb + z) _brk(14, "mint: minted != returned");
            _post(m, pre, "mint");
        } catch {}
    }

    function redeem(uint256 aSeed, uint256 mSeed, uint256 aPct, uint256 zPct) public {
        address who = _actor(aSeed);
        uint256 m = _mkt(mSeed, who);
        uint256 a = (_bal(aTok[m], who) * (aPct % 101)) / 100;
        uint256 z = (_bal(zTok[m], who) * (zPct % 101)) / 100;
        _redeem(who, m, a, z, "redeem");
    }

    function exitAll(uint256 aSeed, uint256 mSeed) public {
        address who = _actor(aSeed);
        uint256 m = _mkt(mSeed, who);
        uint256 a = _bal(aTok[m], who);
        uint256 z = _bal(zTok[m], who);
        if (!_redeem(who, m, a, z, "exitAll")) {
            _redeem(who, m, 0, z, "exitAll-z");
        }
    }

    struct RV {
        address who;
        uint256 m;
        uint256 a;
        uint256 z;
        uint256 othersA;
        uint256 othersZ;
        uint256 othersQuote;
        bool quoted;
        uint256 ab;
        uint256 zb;
        uint256 out;
    }

    function _quote(uint256 m, uint256 a, uint256 z, address who) internal view returns (bool, uint256) {
        try cov.previewRedeem(_redeemP(m, a, z, who)) returns (uint256 q, uint128, uint128, TokenPrices memory) {
            return (true, q);
        } catch {
            return (false, 0);
        }
    }

    function _redeem(address who, uint256 m, uint256 a, uint256 z, string memory what) internal returns (bool ok) {
        if (a == 0 && z == 0) return false;
        MS[3] memory pre = _snapAll();
        RV memory v;
        v.who = who;
        v.m = m;
        v.a = a;
        v.z = z;
        // INV-08: value of everybody else's synths before the action
        v.othersA = pre[m].aS - _bal(aTok[m], who);
        v.othersZ = pre[m].zS - _bal(zTok[m], who);
        if (v.othersA + v.othersZ > 0) (v.quoted, v.othersQuote) = _quote(m, v.othersA, v.othersZ, who);
        v.ab = _bal(aTok[m], who);
        v.zb = _bal(zTok[m], who);
        vm.prank(who);
        try cov.redeem(_redeemP(m, a, z, who)) returns (uint256 out) {
            ok = true;
            v.out = out;
            _redeemChecks(v, pre, what);
        } catch {}
    }

    function _redeemChecks(RV memory v, MS[3] memory pre, string memory what) internal {
        uint256 m = v.m;
        calls["redeem"]++;
        net[m] -= int256(v.out);
        if (m == 2) attackerOutC += v.out;
        MS memory post = _snap(m);
        if (_bal(aTok[m], v.who) != v.ab - v.a || _bal(zTok[m], v.who) != v.zb - v.z) _brk(14, "redeem: burn mismatch");
        if (post.aS != pre[m].aS - v.a || post.zS != pre[m].zS - v.z) _brk(14, "redeem: supply mismatch");
        uint256 fee = post.pfg - pre[m].pfg;
        if (post.bs == 0 && (post.aS + post.zS) > 0) selfDustFullCount++;
        // INV-08
        if (post.bs == 0 && (v.othersA + v.othersZ) > 0) {
            nearFullCount++;
            uint256 thr = pre[m].bs / 1e12 + 1000;
            if (v.quoted && v.othersQuote > thr)
                _brk(
                    8,
                    string.concat(
                        what,
                        ": redeemer took all base, others' synths were worth ",
                        vm.toString(v.othersQuote),
                        " of bs ",
                        vm.toString(pre[m].bs)
                    )
                );
        }
        // INV-09: undercollateralized zToken redeem is pro rata
        if (v.a == 0 && post.sqrtP == lps[m].edgeSqrtPriceX96_B && v.z < pre[m].zS) {
            inv09Checks++;
            uint256 expect = ((pre[m].bs - fee) * v.z) / pre[m].zS;
            if (v.out != expect)
                _brk(9, string.concat("undercollat redeem not pro-rata: ", vm.toString(v.out), " vs ", vm.toString(expect)));
        }
        _post(m, pre, what);
    }

    function swap(uint256 aSeed, uint256 mSeed, uint256 inSeed, uint256 outSeed, uint256 amtSeed, bool exactIn) public {
        address who = _actor(aSeed);
        uint256 m = _mkt(mSeed, who);
        AssetType ai = AssetType(inSeed % 3);
        AssetType ao = AssetType(outSeed % 3);
        if (ai == ao) ao = AssetType((uint8(ai) + 1) % 3);
        if (ai == AssetType.BASE || ao == AssetType.BASE) exactIn = true;
        uint256 amt;
        if (ai == AssetType.BASE) amt = _amt(amtSeed, 24);
        else if (exactIn) amt = (_bal(_synth(m, ai), who) * (amtSeed % 101)) / 100;
        else amt = _amt(amtSeed, 22);
        if (amt == 0) return;
        _swap(who, m, ai, ao, amt, exactIn, "swap");
    }

    function _swap(
        address who,
        uint256 m,
        AssetType ai,
        AssetType ao,
        uint256 amt,
        bool exactIn,
        string memory what
    ) internal returns (bool ok, uint256 calc) {
        SwapParams memory p = _swapP(m, ai, ao, amt, exactIn, who);
        MS[3] memory pre = _snapAll();
        uint256[2] memory bals;
        bals[0] = ai == AssetType.BASE ? 0 : _bal(_synth(m, ai), who);
        bals[1] = ao == AssetType.BASE ? 0 : _bal(_synth(m, ao), who);
        vm.prank(who);
        try cov.swap(p) returns (uint256 c) {
            ok = true;
            calc = c;
            _swapChecks(p, who, m, c, bals, pre, what);
        } catch {}
    }

    function _swapChecks(
        SwapParams memory p,
        address who,
        uint256 m,
        uint256 c,
        uint256[2] memory bals,
        MS[3] memory pre,
        string memory what
    ) internal {
        calls["swap"]++;
        uint256 amtIn = p.isExactIn ? p.amountSpecified : c;
        uint256 amtOut = p.isExactIn ? c : p.amountSpecified;
        if (p.assetIn == AssetType.BASE) {
            net[m] += int256(amtIn);
            if (m == 2) attackerInC += amtIn;
        } else if (_bal(_synth(m, p.assetIn), who) != bals[0] - amtIn) _brk(14, "swap: burn mismatch");
        if (p.assetOut == AssetType.BASE) {
            net[m] -= int256(amtOut);
            if (m == 2) attackerOutC += amtOut;
        } else if (_bal(_synth(m, p.assetOut), who) != bals[1] + amtOut) _brk(14, "swap: mint mismatch");
        _post(m, pre, what);
    }

    /// secondary-market transfers between holders (lets one holder end up with all / most of the supply)
    function transferSynth(uint256 fSeed, uint256 tSeed, uint256 mSeed, uint256 pct, bool isA) public {
        address from = _actor(fSeed);
        address to = _actor(tSeed);
        if (from == to) return;
        uint256 m = mSeed % 2;
        address t = isA ? aTok[m] : zTok[m];
        uint256 amt = (_bal(t, from) * (pct % 101)) / 100;
        if (pct % 7 == 0) amt = _bound(pct, 1, 1e9); // dust-sized
        if (amt == 0 || amt > _bal(t, from)) return;
        vm.prank(from);
        IERC20(t).transfer(to, amt);
    }

    /// attacker redeems everything he holds except a dust remainder (near-full redeem path)
    function attackerRedeemAllButDust(uint256 mSeed, uint256 dSeed, bool keepZ) public {
        uint256 m = mSeed % 3;
        uint256 a = _bal(aTok[m], attacker);
        uint256 z = _bal(zTok[m], attacker);
        uint256 d = _bound(dSeed, 0, 1e6);
        if (keepZ) z = z > d ? z - d : 0;
        else a = a > d ? a - d : 0;
        _redeem(attacker, m, a, z, "redeemAllButDust");
    }

    /// attacker: exact-in synth->synth swaps with tiny amounts (zero outputs accepted)
    function attackerTinySwap(uint256 mSeed, bool zToA, uint256 amtSeed) public {
        uint256 m = mSeed % 3;
        AssetType ai = zToA ? AssetType.DEBT : AssetType.LEVERAGE;
        AssetType ao = zToA ? AssetType.LEVERAGE : AssetType.DEBT;
        uint256 bal = _bal(_synth(m, ai), attacker);
        if (bal == 0) return;
        uint256 amt = _bound(amtSeed, 1, 1e6);
        if (amt > bal) amt = bal;
        (bool ok, ) = _swap(attacker, m, ai, ao, amt, true, "tinySwap");
        if (ok) tinySwapCount++;
    }

    /// attacker: full redeem that empties a market (if sole holder) and immediately re-enters it
    function attackerEmptyAndReenter(uint256 mSeed, uint256 amtSeed) public {
        uint256 m = mSeed % 3;
        uint256 aS = IERC20(aTok[m]).totalSupply();
        uint256 zS = IERC20(zTok[m]).totalSupply();
        if (_bal(aTok[m], attacker) != aS || _bal(zTok[m], attacker) != zS) return;
        if (cov.getMarketState(ids[m]).baseSupply == 0) return;
        if (!_redeem(attacker, m, aS, zS, "fullRedeem")) return;
        MS memory e = _snap(m);
        if (e.bs != 0) _brk(19, "full redeem left base in market");
        if (e.aS == 0 && e.zS == 0 && e.sqrtP != uint160(FixedPoint.Q96)) _brk(19, "emptied market not reset to Q96");
        uint256 amt = _amt(amtSeed, 22);
        uint256 balBefore = base.balanceOf(attacker);
        MS[3] memory pre = _snapAll();
        vm.prank(attacker);
        try cov.mint(_mintP(m, amt, attacker)) returns (uint256, uint256) {
            reentryCount++;
            net[m] += int256(amt);
            if (m == 2) attackerInC += amt;
            _post(m, pre, "reenter");
            // a sole holder re-entering must not be able to take out more than he put in (simulated)
            uint256 id = vm.snapshot();
            uint256 a2 = _bal(aTok[m], attacker);
            uint256 z2 = _bal(zTok[m], attacker);
            vm.prank(attacker);
            try cov.redeem(_redeemP(m, a2, z2, attacker)) returns (uint256) {} catch {}
            uint256 balAfter = base.balanceOf(attacker);
            vm.revertTo(id);
            if (balAfter > balBefore) _brk(19, string.concat("re-entry round trip profit ", vm.toString(balAfter - balBefore)));
        } catch {}
    }

    // ------------------------------------------------------------------ simulated (state reverted) checks

    struct CycleRes {
        uint256 inAmt;
        uint256 outAmt;
        uint256 leftA;
        uint256 leftZ;
        uint256 nOps;
    }

    /// INV-05: atomic circular sequence at fixed price + timestamp must not profit
    function attackerCycle(uint256 mSeed, uint256 amtSeed, uint256 s1, uint256 s2, uint256 s3, uint256 s4) public {
        _attackerCycle(mSeed % 3, _amt(amtSeed, 22), [s1, s2, s3, s4]);
    }

    function _attackerCycle(uint256 m, uint256 x, uint256[4] memory s) internal {
        address cyc = address(uint160(uint256(keccak256(abi.encode("cyc", m, block.timestamp)))));
        // Degenerate state: base in the market but no aTokens (every synth / all equity was burned through
        // documented zero-output synth donations). The first minter legitimately captures that orphaned
        // donation, so it is not circular arbitrage; skip it (counted).
        if (IERC20(aTok[m]).totalSupply() == 0 && cov.getMarketState(ids[m]).baseSupply > 0) {
            orphanSkips++;
            return;
        }
        uint256 id = vm.snapshot();
        CycleRes memory r = _cycle(cyc, m, x, s);
        vm.revertTo(id);
        if (r.inAmt == 0) return;
        cycleRuns++;
        if (r.outAmt > r.inAmt) {
            uint256 profit = r.outAmt - r.inAmt;
            if (profit > maxCycleProfit) maxCycleProfit = profit;
            if (profit > 1 + r.inAmt / 1e20) _brk(5, _cycleMsg(profit, r.inAmt, m, s));
        }
    }

    function _cycleMsg(uint256 profit, uint256 inAmt, uint256 m, uint256[4] memory s) internal pure returns (string memory) {
        return
            string.concat(
                "cycle profit ",
                vm.toString(profit),
                " on in ",
                vm.toString(inAmt),
                " m=",
                vm.toString(m),
                " ops ",
                vm.toString(s[0] % 6),
                vm.toString(s[1] % 6),
                vm.toString(s[2] % 6),
                vm.toString(s[3] % 6)
            );
    }

    function _cycle(address cyc, uint256 m, uint256 x, uint256[4] memory s) internal returns (CycleRes memory r) {
        base.mint(cyc, 1e30);
        vm.prank(cyc);
        base.approve(address(cov), type(uint256).max);
        uint256 b0 = base.balanceOf(cyc);
        vm.prank(cyc);
        try cov.mint(_mintP(m, x, cyc)) {} catch {
            return r;
        }
        for (uint256 i; i < 4; i++) _cycleOp(cyc, m, x, s[i]);
        // unwind
        _unwind(cyc, m);
        r.leftA = _bal(aTok[m], cyc);
        r.leftZ = _bal(zTok[m], cyc);
        uint256 b1 = base.balanceOf(cyc);
        r.inAmt = x;
        r.outAmt = b1 > b0 ? x + (b1 - b0) : 0;
    }

    function _cycleOp(address cyc, uint256 m, uint256 x, uint256 seed) internal {
        uint256 op = seed % 6;
        uint256 v = seed >> 8;
        if (op == 5) {
            _cycleRedeem(cyc, m, v);
            return;
        }
        bool zIn = (v & 1) == 0;
        uint256 amt = _cycleAmt(cyc, m, x, op, v >> 1, zIn);
        if (amt == 0) return;
        _cycleSwap(cyc, m, op, zIn, amt);
    }

    function _cycleAmt(address cyc, uint256 m, uint256 x, uint256 op, uint256 v, bool zIn) internal view returns (uint256 amt) {
        uint256 bal = _bal(zIn ? zTok[m] : aTok[m], cyc);
        if (op <= 1) {
            amt = _bound(v, 1, 1e6); // tiny exact-in synth->synth
            if (amt > bal) amt = 0;
        } else if (op == 2) amt = (bal * (v % 101)) / 100;
        else amt = _bound(v, 1, x);
    }

    function _cycleSwap(address cyc, uint256 m, uint256 op, bool zIn, uint256 amt) internal {
        AssetType ai = zIn ? AssetType.DEBT : AssetType.LEVERAGE;
        AssetType ao = zIn ? AssetType.LEVERAGE : AssetType.DEBT;
        if (op == 4) ai = AssetType.BASE;
        SwapParams memory p = _swapP(m, ai, ao, amt, op != 3, cyc);
        vm.prank(cyc);
        try cov.swap(p) {} catch {}
    }

    function _cycleRedeem(address cyc, uint256 m, uint256 v) internal {
        uint256 a = (_bal(aTok[m], cyc) * ((v >> 1) % 100)) / 100;
        uint256 z = (_bal(zTok[m], cyc) * ((v >> 9) % 100)) / 100;
        if (a + z == 0) return;
        vm.prank(cyc);
        try cov.redeem(_redeemP(m, a, z, cyc)) {} catch {}
    }

    function _unwind(address cyc, uint256 m) internal {
        // piecewise unwind (whole unbalanced redeems under-pay, which would mask profits)
        uint256 a0 = _bal(aTok[m], cyc);
        uint256 z0 = _bal(zTok[m], cyc);
        for (uint256 i; i < 15; i++) {
            if (a0 / 16 + z0 / 16 == 0) break;
            vm.prank(cyc);
            try cov.redeem(_redeemP(m, a0 / 16, z0 / 16, cyc)) {} catch {
                break;
            }
        }
        vm.startPrank(cyc);
        uint256 a = _bal(aTok[m], cyc);
        uint256 z = _bal(zTok[m], cyc);
        if (a + z > 0) try cov.redeem(_redeemP(m, a, z, cyc)) {} catch {}
        z = _bal(zTok[m], cyc);
        if (z > 0) try cov.redeem(_redeemP(m, 0, z, cyc)) {} catch {}
        a = _bal(aTok[m], cyc);
        if (a > 0) try cov.redeem(_redeemP(m, a, 0, cyc)) {} catch {}
        z = _bal(zTok[m], cyc);
        if (z > 0) try cov.swap(_swapP(m, AssetType.DEBT, AssetType.BASE, z, true, cyc)) {} catch {}
        a = _bal(aTok[m], cyc);
        if (a > 0) try cov.swap(_swapP(m, AssetType.LEVERAGE, AssetType.BASE, a, true, cyc)) {} catch {}
        vm.stopPrank();
    }

    /// INV-06 split vs whole (redeem and synth->synth exact-in swap)
    function splitVsWhole(uint256 aSeed, uint256 mSeed, uint256 pctA, uint256 pctZ, uint256 kSeed, bool doSwap) public {
        address who = _actor(aSeed);
        uint256 m = _mkt(mSeed, who);
        uint256 k = 2 + (kSeed % 5);
        uint256 a = doSwap ? 0 : (_bal(aTok[m], who) * (pctA % 101)) / 100;
        uint256 z = (_bal(zTok[m], who) * (pctZ % 101)) / 100;
        if (a + z == 0) return;
        bool okW;
        uint256 outW;
        if (doSwap) (okW, outW, ) = _simSwap(who, _swapP(m, AssetType.DEBT, AssetType.LEVERAGE, z, true, who));
        else (okW, outW, ) = _simRedeem(who, m, a, z);
        (bool okP, uint256 outP) = _pieces(who, m, a, z, k, doSwap);
        if (!okP) return;
        if (!okW) {
            _splitCapCheck(who, m, a, z, doSwap);
            return;
        }
        _splitJudge(m, k, outW, outP, doSwap);
    }

    function _splitJudge(uint256 m, uint256 k, uint256 outW, uint256 outP, bool doSwap) internal {
        if (outP <= outW) return;
        uint256 ex = outP - outW;
        if (ex > maxSplitExcess) maxSplitExcess = ex;
        // market 1 charges a 30bps swap fee that stays in the pool: a redeemer who also remains a holder
        // legitimately recovers part of his own earlier fee in later pieces, so allow up to the fee there.
        uint256 tol = m == 1 ? 2 * k + (outW * 30) / 10000 : 2 * k + outW / 1e12;
        uint256 ppm = (ex * 1e6) / (outW + 1);
        if (m != 1 && ppm > maxSplitPpm) maxSplitPpm = ppm;
        if (ex > tol) {
            splitBreaks++;
            _brk(
                6,
                string.concat(
                    doSwap ? "split swap" : "split redeem",
                    " m=",
                    vm.toString(m),
                    " pieces ",
                    vm.toString(outP),
                    " > whole ",
                    vm.toString(outW),
                    " k=",
                    vm.toString(k)
                )
            );
        }
    }

    function _pieces(
        address who,
        uint256 m,
        uint256 a,
        uint256 z,
        uint256 k,
        bool doSwap
    ) internal returns (bool okP, uint256 outP) {
        uint256 id = vm.snapshot();
        okP = true;
        for (uint256 i; i < k; i++) {
            uint256 pa = i == k - 1 ? a - (a / k) * (k - 1) : a / k;
            uint256 pz = i == k - 1 ? z - (z / k) * (k - 1) : z / k;
            if (pa + pz == 0) continue;
            (bool ok, uint256 c) = _one(who, m, pa, pz, doSwap);
            if (!ok) {
                okP = false;
                break;
            }
            outP += c;
        }
        vm.revertTo(id);
    }

    function _one(address who, uint256 m, uint256 pa, uint256 pz, bool doSwap) internal returns (bool, uint256) {
        vm.prank(who);
        if (doSwap) {
            try cov.swap(_swapP(m, AssetType.DEBT, AssetType.LEVERAGE, pz, true, who)) returns (uint256 c) {
                return (true, c);
            } catch {
                return (false, 0);
            }
        }
        try cov.redeem(_redeemP(m, pa, pz, who)) returns (uint256 c) {
            return (true, c);
        } catch {
            return (false, 0);
        }
    }

    function _splitCapCheck(address who, uint256 m, uint256 a, uint256 z, bool doSwap) internal {
        uint256 id = vm.snapshot();
        vm.prank(who);
        bytes memory reason;
        if (doSwap) {
            try cov.swap(_swapP(m, AssetType.DEBT, AssetType.LEVERAGE, z, true, who)) {} catch (bytes memory r) {
                reason = r;
            }
        } else {
            try cov.redeem(_redeemP(m, a, z, who)) {} catch (bytes memory r) {
                reason = r;
            }
        }
        vm.revertTo(id);
        if (reason.length >= 4 && bytes4(reason) == LSErrors.E_LEX_RedeemCapExceeded.selector)
            _brk(13, "redeem cap bypassed by splitting");
    }

    /// INV-07 route equivalence: swap(synth -> BASE) == redeem(synth)
    function _simRedeem(address who, uint256 m, uint256 a, uint256 z) internal returns (bool ok, uint256 out, bytes memory err) {
        uint256 id = vm.snapshot();
        vm.prank(who);
        try cov.redeem(_redeemP(m, a, z, who)) returns (uint256 c) {
            ok = true;
            out = c;
        } catch (bytes memory r) {
            err = r;
        }
        vm.revertTo(id);
    }

    function _simSwap(address who, SwapParams memory p) internal returns (bool ok, uint256 out, bytes memory err) {
        uint256 id = vm.snapshot();
        vm.prank(who);
        try cov.swap(p) returns (uint256 c) {
            ok = true;
            out = c;
        } catch (bytes memory r) {
            err = r;
        }
        vm.revertTo(id);
    }

    function _simMint(address who, uint256 m, uint256 x) internal returns (bool ok, bytes memory err) {
        uint256 id = vm.snapshot();
        vm.prank(who);
        try cov.mint(_mintP(m, x, who)) {
            ok = true;
        } catch (bytes memory r) {
            err = r;
        }
        vm.revertTo(id);
    }

    function routeEquivalence(uint256 aSeed, uint256 mSeed, uint256 pct, bool useZ) public {
        address who = _actor(aSeed);
        uint256 m = _mkt(mSeed, who);
        AssetType ai = useZ ? AssetType.DEBT : AssetType.LEVERAGE;
        uint256 amt = (_bal(_synth(m, ai), who) * (pct % 101)) / 100;
        if (amt > 0) {
            (bool ok1, uint256 o1, ) = _simRedeem(who, m, useZ ? 0 : amt, useZ ? amt : 0);
            (bool ok2, uint256 o2, ) = _simSwap(who, _swapP(m, ai, AssetType.BASE, amt, true, who));
            if (!(ok2 && o2 == 0 && !ok1) && (ok1 != ok2 || o1 != o2))
                _brk(
                    7,
                    string.concat(
                        "redeem vs swap->BASE differ: ",
                        ok1 ? vm.toString(o1) : "revert",
                        " vs ",
                        ok2 ? vm.toString(o2) : "revert"
                    )
                );
        }
        _routeMint(who, m, _amt(pct, 22), ai);
    }

    function _routeMint(address who, uint256 m, uint256 x, AssetType ao) internal {
        (bool okM, bytes memory r1) = _simMint(who, m, x);
        if (okM || r1.length < 4) return;
        bytes4 sel = bytes4(r1);
        if (sel != LSErrors.E_LEX_MintCapExceeded.selector && sel != LSErrors.E_LEX_ActionNotAllowedUnderCollateralized.selector)
            return;
        (bool ok3, , ) = _simSwap(who, _swapP(m, AssetType.BASE, ao, x, true, who));
        if (ok3) _brk(7, "mint blocked (cap/undercollat) but swap BASE->synth passed");
    }

    /// INV-12 path independence of accrual + same-block no-op
    function pathIndependence(uint256 mSeed, uint256 tSeed, uint256 kSeed) public {
        uint256 m = mSeed % 3;
        uint256 T = _bound(tSeed, 1 hours, 30 days);
        uint256 k = 2 + (kSeed % 5);
        uint256 t0 = block.timestamp;
        // sync accrual to t0 first so both paths cover exactly [t0, t0+T]
        if (paused[m]) return;
        updateState(m);
        uint256 n0 = _snap(m).notional;
        bool normal = _snap(m).sqrtP <= lps[m].limHighSqrtPriceX96;
        uint256 id = vm.snapshot();
        vm.warp(t0 + T);
        try cov.updateState(ids[m], mps[m], "", 0) {} catch {
            vm.revertTo(id);
            return;
        }
        MS memory one = _snap(m);
        // same block second update is a no-op
        try cov.updateState(ids[m], mps[m], "", 0) {} catch {}
        MS memory again = _snap(m);
        if (again.lexHash != one.lexHash || again.pfg != one.pfg || again.bs != one.bs)
            _brk(12, "second update in same block changed state");
        vm.revertTo(id);
        id = vm.snapshot();
        bool ok = true;
        for (uint256 i = 1; i <= k; i++) {
            vm.warp(t0 + (T * i) / k);
            try cov.updateState(ids[m], mps[m], "", 0) {} catch {
                ok = false;
                break;
            }
        }
        MS memory many = _snap(m);
        vm.revertTo(id);
        vm.warp(t0);
        if (!ok) {
            _brk(11, "updateState reverted in step accrual");
            return;
        }
        if (one.notional > 0) {
            uint256 dev = many.notional > one.notional ? many.notional - one.notional : one.notional - many.notional;
            uint256 devBps = (dev * 1e6) / one.notional; // in ppm
            if (devBps > maxPathDevBps) maxPathDevBps = devBps;
            if (normal && T <= 1 days && devBps > maxPathDevNormalPpm) maxPathDevNormalPpm = devBps;
            uint256 g = one.notional > n0 ? one.notional - n0 : n0 - one.notional;
            if (normal && T <= 1 days && g > 0 && (dev * 1e6) / g > maxPathDevOfGrowthPpm)
                maxPathDevOfGrowthPpm = (dev * 1e6) / g;
        }
        if (one.pfg > 0 && many.pfg > one.pfg) {
            uint256 feeDev = ((many.pfg - one.pfg) * 1e6) / one.pfg;
            if (feeDev > maxFeePathDevPpm) maxFeePathDevPpm = feeDev;
        }
    }

    uint256 internal constant WAD0 = 1e18;

    // ------------------------------------------------------------------ environment / admin

    function warp(uint256 seed) public {
        uint256 dt = seed % 20 == 0 ? _bound(seed >> 8, 30 days, 400 days) : _bound(seed >> 8, 0, 2 days);
        vm.warp(block.timestamp + dt);
        vm.roll(block.number + 1 + dt / 12);
    }

    function movePrice(uint256 seed) public {
        uint256 p = (price * _bound(seed, 80, 125)) / 100;
        if (p < 200e18) p = 200e18;
        if (p > 20000e18) p = 20000e18;
        price = p;
        oracle.setPrice(p);
    }

    function updateState(uint256 mSeed) public {
        uint256 m = mSeed % 3;
        MS[3] memory pre = _snapAll();
        try cov.updateState(ids[m], mps[m], "", 0) {
            _post(m, pre, "updateState");
        } catch (bytes memory r) {
            if (!paused[m]) _brk(11, string.concat("updateState reverted: ", vm.toString(r)));
        }
    }

    function ownerSetFee(uint256 mSeed, uint16 y, uint16 t) public {
        uint256 m = mSeed % 3;
        uint32 fee = UtilsLib.encodeFee(uint16(_bound(y, 0, 3000)), uint16(_bound(t, 0, 500)));
        uint256 id = vm.snapshot();
        vm.prank(owner);
        try cov.updateState(ids[m], mps[m], "", 0) {} catch {
            vm.revertTo(id);
            return;
        }
        uint128 d1 = cov.getMarketState(ids[m]).protocolFeeGrowth;
        vm.revertTo(id);
        MS[3] memory pre = _snapAll();
        vm.prank(owner);
        try cov.setMarketProtocolFee(ids[m], mps[m], "", 0, fee) {
            uint128 d2 = cov.getMarketState(ids[m]).protocolFeeGrowth;
            if (d1 != d2) _brk(18, "fee change is retroactive (accrual differs from plain update)");
            _post(m, pre, "setFee");
        } catch {}
    }

    function ownerCollect(uint256 mSeed, uint128 amt) public {
        uint256 m = mSeed % 3;
        uint128 pfg = cov.getMarketState(ids[m]).protocolFeeGrowth;
        if (pfg == 0) return;
        amt = uint128(_bound(amt, 1, pfg));
        uint256 before = base.balanceOf(feeSink);
        vm.prank(owner);
        try cov.collectProtocolFee(ids[m], feeSink, amt) {
            uint256 got = base.balanceOf(feeSink) - before;
            net[m] -= int256(got);
        } catch {}
    }

    function donate(uint256 amt) public {
        amt = _bound(amt, 1, 1e22);
        vm.prank(attacker);
        base.transfer(address(cov), amt);
        donated += amt;
    }

    function pauseToggle(uint256 mSeed, uint256 s) public {
        uint256 m = mSeed % 2;
        bool p = (s % 5 == 0) && !paused[m];
        vm.prank(owner);
        try cov.setMarketPause(ids[m], p) {
            paused[m] = p;
        } catch {}
    }

    /// INV-16: multicall msgValue accounting
    function ethMulticall(uint64 v1, uint64 v2, uint8 mode) public {
        v1 = uint64(_bound(v1, 0, 1 ether));
        v2 = uint64(_bound(v2, 0, 1 ether));
        bytes[] memory data = new bytes[](2);
        data[0] = abi.encodeCall(cov.updateState, (ids[0], mps[0], bytes(""), uint256(v1)));
        data[1] = abi.encodeCall(cov.updateState, (ids[1], mps[1], bytes(""), uint256(v2)));
        uint256 sent;
        if (mode % 3 == 0) sent = uint256(v1) + v2;
        else if (mode % 3 == 1) sent = uint256(v1) + v2 + 1;
        else sent = v1 > v2 ? v1 : v2; // try to reuse msg.value
        uint256 ob = address(oracle).balance;
        vm.prank(attacker);
        try cov.multicall{value: sent}(data) {
            uint256 got = address(oracle).balance - ob;
            if (got != uint256(v1) + v2 || sent != uint256(v1) + v2)
                _brk(16, string.concat("multicall forwarded ", vm.toString(got), " for msg.value ", vm.toString(sent)));
        } catch {}
        if (address(cov).balance != 0) _brk(16, "Covenant holds ETH");
    }

    function flashSameBlock(uint256 mSeed, uint256 amtSeed) public {
        uint256 m = mSeed % 3;
        try cov.updateState(ids[m], mps[m], "", 0) {} catch {
            return;
        }
        uint256 e0 = _lex(m).getLexState(ids[m]).lastETWAPBaseSupply;
        uint256 amt = _amt(amtSeed, 24);
        uint256 a0 = _bal(aTok[m], attacker);
        uint256 z0 = _bal(zTok[m], attacker);
        vm.prank(attacker);
        try cov.mint(_mintP(m, amt, attacker)) {
            net[m] += int256(amt);
            if (m == 2) attackerInC += amt;
        } catch {
            return;
        }
        uint256 a = _bal(aTok[m], attacker) - a0;
        uint256 z = _bal(zTok[m], attacker) - z0;
        _redeem(attacker, m, a, z, "flashRedeem");
        if (_lex(m).getLexState(ids[m]).lastETWAPBaseSupply != e0) _brk(13, "flash mint+redeem moved ETWAP in one block");
    }

    // ------------------------------------------------------------------ views for invariants

    function holders() external view returns (address[] memory h) {
        h = new address[](actors.length);
        for (uint256 i; i < actors.length; i++) h[i] = actors[i];
    }

    function market(uint256 m) external view returns (MarketParams memory, MarketId, address, address) {
        return (mps[m], ids[m], aTok[m], zTok[m]);
    }

    function lexParams(uint256 m) external view returns (LexParams memory) {
        return lps[m];
    }

    /// INV-11 liveness: simulated; returns empty string on success
    function checkLiveness() external returns (string memory err) {
        uint256 id = vm.snapshot();
        vm.warp(block.timestamp + 365 days);
        for (uint256 m; m < 3; m++) {
            if (paused[m]) continue;
            try cov.updateState(ids[m], mps[m], "", 0) {} catch (bytes memory r) {
                err = string.concat("updateState after 1y reverted m=", vm.toString(m), " ", vm.toString(r));
                break;
            }
            uint256 aS = IERC20(aTok[m]).totalSupply();
            uint256 zS = IERC20(zTok[m]).totalSupply();
            uint256 bs = cov.getMarketState(ids[m]).baseSupply;
            if (bs == 0 || aS + zS == 0) continue;
            address sink = address(uint160(0x5151 + m));
            for (uint256 i; i < actors.length; i++) {
                uint256 ba = _bal(aTok[m], actors[i]);
                uint256 bz = _bal(zTok[m], actors[i]);
                vm.startPrank(actors[i]);
                if (ba > 0) IERC20(aTok[m]).transfer(sink, ba);
                if (bz > 0) IERC20(zTok[m]).transfer(sink, bz);
                vm.stopPrank();
            }
            vm.prank(sink);
            try cov.redeem(_redeemP(m, aS, zS, sink)) returns (uint256 out) {
                if (out != bs) err = string.concat("full redeem paid ", vm.toString(out), " of ", vm.toString(bs));
            } catch (bytes memory r) {
                err = string.concat("full redeem reverted m=", vm.toString(m), " ", vm.toString(r));
            }
            if (bytes(err).length > 0) break;
        }
        vm.revertTo(id);
    }
}
