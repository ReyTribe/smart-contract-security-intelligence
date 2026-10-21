// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "../../simulator/SimulatorBase.sol";
import "../../mocks/MockCoreDepositWallet.sol";
import {CoreSimulatorLib} from "@hyper-evm-lib/test/simulation/CoreSimulatorLib.sol";
import {PrecompileLib} from "@hyper-evm-lib/src/PrecompileLib.sol";

/// @notice SCSI invariant handler for the whole Monetrix stack (Vault, Accountant,
///         RedeemEscrow, YieldEscrow, USDM, sUSDM, sUSDMEscrow, InsuranceFund) on top of
///         the HyperCore simulator. Actors: 3 users + 1 attacker (who also donates USDC /
///         USDM to every contract). Operator calls settle / distributeYield /
///         fundRedemptions / reclaim / keeperBridge / bridgePrincipalFromL1 within the
///         documented bounds; Guardian toggles the pause.
contract MonetrixHandler is Test {
    MockUSDC public usdc;
    USDM public usdm;
    sUSDM public susdm;
    sUSDMEscrow public unstakeEscrow;
    MonetrixVault public vault;
    MonetrixAccountant public accountant;
    RedeemEscrow public redeemEscrow;
    YieldEscrow public yieldEscrow;
    InsuranceFund public insurance;
    MonetrixConfig public config;
    address public operator;
    address public admin;
    address public foundation;

    address[] public actors; // last one is the attacker
    address public attacker;

    uint256[] public pendingRedeemIds;
    uint256[] public pendingUnstakeIds;

    // ─── ghosts ──────────────────────────────────────────────
    uint256 public ghost_sumPendingRedeem; // INV-03
    uint256 public ghost_usdmDonatedToVault;
    uint256 public ghost_usdmDonatedToUnstakeEscrow;
    uint256 public ghost_realizedSurplus; // INV-07: L1 PnL + USDC donations to backing contracts
    uint256 public ghost_totalSettled;

    // violation counters (each must stay 0)
    uint256 public v_userSurplusDrop; // INV-01
    uint256 public v_rateDecrease; // INV-02
    uint256 public v_redeemPayoutMismatch; // INV-04
    uint256 public v_reclaimBelowOwed; // INV-04
    uint256 public v_unstakePayoutMismatch; // INV-05
    uint256 public v_overGateSettleAccepted; // INV-06
    uint256 public v_splitGain; // INV-13
    uint256 public v_redeemClaimStuck; // INV-15
    uint256 public v_unstakeClaimStuck; // INV-15
    uint256 public v_splitMismatch; // INV-17
    uint256 public v_actionWhilePaused; // INV-18
    uint256 public v_adversarialSuccess; // INV-10
    uint256 public v_settleBrokeSolvency; // INV-07

    // stats
    mapping(bytes32 => uint256) public calls;

    bool public paused;

    constructor(
        address[] memory addrs, // usdc, usdm, susdm, unstakeEscrow, vault, accountant, redeemEscrow, yieldEscrow, insurance, config
        address _operator,
        address _admin,
        address _foundation,
        address[] memory _actors
    ) {
        usdc = MockUSDC(addrs[0]);
        usdm = USDM(addrs[1]);
        susdm = sUSDM(addrs[2]);
        unstakeEscrow = sUSDMEscrow(addrs[3]);
        vault = MonetrixVault(addrs[4]);
        accountant = MonetrixAccountant(addrs[5]);
        redeemEscrow = RedeemEscrow(addrs[6]);
        yieldEscrow = YieldEscrow(addrs[7]);
        insurance = InsuranceFund(addrs[8]);
        config = MonetrixConfig(addrs[9]);
        operator = _operator;
        admin = _admin;
        foundation = _foundation;
        actors = _actors;
        attacker = _actors[_actors.length - 1];
    }

    // ─── helpers ─────────────────────────────────────────────
    function _actor(uint256 s) internal view returns (address) {
        return actors[s % actors.length];
    }

    function surplus() public view returns (int256) {
        return accountant.totalBackingSigned() - int256(usdm.totalSupply());
    }

    function _rate() internal view returns (uint256 a, uint256 s) {
        a = susdm.totalAssets() + 1;
        s = susdm.totalSupply() + 1e6; // OZ virtual shares (offset 6)
    }

    uint256 internal lastA = 1;
    uint256 internal lastS = 1e6;

    function _checkRate() internal {
        (uint256 a, uint256 s) = _rate();
        // a/s >= lastA/lastS
        if (a * lastS < lastA * s) v_rateDecrease++;
        lastA = a;
        lastS = s;
    }

    function _pop(uint256[] storage arr, uint256 i) internal {
        arr[i] = arr[arr.length - 1];
        arr.pop();
    }

    function _userAction(int256 before) internal {
        int256 afterS = surplus();
        if (afterS < before) v_userSurplusDrop++;
        _checkRate();
    }

    // ─── user flows ──────────────────────────────────────────
    function deposit(uint256 amt, uint256 who) external {
        address a = _actor(who);
        amt = bound(amt, 100e6, 200_000e6);
        if (usdm.totalSupply() + amt > config.maxTVL()) return;
        int256 b = surplus();
        usdc.mint(a, amt);
        vm.startPrank(a);
        usdc.approve(address(vault), amt);
        try vault.deposit(amt) {
            if (paused) v_actionWhilePaused++;
            calls["deposit"]++;
        } catch {}
        vm.stopPrank();
        _userAction(b);
    }

    function requestRedeem(uint256 amt, uint256 who) external {
        address a = _actor(who);
        uint256 bal = usdm.balanceOf(a);
        if (bal == 0) return;
        amt = bound(amt, 1, bal);
        int256 b = surplus();
        vm.startPrank(a);
        usdm.approve(address(vault), amt);
        try vault.requestRedeem(amt) returns (uint256 id) {
            if (paused) v_actionWhilePaused++;
            pendingRedeemIds.push(id);
            ghost_sumPendingRedeem += amt;
            calls["requestRedeem"]++;
        } catch {}
        vm.stopPrank();
        _userAction(b);
    }

    function claimRedeem(uint256 idx) external {
        if (pendingRedeemIds.length == 0) return;
        idx = idx % pendingRedeemIds.length;
        uint256 id = pendingRedeemIds[idx];
        (address owner, uint64 end, uint256 amt) = vault.redeemRequests(id);
        if (block.timestamp < end) vm.warp(uint256(end));
        int256 b = surplus();
        uint256 before = usdc.balanceOf(owner);
        bool funded = usdc.balanceOf(address(redeemEscrow)) >= amt;
        vm.prank(owner);
        try vault.claimRedeem(id) {
            if (paused) v_actionWhilePaused++;
            if (usdc.balanceOf(owner) - before != amt) v_redeemPayoutMismatch++;
            ghost_sumPendingRedeem -= amt;
            _pop(pendingRedeemIds, idx);
            calls["claimRedeem"]++;
        } catch {
            if (funded && !paused) v_redeemClaimStuck++;
        }
        _userAction(b);
    }

    function stake(uint256 amt, uint256 who) external {
        address a = _actor(who);
        uint256 bal = usdm.balanceOf(a);
        if (bal == 0) return;
        amt = bound(amt, 1, bal);
        int256 b = surplus();
        vm.startPrank(a);
        usdm.approve(address(susdm), amt);
        try susdm.deposit(amt, a) {
            if (paused) v_actionWhilePaused++;
            calls["stake"]++;
        } catch {}
        vm.stopPrank();
        _userAction(b);
    }

    function mintShares(uint256 shares, uint256 who) external {
        address a = _actor(who);
        uint256 bal = usdm.balanceOf(a);
        if (bal == 0) return;
        uint256 maxShares = susdm.previewDeposit(bal);
        if (maxShares == 0) return;
        shares = bound(shares, 1, maxShares);
        int256 b = surplus();
        vm.startPrank(a);
        usdm.approve(address(susdm), bal);
        try susdm.mint(shares, a) {
            if (paused) v_actionWhilePaused++;
            calls["mint"]++;
        } catch {}
        vm.stopPrank();
        _userAction(b);
    }

    function cooldownShares(uint256 shares, uint256 who) external {
        address a = _actor(who);
        uint256 bal = susdm.balanceOf(a);
        if (bal == 0) return;
        shares = bound(shares, 1, bal);
        int256 b = surplus();
        vm.prank(a);
        try susdm.cooldownShares(shares) returns (uint256 id) {
            if (paused) v_actionWhilePaused++;
            pendingUnstakeIds.push(id);
            calls["cooldownShares"]++;
        } catch {}
        _userAction(b);
    }

    function cooldownAssets(uint256 assets, uint256 who) external {
        address a = _actor(who);
        uint256 bal = susdm.balanceOf(a);
        if (bal == 0) return;
        uint256 maxA = susdm.convertToAssets(bal);
        if (maxA == 0) return;
        assets = bound(assets, 1, maxA);
        int256 b = surplus();
        vm.prank(a);
        try susdm.cooldownAssets(assets) returns (uint256 id) {
            if (paused) v_actionWhilePaused++;
            pendingUnstakeIds.push(id);
            calls["cooldownAssets"]++;
        } catch {}
        _userAction(b);
    }

    /// INV-13: splitting a cooldown in two never yields more than one whole cooldown.
    function attacker_splitCooldown(uint256 shares, uint256 frac) external {
        uint256 bal = susdm.balanceOf(attacker);
        if (bal < 2 || paused) return;
        shares = bound(shares, 2, bal);
        uint256 s1 = bound(frac, 1, shares - 1);
        uint256 whole = susdm.previewRedeem(shares);
        vm.startPrank(attacker);
        try susdm.cooldownShares(s1) returns (uint256 id1) {
            pendingUnstakeIds.push(id1);
            (,, uint256 a1,,) = susdm.unstakeRequests(id1);
            try susdm.cooldownShares(shares - s1) returns (uint256 id2) {
                pendingUnstakeIds.push(id2);
                (,, uint256 a2,,) = susdm.unstakeRequests(id2);
                if (a1 + a2 > whole) v_splitGain++;
                calls["splitCooldown"]++;
            } catch {}
        } catch {}
        vm.stopPrank();
        _checkRate();
    }

    function claimUnstake(uint256 idx) external {
        if (pendingUnstakeIds.length == 0) return;
        idx = idx % pendingUnstakeIds.length;
        uint256 id = pendingUnstakeIds[idx];
        (address owner,, uint256 amt,, uint256 end) = susdm.unstakeRequests(id);
        if (block.timestamp < end) vm.warp(end);
        int256 b = surplus();
        uint256 before = usdm.balanceOf(owner);
        vm.prank(owner);
        try susdm.claimUnstake(id) {
            if (paused) v_actionWhilePaused++;
            if (usdm.balanceOf(owner) - before != amt) v_unstakePayoutMismatch++;
            _pop(pendingUnstakeIds, idx);
            calls["claimUnstake"]++;
        } catch {
            if (!paused) v_unstakeClaimStuck++;
        }
        _userAction(b);
    }

    function transferSusdm(uint256 amt, uint256 from, uint256 to) external {
        address a = _actor(from);
        address b2 = _actor(to);
        uint256 bal = susdm.balanceOf(a);
        if (bal == 0) return;
        amt = bound(amt, 1, bal);
        vm.prank(a);
        try susdm.transfer(b2, amt) {
            if (paused) v_actionWhilePaused++;
        } catch {}
        _checkRate();
    }

    // ─── attacker donations ─────────────────────────────────
    function donateUsdc(uint256 amt, uint256 target) external {
        amt = bound(amt, 1, 50_000e6);
        address[5] memory t =
            [address(vault), address(redeemEscrow), address(yieldEscrow), address(susdm), address(accountant)];
        address dst = t[target % 5];
        usdc.mint(attacker, amt);
        vm.prank(attacker);
        usdc.transfer(dst, amt);
        if (dst == address(vault) || dst == address(redeemEscrow)) ghost_realizedSurplus += amt;
        calls["donateUsdc"]++;
    }

    function donateUsdm(uint256 amt, uint256 target) external {
        uint256 bal = usdm.balanceOf(attacker);
        if (bal == 0 || paused) return;
        amt = bound(amt, 1, bal);
        address[4] memory t = [address(vault), address(susdm), address(unstakeEscrow), address(redeemEscrow)];
        address dst = t[target % 4];
        vm.prank(attacker);
        usdm.transfer(dst, amt);
        if (dst == address(vault)) ghost_usdmDonatedToVault += amt;
        if (dst == address(unstakeEscrow)) ghost_usdmDonatedToUnstakeEscrow += amt;
        // USDM sent to redeemEscrow is lost forever (supply stays, nothing backs a claim on it) - neutral for surplus.
        calls["donateUsdm"]++;
        _checkRate();
    }

    // ─── adversarial probes on privileged functions (INV-10) ─
    function adversarial(uint256 which, uint256 amt) external {
        amt = bound(amt, 1, 1000e6);
        uint256 w = which % 8;
        vm.startPrank(attacker);
        bool ok;
        if (w == 0) { try usdm.mint(attacker, amt) { ok = true; } catch {} }
        else if (w == 1) { try usdm.burn(amt) { ok = true; } catch {} }
        else if (w == 2) { try susdm.injectYield(amt) { ok = true; } catch {} }
        else if (w == 3) { try redeemEscrow.payOut(attacker, amt) { ok = true; } catch {} }
        else if (w == 4) { try yieldEscrow.pullForDistribution(amt) { ok = true; } catch {} }
        else if (w == 5) { try unstakeEscrow.release(attacker, amt) { ok = true; } catch {} }
        else if (w == 6) { try accountant.settleDailyPnL(amt) { ok = true; } catch {} }
        else { try accountant.notifyVaultSupply(uint64(amt), 0) { ok = true; } catch {} }
        vm.stopPrank();
        if (ok) v_adversarialSuccess++;
    }

    // ─── operator flows (documented bounds) ─────────────────
    function _maxLegalYield() internal view returns (uint256 gateMax, uint256 avail) {
        uint256 last = accountant.lastSettlementTime();
        if (block.timestamp < last + accountant.minSettlementInterval()) return (0, 0);
        int256 ds = accountant.distributableSurplus();
        if (ds <= 0) return (0, 0);
        uint256 cap = (usdm.totalSupply() * config.maxAnnualYieldBps() * (block.timestamp - last)) / (10_000 * 365 days);
        gateMax = uint256(ds) < cap ? uint256(ds) : cap;
        uint256 vb = usdc.balanceOf(address(vault));
        uint256 sf = redeemEscrow.shortfall();
        avail = vb > sf ? vb - sf : 0;
    }

    function operator_settle(uint256 y) external {
        (uint256 gateMax, uint256 avail) = _maxLegalYield();
        uint256 maxY = gateMax < avail ? gateMax : avail;
        if (maxY == 0) return;
        y = bound(y, 1, maxY);
        int256 sBefore = surplus();
        vm.prank(operator);
        try vault.settle(y) {
            ghost_totalSettled += y;
            calls["settle"]++;
            // after moving y to YieldEscrow, backing must still cover supply
            if (surplus() < 0 && sBefore >= 0) v_settleBrokeSolvency++;
        } catch {}
    }

    /// INV-06: a proposal above gate 3/4 must revert.
    function operator_settleOverGate(uint256 extra) external {
        (uint256 gateMax, uint256 avail) = _maxLegalYield();
        uint256 last = accountant.lastSettlementTime();
        if (block.timestamp < last + accountant.minSettlementInterval()) return;
        uint256 y = gateMax + bound(extra, 1, 1000e6);
        if (y > avail) return; // would revert on EVM liquidity anyway
        vm.prank(operator);
        try vault.settle(y) {
            v_overGateSettleAccepted++;
            ghost_totalSettled += y;
        } catch {}
    }

    function operator_distribute() external {
        uint256 total = yieldEscrow.balance();
        if (total == 0) return;
        uint256 insB = usdc.balanceOf(address(insurance));
        uint256 fdnB = usdc.balanceOf(foundation);
        uint256 sB = usdm.balanceOf(address(susdm));
        uint256 vB = usdc.balanceOf(address(vault));
        uint256 supB = usdm.totalSupply();
        int256 surB = surplus();
        vm.prank(operator);
        try vault.distributeYield() {
            calls["distribute"]++;
            uint256 ins = usdc.balanceOf(address(insurance)) - insB;
            uint256 fdn = usdc.balanceOf(foundation) - fdnB;
            uint256 user = usdm.balanceOf(address(susdm)) - sB;
            if (ins + fdn + user != total) v_splitMismatch++;
            if (usdm.totalSupply() - supB != user) v_splitMismatch++;
            if (usdc.balanceOf(address(vault)) - vB != user) v_splitMismatch++; // minted share backed by kept USDC
            if (surplus() < surB) v_settleBrokeSolvency++;
        } catch {}
        _checkRate();
    }

    function operator_fund(uint256 amt) external {
        uint256 sf = redeemEscrow.shortfall();
        if (sf == 0) return;
        amt = bound(amt, 0, sf);
        vm.prank(operator);
        try vault.fundRedemptions(amt) { calls["fund"]++; } catch {}
    }

    function operator_reclaim(uint256 amt) external {
        uint256 bal = usdc.balanceOf(address(redeemEscrow));
        uint256 owed = redeemEscrow.totalOwed();
        // also try to over-reclaim to probe the bound
        amt = bound(amt, 1, bal + 1);
        vm.prank(operator);
        try vault.reclaimFromRedeemEscrow(amt) {
            calls["reclaim"]++;
            if (usdc.balanceOf(address(redeemEscrow)) < owed) v_reclaimBelowOwed++;
        } catch {}
    }

    function operator_keeperBridge() external {
        uint256 amt = vault.netBridgeable();
        if (amt == 0 || !vault.canKeeperBridge()) {
            if (amt == 0) return;
            vm.warp(vault.lastBridgeTimestamp() + config.bridgeInterval());
        }
        vm.prank(operator);
        try vault.keeperBridge(MonetrixVault.BridgeTarget.Vault) {
            // model the async L1 credit of the CoreDepositWallet deposit
            CoreSimulatorLib.nextBlock();
            uint64 cur = _spot(address(vault));
            CoreSimulatorLib.forceSpotBalance(address(vault), 0, cur + uint64(amt * 100));
            calls["keeperBridge"]++;
        } catch {}
    }

    function operator_bridgePrincipal(uint256 amt) external {
        uint256 sf = vault.redemptionShortfall();
        uint256 out = vault.outstandingL1Principal();
        uint256 l1 = uint256(_spot(address(vault))) / 100;
        uint256 m = sf < out ? sf : out;
        if (l1 < m) m = l1;
        if (m == 0) return;
        amt = bound(amt, 1, m);
        vm.prank(operator);
        try vault.bridgePrincipalFromL1(amt) {
            CoreSimulatorLib.nextBlock();
            calls["bridgePrincipal"]++;
        } catch {}
    }

    function operator_bridgeYield(uint256 amt) external {
        uint256 ys = vault.yieldShortfall();
        uint256 l1 = uint256(_spot(address(vault))) / 100;
        uint256 m = ys < l1 ? ys : l1;
        if (m == 0) return;
        amt = bound(amt, 1, m);
        vm.prank(operator);
        try vault.bridgeYieldFromL1(amt) {
            CoreSimulatorLib.nextBlock();
            calls["bridgeYield"]++;
        } catch {}
    }

    /// Environment: L1 strategy earns PnL (credited to the Vault's L1 spot USDC).
    function env_l1Yield(uint256 amt) external {
        amt = bound(amt, 1, 5_000e6);
        uint64 cur = _spot(address(vault));
        CoreSimulatorLib.forceSpotBalance(address(vault), 0, cur + uint64(amt * 100));
        ghost_realizedSurplus += amt;
        calls["l1Yield"]++;
    }

    function env_warp(uint256 h) external {
        vm.warp(block.timestamp + bound(h, 1, 72) * 1 hours);
    }

    function guardian_togglePause() external {
        vm.startPrank(admin);
        if (paused) {
            vault.unpause();
            usdm.unpause();
            susdm.unpause();
        } else {
            vault.pause();
            usdm.pause();
            susdm.pause();
        }
        vm.stopPrank();
        paused = !paused;
        calls["pause"]++;
    }

    function _spot(address who) internal view returns (uint64 total) {
        (bool ok, bytes memory res) =
            HyperCoreConstants.PRECOMPILE_SPOT_BALANCE.staticcall(abi.encode(who, uint64(0)));
        if (!ok || res.length < 96) return 0;
        (total,,) = abi.decode(res, (uint64, uint64, uint64));
    }

    function pendingRedeemCount() external view returns (uint256) {
        return pendingRedeemIds.length;
    }
}

contract MonetrixProtocolInvariants is SimulatorBase {
    MonetrixHandler internal h;
    uint256 internal lastSettled;

    function setUp() public {
        setUpSimulator();

        // USDC token info so SEND_ASSET (L1 -> EVM) delivers MockUSDC.
        PrecompileLib.TokenInfo memory usdcInfo = PrecompileLib.TokenInfo({
            name: "USDC",
            spots: new uint64[](0),
            deployerTradingFeeShare: 0,
            deployer: address(0),
            evmContract: address(usdc),
            szDecimals: 8,
            weiDecimals: 8,
            evmExtraWeiDecimals: -2
        });
        hyperCore.registerTokenInfo(0, usdcInfo);
        // Simulator does not model CoreDepositWallet: etch a sink (L1 credit modelled by the handler).
        MockCoreDepositWallet w = new MockCoreDepositWallet(address(usdc));
        vm.etch(HLConstants.CORE_DEPOSIT_WALLET, address(w).code);

        vm.startPrank(admin);
        accountant.setMinSettlementInterval(1 hours);
        accountant.initializeSettlement();
        vm.stopPrank();

        address[] memory actors = new address[](4);
        actors[0] = address(0xA11CE);
        actors[1] = address(0xB0B);
        actors[2] = address(0xCAF1);
        actors[3] = address(0xBAD); // attacker

        address[] memory a = new address[](10);
        a[0] = address(usdc);
        a[1] = address(usdm);
        a[2] = address(susdm);
        a[3] = address(unstakeEscrow);
        a[4] = address(vault);
        a[5] = address(accountant);
        a[6] = address(redeemEscrow);
        a[7] = address(yieldEscrow);
        a[8] = address(insurance);
        a[9] = address(config);
        h = new MonetrixHandler(a, operator, admin, foundation, actors);
        targetContract(address(h));
    }


    function afterInvariant() public {
        emit log_named_uint("deposit", h.calls("deposit"));
        emit log_named_uint("requestRedeem", h.calls("requestRedeem"));
        emit log_named_uint("claimRedeem", h.calls("claimRedeem"));
        emit log_named_uint("stake", h.calls("stake"));
        emit log_named_uint("mint", h.calls("mint"));
        emit log_named_uint("cooldownShares", h.calls("cooldownShares"));
        emit log_named_uint("cooldownAssets", h.calls("cooldownAssets"));
        emit log_named_uint("splitCooldown", h.calls("splitCooldown"));
        emit log_named_uint("claimUnstake", h.calls("claimUnstake"));
        emit log_named_uint("donateUsdc", h.calls("donateUsdc"));
        emit log_named_uint("donateUsdm", h.calls("donateUsdm"));
        emit log_named_uint("settle", h.calls("settle"));
        emit log_named_uint("distribute", h.calls("distribute"));
        emit log_named_uint("fund", h.calls("fund"));
        emit log_named_uint("reclaim", h.calls("reclaim"));
        emit log_named_uint("keeperBridge", h.calls("keeperBridge"));
        emit log_named_uint("bridgePrincipal", h.calls("bridgePrincipal"));
        emit log_named_uint("bridgeYield", h.calls("bridgeYield"));
        emit log_named_uint("l1Yield", h.calls("l1Yield"));
        emit log_named_uint("pause", h.calls("pause"));
        emit log_named_uint("settledYield", accountant.totalSettledYield());
    }

    // INV-01
    function invariant_INV01_backingCoversSupply() public view {
        assertGe(accountant.totalBackingSigned(), int256(usdm.totalSupply()), "backing < supply");
        assertEq(h.v_userSurplusDrop(), 0, "user action reduced surplus");
    }

    // INV-02
    function invariant_INV02_rateMonotone() public view {
        assertEq(h.v_rateDecrease(), 0, "sUSDM rate decreased");
    }

    // INV-03
    function invariant_INV03_redeemAccounting() public view {
        assertEq(redeemEscrow.totalOwed(), h.ghost_sumPendingRedeem(), "totalOwed != sum pending");
        assertEq(
            usdm.balanceOf(address(vault)), redeemEscrow.totalOwed() + h.ghost_usdmDonatedToVault(), "vault USDM != owed"
        );
    }

    // INV-04
    function invariant_INV04_redeemPayout() public view {
        assertEq(h.v_redeemPayoutMismatch(), 0, "redeem payout mismatch");
        assertEq(h.v_reclaimBelowOwed(), 0, "reclaim dipped below owed");
    }

    // INV-05
    function invariant_INV05_unstakeEscrow() public view {
        assertEq(
            usdm.balanceOf(address(unstakeEscrow)),
            susdm.totalPendingClaims() + h.ghost_usdmDonatedToUnstakeEscrow(),
            "escrow USDM != pending"
        );
        assertEq(h.v_unstakePayoutMismatch(), 0, "unstake payout mismatch");
    }

    // INV-06
    function invariant_INV06_settleGates() public view {
        assertEq(h.v_overGateSettleAccepted(), 0, "settle above gate accepted");
    }

    // INV-07
    function invariant_INV07_declaredYieldBounded() public {
        uint256 cur = accountant.totalSettledYield();
        assertGe(cur, lastSettled, "totalSettledYield decreased");
        lastSettled = cur;
        assertEq(cur, h.ghost_totalSettled(), "settled ghost mismatch");
        assertLe(cur, h.ghost_realizedSurplus(), "declared more yield than realized surplus");
        assertEq(h.v_settleBrokeSolvency(), 0, "settle/distribute made surplus negative");
    }

    // INV-10
    function invariant_INV10_access() public view {
        assertEq(h.v_adversarialSuccess(), 0, "privileged call by attacker succeeded");
    }

    // INV-13
    function invariant_INV13_composition() public view {
        assertEq(h.v_splitGain(), 0, "split cooldown gains");
    }

    // INV-15
    function invariant_INV15_liveness() public view {
        assertEq(h.v_redeemClaimStuck(), 0, "funded matured redeem claim reverted");
        assertEq(h.v_unstakeClaimStuck(), 0, "matured unstake claim reverted");
    }

    // INV-17
    function invariant_INV17_yieldSplit() public view {
        assertEq(h.v_splitMismatch(), 0, "yield split mismatch");
    }

    // INV-18
    function invariant_INV18_pause() public view {
        assertEq(h.v_actionWhilePaused(), 0, "user moved value while paused");
    }
}
