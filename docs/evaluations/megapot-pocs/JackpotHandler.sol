// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import { Test } from "forge-std/Test.sol";
import { Vm } from "forge-std/Vm.sol";
import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import { IERC721 } from "@openzeppelin/contracts/token/ERC721/IERC721.sol";

import { Jackpot } from "../../../contracts/Jackpot.sol";
import { JackpotLPManager } from "../../../contracts/JackpotLPManager.sol";
import { JackpotTicketNFT } from "../../../contracts/JackpotTicketNFT.sol";
import { GuaranteedMinimumPayoutCalculator } from "../../../contracts/GuaranteedMinimumPayoutCalculator.sol";
import { ScaledEntropyProviderMock } from "../../../contracts/mocks/ScaledEntropyProviderMock.sol";
import { USDCMock } from "../../../contracts/mocks/USDCMock.sol";
import { IJackpot } from "../../../contracts/interfaces/IJackpot.sol";
import { IJackpotLPManager } from "../../../contracts/interfaces/IJackpotLPManager.sol";
import { IJackpotTicketNFT } from "../../../contracts/interfaces/IJackpotTicketNFT.sol";
import { IPayoutCalculator } from "../../../contracts/interfaces/IPayoutCalculator.sol";
import { IScaledEntropyProvider } from "../../../contracts/interfaces/IScaledEntropyProvider.sol";
import { Combinations } from "../../../contracts/lib/Combinations.sol";

/// @notice Deploys the Megapot system exactly like test/jackpot.spec.ts (same parameters, the
///         ScaledEntropyProviderMock whose callback goes to Jackpot) and drives it with several
///         actors. Ghost state is used to check the invariants in invariants.json.
contract JackpotHandler is Test {
    // ---------------------------------------------------------------- config (jackpot.spec.ts)
    uint256 constant PRECISE = 1e18;
    uint256 constant DRAWING_DURATION = 1 days;
    uint8 constant NORMAL_BALL_MAX = 30;
    uint8 constant BONUSBALL_MIN = 5;
    uint256 constant LP_EDGE = 0.3e18;
    uint256 constant RESERVE = 0.2e18;
    uint256 constant REF_FEE = 0.065e18;
    uint256 constant REF_WIN_SHARE = 0.05e18;
    uint256 constant PROTOCOL_FEE = 0.01e18;
    uint256 constant PROTOCOL_FEE_THRESHOLD = 2e6;
    uint256 constant TICKET_PRICE = 1e6;
    uint256 constant MAX_REFERRERS = 5;
    uint32 constant ENTROPY_BASE_GAS = 1_000_000;
    uint256 constant ENTROPY_FEE = 0.00005 ether;
    uint256 constant MIN_PAYOUT = 1e6;
    uint256 constant PREMIUM_MIN_ALLOC = 0.2e18;
    uint256 constant GOV_POOL_CAP = 100_000_000e6;

    // ---------------------------------------------------------------- system
    USDCMock public usdc;
    Jackpot public jackpot;
    JackpotLPManager public lpManager;
    JackpotTicketNFT public nft;
    GuaranteedMinimumPayoutCalculator public calc;
    ScaledEntropyProviderMock public entropy;

    bool public immutable adminMode;     // routine owner parameter changes + emergency mode
    bool public immutable allowCalcSwap; // owner swaps the payout calculator (README concern 12)
    bool public fillCap = true;
    bool public allowRefFeeChange = true;          // LPs may deposit up to the full lpPoolCap

    address[] public buyers;
    address[] public lps;
    address[] public referrers;
    address public attacker = address(0xA77AC);
    address public keeper = address(0xBEEF);
    address public feeRecipient = address(0xFEE);

    // ---------------------------------------------------------------- ghost state
    struct GTicket {
        uint256 id;
        uint256 drawingId;
        uint256 normalsBits;
        uint8 bonus;
        bool referred;
        bool burned;
    }

    GTicket[] public gtickets;
    mapping(uint256 => uint256[12]) internal ghostTierPayout; // drawing => tier => payout recorded at settlement
    mapping(uint256 => bool) public settledDrawing;
    mapping(uint256 => uint256) public ghostUserWinnings;  // per drawing, as computed by the contract
    mapping(uint256 => uint256) public ghostClaimedGross;  // per drawing, gross amounts claimed
    mapping(uint256 => uint256) public ghostInitialPrizePool;
    mapping(uint256 => uint256) public ghostDupCount;
    mapping(uint256 => mapping(bytes32 => uint256)) internal comboSeen; // drawing => (normals,bonus) => count
    uint256 public lastSettled; // highest settled drawing id
    uint256 public donated;     // USDC donated by the attacker (excluded from solvency slack)

    mapping(uint256 => uint256) public violations; // invariant number => count
    mapping(uint256 => string) public violationMsg;

    mapping(string => uint256) public calls;

    constructor(bool _adminMode, bool _allowCalcSwap) {
        adminMode = _adminMode;
        allowCalcSwap = _allowCalcSwap;

        usdc = new USDCMock(1e30, "USDC", "USDC");
        jackpot = new Jackpot(
            DRAWING_DURATION, NORMAL_BALL_MAX, BONUSBALL_MIN, LP_EDGE, RESERVE, REF_FEE, REF_WIN_SHARE,
            PROTOCOL_FEE, PROTOCOL_FEE_THRESHOLD, TICKET_PRICE, MAX_REFERRERS, ENTROPY_BASE_GAS
        );
        nft = new JackpotTicketNFT(IJackpot(address(jackpot)));
        lpManager = new JackpotLPManager(IJackpot(address(jackpot)));
        calc = _deployCalc();
        entropy = new ScaledEntropyProviderMock(ENTROPY_FEE, address(jackpot), Jackpot.scaledEntropyCallback.selector);

        jackpot.initialize(
            IERC20(address(usdc)),
            IJackpotLPManager(address(lpManager)),
            IJackpotTicketNFT(address(nft)),
            IScaledEntropyProvider(address(entropy)),
            IPayoutCalculator(address(calc))
        );
        jackpot.setProtocolFeeAddress(feeRecipient);
        jackpot.initializeLPDeposits(GOV_POOL_CAP);

        for (uint256 i = 0; i < 3; i++) {
            buyers.push(address(uint160(0xB0 + i)));
            lps.push(address(uint160(0x1B0 + i)));
            referrers.push(address(uint160(0x2EF0 + i)));
        }
        address[] memory everyone = new address[](7);
        for (uint256 i = 0; i < 3; i++) {
            everyone[i] = buyers[i];
            everyone[3 + i] = lps[i];
        }
        everyone[6] = attacker;
        for (uint256 i = 0; i < everyone.length; i++) {
            usdc.transfer(everyone[i], 500_000_000e6);
            vm.prank(everyone[i]);
            usdc.approve(address(jackpot), type(uint256).max);
        }

        // Drawing 0 LP deposits, then open drawing 1 (deploy flow of the hardhat tests)
        vm.prank(lps[0]);
        jackpot.lpDeposit(100_000e6);
        vm.prank(lps[1]);
        jackpot.lpDeposit(50_000e6);
        vm.prank(lps[2]);
        jackpot.lpDeposit(20_000e6);
        jackpot.initializeJackpot(block.timestamp + DRAWING_DURATION);
        _recordNewDrawing(1, 0);
        lastSettled = 0;
        settledDrawing[0] = true;
    }

    function setFillCap(bool v) external {
        require(msg.sender == testContract, "only test");
        fillCap = v;
    }

    address internal testContract = msg.sender;

    function setAllowRefFeeChange(bool v) external {
        require(msg.sender == testContract, "only test");
        allowRefFeeChange = v;
    }

    function _deployCalc() internal returns (GuaranteedMinimumPayoutCalculator) {
        uint256[12] memory w = [uint256(0), 0.17e18, 0, 0.13e18, 0.12e18, 0.05e18, 0.05e18, 0.02e18, 0.02e18, 0.01e18, 0.04e18, 0.39e18];
        bool[12] memory minTiers;
        for (uint256 i = 0; i < 12; i++) minTiers[i] = w[i] > 0;
        return new GuaranteedMinimumPayoutCalculator(IJackpot(address(jackpot)), MIN_PAYOUT, PREMIUM_MIN_ALLOC, minTiers, w);
    }

    // ================================================================ helpers
    function _flag(uint256 inv, string memory why) internal {
        violations[inv]++;
        if (bytes(violationMsg[inv]).length == 0) violationMsg[inv] = why;
    }

    function cur() public view returns (uint256) {
        return jackpot.currentDrawingId();
    }

    function _ds(uint256 d) internal view returns (Jackpot.DrawingState memory) {
        return jackpot.getDrawingState(d);
    }

    function ticketCount() external view returns (uint256) {
        return gtickets.length;
    }

    function referrerCount() external view returns (uint256) {
        return referrers.length;
    }

    function lpCount() external view returns (uint256) {
        return lps.length;
    }

    function tierPayoutGhost(uint256 d, uint256 t) external view returns (uint256) {
        return ghostTierPayout[d][t];
    }

    function _rand(uint256 seed, uint256 salt) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(seed, salt)));
    }

    /// 5 distinct numbers in [1, ballMax] as a bit vector (bits 1..ballMax)
    function _randomNormals(uint256 seed, uint8 ballMax) internal pure returns (uint256 bits) {
        uint256 picked;
        uint256 salt;
        while (picked < 5) {
            uint256 n = 1 + (_rand(seed, salt++) % ballMax);
            if (bits & (1 << n) == 0) {
                bits |= 1 << n;
                picked++;
            }
        }
    }

    function _bitsToArray(uint256 bits, uint8 ballMax) internal pure returns (uint8[] memory arr) {
        arr = new uint8[](5);
        uint256 p;
        for (uint256 i = 1; i <= ballMax && p < 5; i++) {
            if (bits & (1 << i) != 0) arr[p++] = uint8(i);
        }
    }

    function _popcount(uint256 x) internal pure returns (uint256 c) {
        while (x != 0) {
            x &= x - 1;
            c++;
        }
    }

    function _tier(GTicket memory t, uint256 winBits, uint8 winBonus) internal pure returns (uint256) {
        uint256 m = _popcount(t.normalsBits & winBits);
        return 2 * m + (t.bonus == winBonus ? 1 : 0);
    }

    function _owner(uint256 id) internal view returns (address o) {
        try nft.ownerOf(id) returns (address a) { o = a; } catch { o = address(0); }
    }

    function _actor(uint256 seed) internal view returns (address) {
        uint256 k = seed % 7;
        if (k < 3) return buyers[k];
        if (k < 6) return lps[k - 3];
        return attacker;
    }

    // winning numbers stored per drawing (ghost) so tiers can be recomputed
    mapping(uint256 => uint256) public ghostWinBits;
    mapping(uint256 => uint8) public ghostWinBonus;

    function ghostTier(uint256 idx) public view returns (uint256) {
        GTicket memory t = gtickets[idx];
        return _tier(t, ghostWinBits[t.drawingId], ghostWinBonus[t.drawingId]);
    }

    function ticketAt(uint256 idx) external view returns (GTicket memory) {
        return gtickets[idx];
    }

    // ================================================================ actions: buyers
    function buyTickets(uint256 actorSeed, uint256 n, uint256 seed, uint8 refMode, bool dupMode) external {
        calls["buyTickets"]++;
        uint256 d = cur();
        Jackpot.DrawingState memory ds = _ds(d);
        if (jackpot.emergencyMode() || !jackpot.allowTicketPurchases()) return;
        address buyer = actorSeed % 4 == 3 ? attacker : buyers[actorSeed % 3];
        n = bound(n, 1, 5);

        IJackpot.Ticket[] memory tix = new IJackpot.Ticket[](n);
        uint256[] memory bitsArr = new uint256[](n);
        uint8[] memory bonusArr = new uint8[](n);
        for (uint256 i = 0; i < n; i++) {
            uint256 bits;
            uint8 bonus;
            uint256 r = _rand(seed, i);
            if (dupMode && gtickets.length > 0) {
                // copy a ticket of this drawing if one exists (duplicate purchase)
                GTicket memory g = gtickets[r % gtickets.length];
                if (g.drawingId == d) {
                    bits = g.normalsBits;
                    bonus = g.bonus;
                }
            }
            if (bits == 0) {
                bits = _randomNormals(r, ds.ballMax);
                bonus = uint8(1 + (_rand(r, 99) % ds.bonusballMax));
            }
            bitsArr[i] = bits;
            bonusArr[i] = bonus;
            tix[i] = IJackpot.Ticket({ normals: _bitsToArray(bits, ds.ballMax), bonusball: bonus });
        }

        (address[] memory refs, uint256[] memory splits) = _referrals(refMode);

        if (ds.jackpotLock) {
            // INV-11: no purchases while the drawing is locked
            vm.prank(buyer);
            try jackpot.buyTickets(tix, buyer, refs, splits, bytes32(0)) {
                _flag(11, "buyTickets succeeded while jackpot locked");
            } catch {}
            return;
        }

        uint256 lpEarnBefore = ds.lpEarnings;
        uint256 prizeBefore = ds.prizePool;
        uint256[] memory refBefore = new uint256[](refs.length);
        for (uint256 i = 0; i < refs.length; i++) refBefore[i] = jackpot.referralFees(refs[i]);
        uint256 balBefore = usdc.balanceOf(address(jackpot));

        vm.prank(buyer);
        uint256[] memory ids = jackpot.buyTickets(tix, buyer, refs, splits, bytes32(0));
        calls["buyTickets.ok"]++;

        Jackpot.DrawingState memory dsAfter = _ds(d);
        uint256 value = n * ds.ticketPrice;
        if (usdc.balanceOf(address(jackpot)) - balBefore != value) _flag(14, "USDC pulled != n * drawing ticketPrice");

        // INV-14: referral credits + lpEarnings increment == USDC received (dust only)
        uint256 credited;
        for (uint256 i = 0; i < refs.length; i++) credited += jackpot.referralFees(refs[i]) - refBefore[i];
        uint256 accounted = credited + (dsAfter.lpEarnings - lpEarnBefore);
        if (accounted > value) _flag(14, "referral credits + lpEarnings > ticket value");
        if (value - accounted > refs.length) _flag(14, "ticket value not fully accounted (more than dust)");

        // INV-16 / INV-10: duplicate prize-pool increments, encoding
        uint256 dups;
        for (uint256 i = 0; i < n; i++) {
            bytes32 key = keccak256(abi.encode(bitsArr[i], bonusArr[i]));
            if (comboSeen[d][key] > 0) dups++;
            comboSeen[d][key]++;
            gtickets.push(GTicket({ id: ids[i], drawingId: d, normalsBits: bitsArr[i], bonus: bonusArr[i], referred: refs.length > 0, burned: false }));

            IJackpotTicketNFT.TrackedTicket memory info = nft.getTicketInfo(ids[i]);
            uint256 expectedPacked = bitsArr[i] | (1 << (uint256(ds.ballMax) + bonusArr[i]));
            if (uint256(ds.ballMax) + bonusArr[i] > 255) _flag(10, "bonusball bit position > 255 (bit lost)");
            if (info.packedTicket != expectedPacked) _flag(10, "packed ticket != expected encoding");
            if (_popcount(info.packedTicket) != 6) _flag(10, "packed ticket does not have 6 set bits");
            if (info.drawingId != d) _flag(10, "ticket drawingId mismatch");
            if (nft.ownerOf(ids[i]) != buyer) _flag(9, "minted ticket owner != recipient");
        }
        ghostDupCount[d] += dups;
        if (dsAfter.prizePool - prizeBefore != dups * (ds.ticketPrice - ds.edgePerTicket)) {
            _flag(16, "prizePool increment != dups * (ticketPrice - edgePerTicket)");
        }
        if (dsAfter.globalTicketsBought != ds.globalTicketsBought + n) _flag(10, "globalTicketsBought not incremented by n");
    }

    function _referrals(uint8 refMode) internal view returns (address[] memory refs, uint256[] memory splits) {
        uint256 m = refMode % 3;
        if (m == 0) {
            refs = new address[](0);
            splits = new uint256[](0);
        } else if (m == 1) {
            refs = new address[](1);
            splits = new uint256[](1);
            refs[0] = referrers[0];
            splits[0] = PRECISE;
        } else {
            refs = new address[](2);
            splits = new uint256[](2);
            refs[0] = referrers[1];
            refs[1] = referrers[2];
            splits[0] = 0.4e18 + 1;
            splits[1] = 0.6e18 - 1;
        }
    }

    function transferTicket(uint256 idxSeed, uint256 toSeed) external {
        if (gtickets.length == 0) return;
        GTicket memory t = gtickets[idxSeed % gtickets.length];
        if (t.burned) return;
        address from = _owner(t.id);
        if (from == address(0)) return;
        address to = _actor(toSeed);
        if (to == from) return;
        vm.prank(from);
        nft.transferFrom(from, to, t.id);
        calls["transferTicket"]++;
        if (nft.ownerOf(t.id) != to) _flag(9, "ticket transfer did not move ownership");
        IJackpotTicketNFT.TrackedTicket memory info = nft.getTicketInfo(t.id);
        if (info.drawingId != t.drawingId) _flag(9, "ticket info changed on transfer");
    }

    function claimWinnings(uint256 actorSeed, uint256 startSeed, uint256 k) external {
        calls["claimWinnings"]++;
        if (gtickets.length == 0) return;
        address who = _actor(actorSeed);
        uint256 d = cur();
        k = bound(k, 1, 5);
        uint256[] memory picked = new uint256[](k);
        uint256 cnt;
        uint256 start = startSeed % gtickets.length;
        for (uint256 j = 0; j < gtickets.length && cnt < k; j++) {
            uint256 idx = (start + j) % gtickets.length;
            GTicket memory t = gtickets[idx];
            if (t.burned || t.drawingId >= d) continue;
            if (_owner(t.id) != who) continue;
            picked[cnt++] = idx;
        }
        if (cnt == 0) {
            // INV-09 probe: a ticket of the current (unsettled) drawing can never be claimed
            for (uint256 j = 0; j < gtickets.length; j++) {
                GTicket memory t = gtickets[(start + j) % gtickets.length];
                if (t.burned || t.drawingId != d) continue;
                address o = _owner(t.id);
                uint256[] memory one = new uint256[](1);
                one[0] = t.id;
                vm.prank(o);
                try jackpot.claimWinnings(one) {
                    _flag(9, "claimed a ticket of an unsettled drawing");
                } catch {}
                break;
            }
            return;
        }

        uint256[] memory ids = new uint256[](cnt);
        uint256 expectedNet;
        uint256[] memory gross = new uint256[](cnt);
        for (uint256 j = 0; j < cnt; j++) {
            GTicket memory t = gtickets[picked[j]];
            ids[j] = t.id;
            uint256 tier = ghostTier(picked[j]);
            uint256 live = jackpot.payoutCalculator().getTierPayout(t.drawingId, tier);
            if (live != ghostTierPayout[t.drawingId][tier]) _flag(13, "tier payout of a settled drawing changed after settlement");
            gross[j] = live;
            expectedNet += live - live * _ds(t.drawingId).referralWinShare / PRECISE;
        }

        // INV-09 probe: someone else cannot claim these tickets
        if (who != attacker) {
            vm.prank(attacker);
            try jackpot.claimWinnings(ids) {
                _flag(9, "non-owner claimed winnings");
            } catch {}
        }

        uint256 balBefore = usdc.balanceOf(who);
        vm.prank(who);
        try jackpot.claimWinnings(ids) {
            calls["claimWinnings.ok"]++;
        } catch (bytes memory err) {
            _flag(18, string(abi.encodePacked("claimWinnings reverted for an owned settled ticket: ", _errStr(err))));
            return;
        }
        if (usdc.balanceOf(who) - balBefore != expectedNet) _flag(14, "winner received != sum(payout - referrerShare)");
        for (uint256 j = 0; j < cnt; j++) {
            GTicket storage t = gtickets[picked[j]];
            t.burned = true;
            ghostClaimedGross[t.drawingId] += gross[j];
            if (ghostClaimedGross[t.drawingId] > ghostUserWinnings[t.drawingId]) {
                _flag(2, "claims for a drawing exceed drawingUserWinnings deducted at settlement");
            }
        }
        // INV-09: second claim of the same ticket must revert
        vm.prank(who);
        try jackpot.claimWinnings(ids) {
            _flag(9, "ticket claimed twice");
        } catch {}
    }

    function claimReferralFees(uint256 seed) external {
        calls["claimReferralFees"]++;
        address r = referrers[seed % referrers.length];
        uint256 owed = jackpot.referralFees(r);
        if (owed == 0) {
            vm.prank(r);
            try jackpot.claimReferralFees() {
                _flag(14, "claimReferralFees with zero balance succeeded");
            } catch {}
            return;
        }
        uint256 before = usdc.balanceOf(r);
        vm.prank(r);
        try jackpot.claimReferralFees() {} catch (bytes memory err) {
            _flag(18, string(abi.encodePacked("claimReferralFees reverted: ", _errStr(err))));
            return;
        }
        if (usdc.balanceOf(r) - before != owed) _flag(14, "referrer paid != credited balance");
        if (jackpot.referralFees(r) != 0) _flag(14, "referral balance not cleared");
    }

    // ================================================================ actions: LPs
    function lpDeposit(uint256 actorSeed, uint256 amount, uint256 sizeSeed) external {
        calls["lpDeposit"]++;
        address lp = actorSeed % 4 == 3 ? attacker : lps[actorSeed % 3];
        uint256 d = cur();
        if (jackpot.emergencyMode()) return;
        IJackpotLPManager.LPDrawingState memory s = lpManager.getLPDrawingState(d);
        uint256 cap = lpManager.lpPoolCap();
        if (_ds(d).jackpotLock) {
            vm.prank(lp);
            try jackpot.lpDeposit(1e6) {
                _flag(11, "lpDeposit succeeded while locked");
            } catch {}
            return;
        }
        if (s.lpPoolTotal + s.pendingDeposits >= cap) {
            // INV-08: deposits above the cap must revert
            vm.prank(lp);
            try jackpot.lpDeposit(1e6) {
                _flag(8, "lpDeposit above lpPoolCap succeeded");
            } catch {}
            return;
        }
        uint256 room = cap - s.lpPoolTotal - s.pendingDeposits;
        if (!fillCap) {
            // keep the pool at most 80% of the cap (isolates other invariants from the INV-08 break)
            uint256 soft = cap * 8 / 10;
            if (s.lpPoolTotal + s.pendingDeposits >= soft) return;
            room = soft - s.lpPoolTotal - s.pendingDeposits;
        }
        uint256 maxAmt = sizeSeed % 8 == 0 ? room : _min(room, 10 ** (3 + sizeSeed % 4) * 1e6);
        amount = bound(amount, _min(1e6, maxAmt), maxAmt);
        if (amount == 0) return;
        vm.prank(lp);
        jackpot.lpDeposit(amount);
        calls["lpDeposit.ok"]++;
        IJackpotLPManager.LPDrawingState memory s2 = lpManager.getLPDrawingState(d);
        if (s2.lpPoolTotal + s2.pendingDeposits > lpManager.lpPoolCap()) _flag(8, "lpPoolTotal + pendingDeposits > lpPoolCap after deposit");
    }

    function _effectiveShares(address lp, uint256 d) internal view returns (uint256 shares) {
        JackpotLPManager.LP memory info = lpManager.getLpInfo(lp);
        shares = info.consolidatedShares;
        if (info.lastDeposit.amount > 0 && info.lastDeposit.drawingId < d) {
            shares += info.lastDeposit.amount * PRECISE / lpManager.drawingAccumulator(info.lastDeposit.drawingId);
        }
    }

    function initiateWithdraw(uint256 actorSeed, uint256 shares) external {
        calls["initiateWithdraw"]++;
        address lp = actorSeed % 4 == 3 ? attacker : lps[actorSeed % 3];
        uint256 d = cur();
        if (jackpot.emergencyMode()) return;
        uint256 eff = _effectiveShares(lp, d);
        if (eff == 0) return;
        shares = bound(shares, 1, eff);
        if (_ds(d).jackpotLock) {
            vm.prank(lp);
            try jackpot.initiateWithdraw(shares) {
                _flag(11, "initiateWithdraw succeeded while locked");
            } catch {}
            return;
        }
        uint256 pwBefore = lpManager.getLPDrawingState(d).pendingWithdrawals;
        vm.prank(lp);
        jackpot.initiateWithdraw(shares);
        calls["initiateWithdraw.ok"]++;
        if (lpManager.getLPDrawingState(d).pendingWithdrawals != pwBefore + shares) _flag(6, "pendingWithdrawals not incremented by shares");
    }

    function finalizeWithdraw(uint256 actorSeed) external {
        calls["finalizeWithdraw"]++;
        address lp = actorSeed % 4 == 3 ? attacker : lps[actorSeed % 3];
        uint256 d = cur();
        if (jackpot.emergencyMode()) return;
        JackpotLPManager.LP memory info = lpManager.getLpInfo(lp);
        uint256 expected = info.claimableWithdrawals;
        if (info.pendingWithdrawal.amountInShares > 0 && info.pendingWithdrawal.drawingId < d) {
            expected += info.pendingWithdrawal.amountInShares * lpManager.drawingAccumulator(info.pendingWithdrawal.drawingId) / PRECISE;
        }
        uint256 before = usdc.balanceOf(lp);
        vm.prank(lp);
        if (expected == 0) {
            try jackpot.finalizeWithdraw() {
                _flag(7, "finalizeWithdraw paid with nothing claimable");
            } catch {}
            return;
        }
        try jackpot.finalizeWithdraw() {} catch (bytes memory err) {
            _flag(18, string(abi.encodePacked("finalizeWithdraw reverted: ", _errStr(err))));
            return;
        }
        calls["finalizeWithdraw.ok"]++;
        if (usdc.balanceOf(lp) - before != expected) _flag(7, "finalizeWithdraw paid != shares * acc[withdraw drawing]");
    }

    // ================================================================ actions: keeper / settlement
    function runJackpot(uint256 warpSeed) public {
        calls["runJackpot"]++;
        uint256 d = cur();
        Jackpot.DrawingState memory ds = _ds(d);
        if (ds.jackpotLock || jackpot.emergencyMode()) return;
        uint256 fee = jackpot.getEntropyCallbackFee();
        vm.deal(keeper, fee + 1 ether);
        if (block.timestamp <= ds.drawingTime) {
            vm.prank(keeper);
            try jackpot.runJackpot{ value: fee }() {
                _flag(11, "runJackpot succeeded before drawingTime");
            } catch {}
            vm.warp(ds.drawingTime + 1 + (warpSeed % 3 hours));
        }
        uint256 ethBefore = keeper.balance;
        vm.prank(keeper);
        try jackpot.runJackpot{ value: fee + 0.01 ether }() {
            calls["runJackpot.ok"]++;
        } catch (bytes memory err) {
            _flag(18, string(abi.encodePacked("runJackpot reverted for a due drawing: ", _errStr(err))));
            return;
        }
        if (ethBefore - keeper.balance != fee) _flag(18, "keeper not refunded exactly msg.value - fee");
        if (!_ds(d).jackpotLock) _flag(11, "runJackpot did not lock");
    }

    function settle(uint256 seed) public {
        calls["settle"]++;
        uint256 d = cur();
        Jackpot.DrawingState memory ds = _ds(d);
        if (!ds.jackpotLock) return;

        (uint256 winBits, uint8 winBonus) = _pickWinning(seed, d, ds);
        uint256[][] memory nums = new uint256[][](2);
        nums[0] = new uint256[](5);
        uint8[] memory arr = _bitsToArray(winBits, ds.ballMax);
        // shuffle order a bit: provider returns unordered numbers
        for (uint256 i = 0; i < 5; i++) nums[0][i] = arr[(i + seed) % 5];
        nums[1] = new uint256[](1);
        nums[1][0] = winBonus;

        SettlePre memory pre;
        pre.ds = ds;
        pre.lp = lpManager.getLPDrawingState(d);
        pre.accPrev = lpManager.drawingAccumulator(d - 1);
        pre.feeBal = usdc.balanceOf(feeRecipient);
        pre.protocolFee = jackpot.protocolFee();
        pre.threshold = jackpot.protocolFeeThreshold();
        pre.reserve = jackpot.reserveRatio();
        pre.edge = jackpot.lpEdgeTarget();
        pre.price = jackpot.ticketPrice();
        pre.ballMaxNext = jackpot.normalBallMax();
        pre.bonusMin = jackpot.bonusballMin();
        pre.winShare = jackpot.referralWinShare();

        vm.recordLogs();
        try entropy.randomnessCallback(nums) {
            calls["settle.ok"]++;
        } catch (bytes memory err) {
            _flag(18, string(abi.encodePacked("settlement callback reverted: ", _errStr(err))));
            vm.getRecordedLogs();
            return;
        }
        Vm.Log[] memory logs = vm.getRecordedLogs();
        ghostWinBits[d] = winBits;
        ghostWinBonus[d] = winBonus;
        _postSettle(d, pre, logs, winBits, winBonus);

        // INV-11: settlement happens exactly once
        try entropy.randomnessCallback(nums) {
            _flag(11, "second settlement callback accepted");
        } catch {}
    }

    function runAndSettle(uint256 seed) external {
        runJackpot(seed);
        settle(seed);
    }

    struct SettlePre {
        Jackpot.DrawingState ds;
        IJackpotLPManager.LPDrawingState lp;
        uint256 accPrev;
        uint256 feeBal;
        uint256 protocolFee;
        uint256 threshold;
        uint256 reserve;
        uint256 edge;
        uint256 price;
        uint8 ballMaxNext;
        uint8 bonusMin;
        uint256 winShare;
    }

    function _pickWinning(uint256 seed, uint256 d, Jackpot.DrawingState memory ds) internal view returns (uint256 bits, uint8 bonus) {
        uint256 mode = seed % 4;
        if (mode != 0 && gtickets.length > 0) {
            // bias toward a sold ticket so the upper tiers get exercised
            GTicket memory g = gtickets[_rand(seed, 1) % gtickets.length];
            if (g.drawingId == d) {
                bits = g.normalsBits;
                bonus = _rand(seed, 2) % 2 == 0 ? g.bonus : uint8(1 + _rand(seed, 3) % ds.bonusballMax);
                uint256 swaps = _rand(seed, 4) % 4; // 0..3 numbers replaced
                for (uint256 s = 0; s < swaps; s++) {
                    // drop one set bit
                    uint256 r = _rand(seed, 10 + s);
                    uint256 drop = r % 5;
                    uint256 seen;
                    for (uint256 i = 1; i <= ds.ballMax; i++) {
                        if (bits & (1 << i) != 0) {
                            if (seen == drop) {
                                bits &= ~(1 << i);
                                break;
                            }
                            seen++;
                        }
                    }
                    // add a new unset bit
                    uint256 salt;
                    while (_popcount(bits) < 5) {
                        uint256 n = 1 + _rand(r, salt++) % ds.ballMax;
                        if (bits & (1 << n) == 0) bits |= 1 << n;
                    }
                }
                return (bits, bonus);
            }
        }
        bits = _randomNormals(_rand(seed, 5), ds.ballMax);
        bonus = uint8(1 + _rand(seed, 6) % ds.bonusballMax);
    }

    function _postSettle(uint256 d, SettlePre memory pre, Vm.Log[] memory logs, uint256 winBits, uint8 winBonus) internal {
        if (cur() != d + 1) _flag(11, "settlement did not open next drawing");
        settledDrawing[d] = true;
        lastSettled = d;

        // tier payouts recorded at settlement time
        for (uint256 i = 0; i < 12; i++) ghostTierPayout[d][i] = jackpot.payoutCalculator().getTierPayout(d, i);

        // brute-force tier counts over every ticket minted for drawing d
        uint256[12] memory cnt;
        for (uint256 j = 0; j < gtickets.length; j++) {
            if (gtickets[j].drawingId != d) continue;
            cnt[_tier(gtickets[j], winBits, winBonus)]++;
        }

        uint256[] memory uniq;
        uint256[] memory dup;
        uint256 userWinnings;
        bool haveSettled;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == keccak256("WinnersCalculated(uint256,uint256[],uint256,uint256[],uint256[])")) {
                (,, uniq, dup) = abi.decode(logs[i].data, (uint256[], uint256, uint256[], uint256[]));
            } else if (logs[i].topics[0] == keccak256("JackpotSettled(uint256,uint256,uint256,uint8,uint256,uint256)")) {
                (, userWinnings,,,) = abi.decode(logs[i].data, (uint256, uint256, uint8, uint256, uint256));
                haveSettled = true;
            }
        }
        if (!haveSettled || uniq.length != 12) {
            _flag(11, "settlement events missing");
            return;
        }
        ghostUserWinnings[d] = userWinnings;

        // INV-03: exact winner counting (tier 0 is never paid with this config and never computed)
        for (uint256 i = 1; i < 12; i++) {
            if (uniq[i] + dup[i] != cnt[i]) {
                _flag(3, string(abi.encodePacked("tracker winners != brute force for tier ", vm.toString(i),
                    " tracker=", vm.toString(uniq[i] + dup[i]), " actual=", vm.toString(cnt[i]))));
            }
        }

        // INV-02: winnings deducted <= prizePool, and == sum payout * actual winners
        uint256 actualOwed;
        for (uint256 i = 0; i < 12; i++) actualOwed += ghostTierPayout[d][i] * cnt[i];
        if (userWinnings > pre.ds.prizePool) _flag(2, "drawingUserWinnings > prizePool");
        if (actualOwed > userWinnings) _flag(2, "payout owed to actual winners > drawingUserWinnings deducted");

        // INV-04: recompute payouts from the snapshotted tier info
        _checkPayouts(d, pre, dup);

        // INV-15: protocol fee
        uint256 feePaid = usdc.balanceOf(feeRecipient) - pre.feeBal;
        uint256 expFee;
        if (pre.ds.lpEarnings > userWinnings && pre.ds.lpEarnings - userWinnings > pre.threshold) {
            expFee = (pre.ds.lpEarnings - userWinnings - pre.threshold) * pre.protocolFee / PRECISE;
        }
        if (feePaid != expFee) _flag(15, "protocol fee paid != formula");
        if (pre.protocolFee > 0.25e18) _flag(15, "protocolFee > 25%");

        // INV-05: accumulator
        uint256 postDraw = pre.lp.lpPoolTotal + pre.ds.lpEarnings - userWinnings - feePaid;
        uint256 acc = lpManager.drawingAccumulator(d);
        uint256 expAcc = pre.lp.lpPoolTotal == 0 ? PRECISE : pre.accPrev * postDraw / pre.lp.lpPoolTotal;
        if (acc != expAcc) _flag(5, "accumulator != acc[d-1] * postDraw / lpPoolTotal");
        if (acc == 0) _flag(5, "accumulator is zero after settlement");

        uint256 newLp = postDraw + pre.lp.pendingDeposits - pre.lp.pendingWithdrawals * acc / PRECISE;
        if (lpManager.getLPDrawingState(d + 1).lpPoolTotal != newLp) _flag(5, "new lpPoolTotal != postDraw + deposits - withdrawals");

        _recordNewDrawingChecked(d + 1, newLp, pre);
    }

    function _checkPayouts(uint256 d, SettlePre memory pre, uint256[] memory dup) internal {
        GuaranteedMinimumPayoutCalculator c = GuaranteedMinimumPayoutCalculator(address(jackpot.payoutCalculator()));
        GuaranteedMinimumPayoutCalculator.DrawingTierInfo memory info = c.getDrawingTierInfo(d);
        uint256 wsum;
        for (uint256 i = 0; i < 12; i++) wsum += info.premiumTierWeights[i];
        if (wsum != PRECISE) {
            _flag(4, "snapshotted premium tier weights do not sum to 1e18 (tier info missing for drawing)");
            return;
        }
        uint256[12] memory winners;
        uint256 minAlloc;
        for (uint256 i = 0; i < 12; i++) {
            if (!info.minPayoutTiers[i] && info.premiumTierWeights[i] == 0) continue;
            uint256 m = i / 2;
            uint256 combos = Combinations.choose(5, m) * Combinations.choose(uint256(pre.ds.ballMax) - 5, 5 - m);
            if (i % 2 == 0) combos *= (uint256(pre.ds.bonusballMax) - 1);
            winners[i] = combos + dup[i];
            if (info.minPayoutTiers[i]) minAlloc += winners[i] * info.minPayout;
        }
        bool useMin = pre.ds.prizePool * info.premiumTierMinAllocation / PRECISE + minAlloc < pre.ds.prizePool;
        uint256 remaining = useMin ? pre.ds.prizePool - minAlloc : pre.ds.prizePool;
        for (uint256 i = 0; i < 12; i++) {
            if (winners[i] == 0) continue;
            uint256 prem = remaining * info.premiumTierWeights[i] / (PRECISE * winners[i]);
            uint256 exp = info.minPayoutTiers[i] && useMin ? info.minPayout + prem : prem;
            if (ghostTierPayout[d][i] != exp) _flag(4, "stored tier payout != snapshotted formula");
        }
    }

    function _recordNewDrawing(uint256 nd, uint256) internal {
        ghostInitialPrizePool[nd] = _ds(nd).prizePool;
    }

    function _recordNewDrawingChecked(uint256 nd, uint256 newLp, SettlePre memory pre) internal {
        Jackpot.DrawingState memory ns = _ds(nd);
        ghostInitialPrizePool[nd] = ns.prizePool;
        if (ns.jackpotLock) _flag(11, "new drawing opened locked");
        if (ns.lpEarnings != 0 || ns.globalTicketsBought != 0) _flag(11, "new drawing not fresh");
        if (ns.prizePool != newLp * (PRECISE - pre.reserve) / PRECISE) _flag(16, "new prizePool != newLpValue * (1 - reserveRatio)");
        if (ns.drawingTime != pre.ds.drawingTime + jackpot.drawingDurationInSeconds()) _flag(11, "drawingTime not previous + duration");

        // INV-08 / INV-16: untruncated bonusballMax, representable bit positions
        uint256 combos = Combinations.choose(pre.ballMaxNext, 5);
        uint256 minTickets = ns.prizePool * PRECISE / ((PRECISE - pre.edge) * pre.price);
        uint256 needed = (minTickets + combos - 1) / combos;
        uint256 expBonus = needed > pre.bonusMin ? needed : pre.bonusMin;
        if (uint256(ns.bonusballMax) != expBonus) {
            _flag(8, string(abi.encodePacked("bonusballMax truncated: formula=", vm.toString(expBonus), " stored=", vm.toString(ns.bonusballMax))));
        }
        if (uint256(ns.ballMax) + uint256(ns.bonusballMax) > 255 || ns.bonusballMax >= 255 || ns.bonusballMax == 0) {
            _flag(8, string(abi.encodePacked("drawing params not packable: ballMax=", vm.toString(ns.ballMax), " bonusballMax=", vm.toString(ns.bonusballMax))));
        }
        // one ticket of slack: minTickets is floored before the ceilDiv (rounding, not an edge violation)
        if ((uint256(ns.bonusballMax) * combos + 1) * (PRECISE - pre.edge) * pre.price / PRECISE < ns.prizePool && uint256(ns.bonusballMax) == expBonus) {
            _flag(16, "bonusballMax too small for LP edge target");
        }
        if (ns.referralWinShare != pre.winShare) _flag(13, "referralWinShare not snapshotted from global");
    }

    // ================================================================ attacker
    function donate(uint256 amount) external {
        amount = bound(amount, 1, 1_000_000e6);
        vm.prank(attacker);
        usdc.transfer(address(jackpot), amount);
        donated += amount;
        calls["donate"]++;
    }

    function attackerPoke(uint256 which) external {
        calls["attackerPoke"]++;
        uint256 w = which % 10;
        vm.startPrank(attacker);
        bool ok;
        if (w == 0) (ok,) = address(lpManager).call(abi.encodeWithSelector(lpManager.processDeposit.selector, cur(), attacker, 1e6));
        else if (w == 1) (ok,) = address(nft).call(abi.encodeWithSelector(nft.mintTicket.selector, attacker, 123, cur(), 1, bytes32(0)));
        else if (w == 2 && gtickets.length > 0) (ok,) = address(nft).call(abi.encodeWithSelector(nft.burnTicket.selector, gtickets[0].id));
        else if (w == 3) (ok,) = address(lpManager).call(abi.encodeWithSelector(lpManager.processDrawingSettlement.selector, cur(), 1e12, 0, 0));
        else if (w == 4) (ok,) = address(calc).call(abi.encodeWithSelector(calc.setDrawingTierInfo.selector, cur()));
        else if (w == 5) {
            uint256[][] memory nums = new uint256[][](2);
            (ok,) = address(jackpot).call(abi.encodeWithSelector(jackpot.scaledEntropyCallback.selector, bytes32(0), nums, bytes("")));
        } else if (w == 6) (ok,) = address(jackpot).call(abi.encodeWithSelector(jackpot.setReferralFee.selector, 0));
        else if (w == 7) (ok,) = address(lpManager).call(abi.encodeWithSelector(lpManager.processFinalizeWithdraw.selector, cur(), attacker));
        else if (w == 8) (ok,) = address(lpManager).call(abi.encodeWithSelector(lpManager.emergencyWithdrawLP.selector, cur(), attacker));
        else if (w == 9) (ok,) = address(lpManager).call(abi.encodeWithSelector(lpManager.initializeDrawingLP.selector, cur(), 1e18));
        vm.stopPrank();
        if (ok) _flag(20, string(abi.encodePacked("attacker called a privileged function: ", vm.toString(w))));
    }

    // ================================================================ admin (adminMode only)
    function adminSetParams(uint256 which, uint256 v) external {
        if (!adminMode) return;
        calls["admin"]++;
        uint256 d = cur();
        Jackpot.DrawingState memory before = _ds(d);
        GuaranteedMinimumPayoutCalculator.DrawingTierInfo memory tiBefore =
            GuaranteedMinimumPayoutCalculator(address(jackpot.payoutCalculator())).getDrawingTierInfo(d);
        uint256 w = which % 12;
        if (w == 0) jackpot.setTicketPrice(bound(v, 0.5e6, 3e6));
        else if (w == 1) { if (allowRefFeeChange) jackpot.setReferralFee(bound(v, 0, 0.2e18)); }
        else if (w == 2) jackpot.setReferralWinShare(bound(v, 0, 0.2e18));
        else if (w == 3) jackpot.setProtocolFee(bound(v, 0, 0.25e18));
        else if (w == 4) jackpot.setProtocolFeeThreshold(bound(v, 0, 100e6));
        else if (w == 5) try jackpot.setLpEdgeTarget(bound(v, 0.1e18, 0.5e18)) {} catch {}
        else if (w == 6) try jackpot.setReserveRatio(bound(v, 0.05e18, 0.5e18)) {} catch {}
        else if (w == 7) jackpot.setBonusballMin(uint8(bound(v, 1, 20)));
        else if (w == 8) calc.setMinimumPayout(bound(v, 0, 5e6));
        else if (w == 9) calc.setPremiumTierMinAllocation(bound(v, 0, 0.5e18));
        else if (w == 10) {
            uint256[12] memory wts = [uint256(0), 0.17e18, 0, 0.13e18, 0.12e18, 0.05e18, 0.05e18, 0.02e18, 0.02e18, 0.01e18, 0.04e18, 0.39e18];
            uint256 shift = bound(v, 0, 0.1e18);
            wts[11] -= shift;
            wts[1 + (v % 10)] += shift;
            calc.setPremiumTierWeights(wts);
        } else if (w == 11) jackpot.setDrawingDurationInSeconds(bound(v, 1 hours, 7 days));

        // INV-13: the in-flight drawing's snapshot is unchanged
        Jackpot.DrawingState memory afterS = _ds(d);
        if (keccak256(abi.encode(before)) != keccak256(abi.encode(afterS))) _flag(13, "owner parameter change modified the current drawing state");
        GuaranteedMinimumPayoutCalculator.DrawingTierInfo memory tiAfter =
            GuaranteedMinimumPayoutCalculator(address(jackpot.payoutCalculator())).getDrawingTierInfo(d);
        if (keccak256(abi.encode(tiBefore)) != keccak256(abi.encode(tiAfter))) _flag(13, "calculator config change modified the current drawing tier info");
    }

    function adminSwapCalculator() external {
        if (!adminMode || !allowCalcSwap) return;
        calls["adminSwapCalculator"]++;
        GuaranteedMinimumPayoutCalculator fresh = _deployCalc();
        jackpot.setPayoutCalculator(IPayoutCalculator(address(fresh)));
        calc = fresh;
        // INV-13: past payouts must be unchanged
        uint256 d = cur();
        for (uint256 dd = 1; dd < d; dd++) {
            for (uint256 i = 0; i < 12; i++) {
                if (fresh.getTierPayout(dd, i) != ghostTierPayout[dd][i]) {
                    _flag(13, "payout calculator swap changed payouts of settled drawings");
                    return;
                }
            }
        }
    }

    function adminEmergency(uint256 seed) external {
        if (!adminMode) return;
        if (seed % 6 != 0 || jackpot.emergencyMode()) return; // rare, one-way (documented non-recoverable)
        calls["adminEmergency"]++;
        jackpot.enableEmergencyMode();
    }

    function emergencyRefund(uint256 actorSeed) external {
        if (!jackpot.emergencyMode()) return;
        calls["emergencyRefund"]++;
        address who = _actor(actorSeed);
        uint256 d = cur();
        uint256 n;
        uint256[] memory tmp = new uint256[](5);
        uint256[] memory idxs = new uint256[](5);
        uint256 expected;
        for (uint256 j = 0; j < gtickets.length && n < 5; j++) {
            GTicket memory t = gtickets[j];
            if (t.burned || t.drawingId != d || _owner(t.id) != who) continue;
            tmp[n] = t.id;
            idxs[n] = j;
            n++;
            uint256 p = _ds(d).ticketPrice;
            expected += t.referred ? p * (PRECISE - jackpot.referralFee()) / PRECISE : p;
        }
        if (n == 0) return;
        uint256[] memory ids = new uint256[](n);
        for (uint256 j = 0; j < n; j++) ids[j] = tmp[j];
        uint256 before = usdc.balanceOf(who);
        vm.prank(who);
        try jackpot.emergencyRefundTickets(ids) {} catch (bytes memory err) {
            _flag(18, string(abi.encodePacked("emergencyRefundTickets reverted: ", _errStr(err))));
            return;
        }
        calls["emergencyRefund.ok"]++;
        if (usdc.balanceOf(who) - before != expected) _flag(19, "refund != net-of-referral price");
        for (uint256 j = 0; j < n; j++) gtickets[idxs[j]].burned = true;
        vm.prank(who);
        try jackpot.emergencyRefundTickets(ids) {
            _flag(19, "ticket refunded twice");
        } catch {}
    }

    function emergencyWithdrawLP(uint256 actorSeed) external {
        if (!jackpot.emergencyMode()) return;
        calls["emergencyWithdrawLP"]++;
        address lp = actorSeed % 4 == 3 ? attacker : lps[actorSeed % 3];
        uint256 d = cur();
        JackpotLPManager.LP memory info = lpManager.getLpInfo(lp);
        uint256 expected = info.claimableWithdrawals;
        uint256 shares = info.consolidatedShares;
        if (info.lastDeposit.amount > 0) {
            if (info.lastDeposit.drawingId < d) shares += info.lastDeposit.amount * PRECISE / lpManager.drawingAccumulator(info.lastDeposit.drawingId);
            else expected += info.lastDeposit.amount;
        }
        expected += shares * lpManager.drawingAccumulator(d - 1) / PRECISE;
        if (info.pendingWithdrawal.amountInShares > 0) {
            if (info.pendingWithdrawal.drawingId < d) {
                expected += info.pendingWithdrawal.amountInShares * lpManager.drawingAccumulator(info.pendingWithdrawal.drawingId) / PRECISE;
            } else {
                expected += info.pendingWithdrawal.amountInShares * lpManager.drawingAccumulator(d - 1) / PRECISE;
            }
        }
        uint256 before = usdc.balanceOf(lp);
        vm.prank(lp);
        try jackpot.emergencyWithdrawLP() {} catch (bytes memory err) {
            _flag(18, string(abi.encodePacked("emergencyWithdrawLP reverted: ", _errStr(err))));
            return;
        }
        calls["emergencyWithdrawLP.ok"]++;
        if (usdc.balanceOf(lp) - before != expected) _flag(19, "emergency LP payout != shares*acc[cur-1] + deposits + withdrawals");
    }

    // ================================================================ views for invariants
    /// Every USDC amount the Jackpot owes (INV-01 / INV-19).
    function obligations() public view returns (uint256 total, uint256 lpPart, uint256 winPart, uint256 refPart, uint256 ticketPart) {
        uint256 d = cur();
        IJackpotLPManager.LPDrawingState memory s = lpManager.getLPDrawingState(d);
        lpPart = s.lpPoolTotal + s.pendingDeposits;
        address[] memory all = new address[](4);
        for (uint256 i = 0; i < 3; i++) all[i] = lps[i];
        all[3] = attacker;
        for (uint256 i = 0; i < all.length; i++) {
            JackpotLPManager.LP memory info = lpManager.getLpInfo(all[i]);
            lpPart += info.claimableWithdrawals;
            if (info.pendingWithdrawal.amountInShares > 0 && info.pendingWithdrawal.drawingId < d) {
                lpPart += info.pendingWithdrawal.amountInShares * lpManager.drawingAccumulator(info.pendingWithdrawal.drawingId) / PRECISE;
            }
        }
        bool emergency = jackpot.emergencyMode();
        if (!emergency) ticketPart = _ds(d).lpEarnings;
        for (uint256 j = 0; j < gtickets.length; j++) {
            GTicket memory t = gtickets[j];
            if (t.burned) continue;
            if (t.drawingId < d) {
                winPart += ghostTierPayout[t.drawingId][ghostTier(j)];
            } else if (emergency && t.drawingId == d) {
                uint256 p = _ds(d).ticketPrice;
                ticketPart += t.referred ? p * (PRECISE - jackpot.referralFee()) / PRECISE : p;
            }
        }
        for (uint256 i = 0; i < referrers.length; i++) refPart += jackpot.referralFees(referrers[i]);
        total = lpPart + winPart + refPart + ticketPart;
    }

    function _min(uint256 a, uint256 b) internal pure returns (uint256) {
        return a < b ? a : b;
    }

    function _errStr(bytes memory err) internal pure returns (string memory) {
        if (err.length >= 4) {
            bytes4 sel;
            assembly ("memory-safe") { sel := mload(add(err, 32)) }
            if (sel == 0x4e487b71 && err.length >= 36) {
                uint256 code;
                assembly ("memory-safe") { code := mload(add(err, 36)) }
                return string(abi.encodePacked("panic 0x", _hex(code)));
            }
            return string(abi.encodePacked("selector 0x", _hex(uint256(uint32(sel)))));
        }
        return "empty revert";
    }

    function _hex(uint256 v) internal pure returns (string memory) {
        bytes memory h = "0123456789abcdef";
        bytes memory out = new bytes(8);
        for (uint256 i = 0; i < 8; i++) out[7 - i] = h[(v >> (4 * i)) & 0xf];
        return string(out);
    }
}
