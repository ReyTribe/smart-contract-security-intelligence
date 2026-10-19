// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import { Test } from "forge-std/Test.sol";
import { StdInvariant } from "forge-std/StdInvariant.sol";
import { JackpotHandler } from "./JackpotHandler.sol";
import { JackpotLPManager } from "../../../contracts/JackpotLPManager.sol";
import { Jackpot } from "../../../contracts/Jackpot.sol";
import { IJackpotLPManager } from "../../../contracts/interfaces/IJackpotLPManager.sol";

abstract contract JackpotInvariantBase is StdInvariant, Test {
    JackpotHandler internal h;
    uint256 constant PRECISE = 1e18;

    function _deploy(bool adminMode, bool calcSwap) internal {
        h = new JackpotHandler(adminMode, calcSwap);
        targetContract(address(h));
        bytes4[] memory sels = new bytes4[](calcSwap ? 17 : 16);
        sels[0] = h.buyTickets.selector;
        sels[1] = h.buyTickets.selector; // weight purchases
        sels[2] = h.transferTicket.selector;
        sels[3] = h.claimWinnings.selector;
        sels[4] = h.claimReferralFees.selector;
        sels[5] = h.lpDeposit.selector;
        sels[6] = h.initiateWithdraw.selector;
        sels[7] = h.finalizeWithdraw.selector;
        sels[8] = h.runJackpot.selector;
        sels[9] = h.settle.selector;
        sels[10] = h.runAndSettle.selector;
        sels[11] = h.donate.selector;
        sels[12] = h.attackerPoke.selector;
        if (adminMode) {
            sels[13] = h.adminSetParams.selector;
            sels[14] = h.adminEmergency.selector;
            sels[15] = h.emergencyRefund.selector;
        } else {
            sels[13] = h.runAndSettle.selector;
            sels[14] = h.claimWinnings.selector;
            sels[15] = h.buyTickets.selector;
        }
        if (calcSwap) sels[16] = h.adminSwapCalculator.selector;
        if (adminMode) {
            // emergencyWithdrawLP replaces a duplicate buy slot
            sels[1] = h.emergencyWithdrawLP.selector;
        }
        targetSelector(FuzzSelector({ addr: address(h), selectors: sels }));
    }

    function _noViolation(uint256 inv) internal view {
        uint256 v = h.violations(inv);
        assertEq(v, 0, string(abi.encodePacked("INV-", vm.toString(inv), ": ", h.violationMsg(inv))));
    }

    // INV-01 / INV-19 solvency
    function invariant_INV01_solvency() public {
        (uint256 total, uint256 lpPart, uint256 winPart, uint256 refPart, uint256 ticketPart) = h.obligations();
        uint256 bal = h.usdc().balanceOf(address(h.jackpot())) - h.donated();
        if (bal < total) {
            emit log_named_uint("balance", bal);
            emit log_named_uint("lpPart", lpPart);
            emit log_named_uint("winPart", winPart);
            emit log_named_uint("refPart", refPart);
            emit log_named_uint("ticketPart", ticketPart);
        }
        assertGe(bal, total, "INV-01: Jackpot USDC balance (excl. donations) < obligations");
    }

    function invariant_INV02_winnings_le_prizepool() public view { _noViolation(2); }
    function invariant_INV03_exact_winner_count() public view { _noViolation(3); }
    function invariant_INV04_payout_config() public view { _noViolation(4); }

    function invariant_INV05_accumulator() public view {
        _noViolation(5);
        uint256 last = h.lastSettled();
        JackpotLPManager lp = h.lpManager();
        for (uint256 d = 0; d <= last; d++) {
            assertGt(lp.drawingAccumulator(d), 0, "INV-05: zero accumulator for a settled drawing");
        }
    }

    // INV-06: aggregate vs per-LP consistency
    function invariant_INV06_lp_aggregate() public view {
        _noViolation(6);
        JackpotLPManager lp = h.lpManager();
        uint256 d = h.cur();
        IJackpotLPManager.LPDrawingState memory s = lp.getLPDrawingState(d);
        uint256 sumDep;
        uint256 sumPw;
        uint256 sumValue;
        uint256 accPrev = lp.drawingAccumulator(d - 1);
        for (uint256 i = 0; i < 4; i++) {
            address a = i < 3 ? h.lps(i) : h.attacker();
            JackpotLPManager.LP memory info = lp.getLpInfo(a);
            if (info.lastDeposit.drawingId == d) sumDep += info.lastDeposit.amount;
            uint256 shares = info.consolidatedShares;
            if (info.lastDeposit.amount > 0 && info.lastDeposit.drawingId < d) {
                shares += info.lastDeposit.amount * PRECISE / lp.drawingAccumulator(info.lastDeposit.drawingId);
            }
            if (info.pendingWithdrawal.drawingId == d) {
                sumPw += info.pendingWithdrawal.amountInShares;
                shares += info.pendingWithdrawal.amountInShares;
            }
            sumValue += shares * accPrev / PRECISE;
        }
        assertEq(s.pendingDeposits, sumDep, "INV-06: pendingDeposits != sum of current-drawing LP deposits");
        assertEq(s.pendingWithdrawals, sumPw, "INV-06: pendingWithdrawals != sum of current-drawing LP withdrawal shares");
        assertGe(s.lpPoolTotal + 10, sumValue, "INV-06: lpPoolTotal < value of LP shares");
    }

    function invariant_INV07_lp_timing() public view { _noViolation(7); }

    function invariant_INV08_params_representable() public view {
        _noViolation(8);
        Jackpot.DrawingState memory ds = h.jackpot().getDrawingState(h.cur());
        assertGe(ds.ballMax, 10, "INV-08: ballMax < 10");
        assertLe(ds.ballMax, 128, "INV-08: ballMax > 128");
        assertGe(ds.bonusballMax, 1, "INV-08: bonusballMax == 0");
        assertLe(uint256(ds.ballMax) + ds.bonusballMax, 255, "INV-08: ballMax + bonusballMax > 255");
    }

    function invariant_INV09_claim_once() public view { _noViolation(9); }
    function invariant_INV10_ticket_encoding() public view { _noViolation(10); }
    function invariant_INV11_state_machine() public view { _noViolation(11); }
    function invariant_INV13_inflight_isolation() public view { _noViolation(13); }
    function invariant_INV14_referrals() public view { _noViolation(14); }
    function invariant_INV15_protocol_fee() public view { _noViolation(15); }
    function invariant_INV16_lp_edge() public view {
        _noViolation(16);
        uint256 d = h.cur();
        Jackpot.DrawingState memory ds = h.jackpot().getDrawingState(d);
        assertEq(ds.prizePool, h.ghostInitialPrizePool(d) + h.ghostDupCount(d) * (ds.ticketPrice - ds.edgePerTicket),
            "INV-16: prizePool != initial + dups * (price - edge)");
    }
    function invariant_INV18_liveness() public view { _noViolation(18); }
    function invariant_INV19_emergency() public view { _noViolation(19); }
    function invariant_INV20_access() public view { _noViolation(20); }

    function invariant_zz_callSummary() public {
        string[12] memory k = ["buyTickets.ok", "settle.ok", "claimWinnings.ok", "lpDeposit.ok", "initiateWithdraw.ok",
            "finalizeWithdraw.ok", "runJackpot.ok", "emergencyRefund.ok", "emergencyWithdrawLP.ok", "admin", "adminSwapCalculator", "transferTicket"];
        for (uint256 i = 0; i < k.length; i++) emit log_named_uint(k[i], h.calls(k[i]));
        emit log_named_uint("currentDrawingId", h.cur());
        emit log_named_uint("tickets", h.ticketCount());
        uint256 winners;
        for (uint256 i = 0; i < h.ticketCount(); i++) {
            JackpotHandler.GTicket memory t = h.ticketAt(i);
            if (t.drawingId < h.cur() && h.tierPayoutGhost(t.drawingId, h.ghostTier(i)) > 0) winners++;
        }
        emit log_named_uint("paying tickets in settled drawings", winners);
    }
}

contract JackpotCoreInvariants is JackpotInvariantBase {
    function setUp() public {
        _deploy(false, false);
        h.setFillCap(false);
    }
}

/// Same as core, but LPs may fill the pool up to lpPoolCap (exercises INV-08).
contract JackpotCapInvariants is JackpotInvariantBase {
    function setUp() public {
        _deploy(false, false);
    }
}

contract JackpotAdminInvariants is JackpotInvariantBase {
    function setUp() public {
        _deploy(true, false);
        h.setFillCap(false);
    }
}

/// Admin mode without referralFee changes (FZ-H2 isolated) to look for other solvency breaks.
contract JackpotAdminNoRefFeeInvariants is JackpotInvariantBase {
    function setUp() public {
        _deploy(true, false);
        h.setFillCap(false);
        h.setAllowRefFeeChange(false);
    }
}

contract JackpotCalcSwapInvariants is JackpotInvariantBase {
    function setUp() public {
        _deploy(true, true);
        h.setFillCap(false);
    }
}
