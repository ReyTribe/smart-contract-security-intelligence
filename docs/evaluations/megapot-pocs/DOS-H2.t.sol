// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Test.sol";
import {Jackpot} from "../../contracts/Jackpot.sol";
import {JackpotLPManager} from "../../contracts/JackpotLPManager.sol";
import {JackpotTicketNFT} from "../../contracts/JackpotTicketNFT.sol";
import {GuaranteedMinimumPayoutCalculator} from "../../contracts/GuaranteedMinimumPayoutCalculator.sol";
import {ScaledEntropyProvider} from "../../contracts/ScaledEntropyProvider.sol";
import {EntropyMock} from "../../contracts/mocks/EntropyMock.sol";
import {USDCMock} from "../../contracts/mocks/USDCMock.sol";
import {IJackpot} from "../../contracts/interfaces/IJackpot.sol";
import {IJackpotLPManager} from "../../contracts/interfaces/IJackpotLPManager.sol";
import {IJackpotTicketNFT} from "../../contracts/interfaces/IJackpotTicketNFT.sol";
import {IScaledEntropyProvider} from "../../contracts/interfaces/IScaledEntropyProvider.sol";
import {IPayoutCalculator} from "../../contracts/interfaces/IPayoutCalculator.sol";
import {FisherYatesRejection} from "../../contracts/lib/FisherYatesWithRejection.sol";
import {JackpotErrors} from "../../contracts/lib/JackpotErrors.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// Shared setup: deployment parameters copied from scripts/verify-contracts.js
/// (Jackpot constructor incl. entropyBaseGasLimit = 1,000,000; payout calculator tiers/weights;
/// premiumTierMinAllocation 0.2 from utils/test/jackpotFixture.ts). entropyVariableGasLimit is the
/// constructor-hardcoded 250,000 (Jackpot.sol:323).
/// Pyth Entropy v2 is modelled by EntropyMock + calling the consumer's _entropyCallback
/// from the Entropy address with an explicit gas cap, which is what Entropy v2 does
/// (excessivelySafeCall with gasLimit10k * 10_000).
abstract contract DOSH2Base is Test {
    Jackpot jp; JackpotLPManager lpm; JackpotTicketNFT nft; GuaranteedMinimumPayoutCalculator calc;
    ScaledEntropyProvider sep; EntropyMock em; USDCMock usdc;
    address constant PROVIDER = address(0xBEEF);
    address lp = makeAddr("lp");
    address player = makeAddr("player");

    function _deploySystem() internal {
        usdc = new USDCMock(1e30, "USDC", "USDC");
        em = new EntropyMock(1);
        sep = new ScaledEntropyProvider(address(em), PROVIDER);
        jp = new Jackpot(86400, 30, 5, 3e17, 2e17, 65e15, 5e16, 1e16, 1e6, 1e6, 5, 1_000_000);
        lpm = new JackpotLPManager(IJackpot(address(jp)));
        nft = new JackpotTicketNFT(IJackpot(address(jp)));
        bool[12] memory tiers = [false,true,false,true,true,true,true,true,true,true,true,true];
        uint256[12] memory w = [uint256(0),17e16,0,13e16,12e16,5e16,5e16,2e16,2e16,1e16,4e16,39e16];
        calc = new GuaranteedMinimumPayoutCalculator(IJackpot(address(jp)), 1e6, 2e17, tiers, w);
        jp.initialize(IERC20(address(usdc)), IJackpotLPManager(address(lpm)), IJackpotTicketNFT(address(nft)), IScaledEntropyProvider(address(sep)), IPayoutCalculator(address(calc)));
        jp.initializeLPDeposits(1e15); // governance cap above the math cap
        usdc.transfer(lp, 1e20);
        usdc.transfer(player, 1e20);
        vm.prank(lp); usdc.approve(address(jp), type(uint256).max);
        vm.prank(player); usdc.approve(address(jp), type(uint256).max);
        vm.deal(address(this), 1000 ether);
    }

    function _deploy(uint256 lpAmount) internal {
        _deploySystem();
        vm.prank(lp); jp.lpDeposit(lpAmount);
        jp.initializeJackpot(block.timestamp + 100);
    }

    function makeTickets(uint256 nTickets, uint8 bbm) public pure returns (IJackpot.Ticket[] memory t) {
        t = new IJackpot.Ticket[](nTickets);
        for (uint i = 0; i < nTickets; i++) {
            uint8[] memory n = new uint8[](5);
            for (uint j = 0; j < 5; j++) n[j] = uint8(1 + (i + j * 6) % 30);
            t[i] = IJackpot.Ticket(n, uint8(1 + i % bbm));
        }
    }

    function _buy(uint256 nTickets, uint8 bbm) internal {
        IJackpot.Ticket[] memory t = this.makeTickets(nTickets, bbm);
        vm.prank(player);
        jp.buyTickets(t, player, new address[](0), new uint256[](0), bytes32(0));
    }

    function _runJackpot() internal {
        vm.warp(jp.getDrawingState(jp.currentDrawingId()).drawingTime + 1);
        jp.runJackpot{value: jp.getEntropyCallbackFee()}();
    }

    function _requestedLimit(uint8 bb) internal view returns (uint256) {
        return uint256(jp.entropyBaseGasLimit()) + uint256(jp.entropyVariableGasLimit()) * bb;
    }

    /// Pyth Entropy v2 stores gasLimit10k = ceil(limit / 10_000) and forwards gasLimit10k * 10_000.
    function _pythForwardedGas(uint256 lim) internal pure returns (uint256) {
        return ((lim + 9_999) / 10_000) * 10_000;
    }

    function _coolAll() internal {
        vm.cool(address(jp)); vm.cool(address(sep)); vm.cool(address(lpm)); vm.cool(address(usdc));
        vm.cool(address(nft)); vm.cool(address(calc)); vm.cool(address(em));
    }

    /// Deliver the callback exactly like Entropy v2: msg.sender = Entropy, explicit gas cap.
    function _deliver(uint64 seq, bytes32 rnd, uint256 gasCap) internal returns (bool ok, bytes memory ret) {
        vm.prank(address(em));
        (ok, ret) = address(sep).call{gas: gasCap}(
            abi.encodeWithSignature("_entropyCallback(uint64,address,bytes32)", seq, PROVIDER, rnd));
    }

    /// Smallest forwarded gas for which the real callback path succeeds (state rolled back each try).
    function _minGas(uint64 seq, bytes32 rnd) internal returns (uint256 lo) {
        uint256 hi = 400_000_000; lo = 0;
        while (hi - lo > 10_000) {
            uint256 mid = (lo + hi) / 2;
            uint256 snap = vm.snapshotState();
            _coolAll();
            (bool ok,) = _deliver(seq, rnd, mid);
            vm.revertToState(snap);
            if (ok) hi = mid; else lo = mid;
        }
        lo = hi;
    }

    /// gasleft() around the real callback (cold accounts), unlimited gas. Rolled back.
    function _measure(uint64 seq, bytes32 rnd) internal returns (uint256 used) {
        uint256 snap = vm.snapshotState();
        _coolAll();
        uint256 g = gasleft();
        (bool ok,) = _deliver(seq, rnd, 500_000_000);
        used = g - gasleft();
        require(ok, "measure: callback failed");
        vm.revertToState(snap);
    }

    receive() external payable {}
}

/// DOS-H2: settlement gas is O(bonusballMax) (~270k per bonusball, cold), and bonusballMax grows
/// with LP value up to 225. At a reachable pool size the callback needs more gas than one Base
/// transaction may carry, so neither Pyth's keeper nor a manual retry can ever settle the drawing.
///
/// Per-transaction cap used (as cited by the skeptic, verdicts/batch-D.json DOS-H2):
///  - Base docs (base/docs PR #704): Base mainnet enforces a 25,000,000 gas per-transaction
///    maximum since 2025-09-17 (mempool rejects larger txs);
///  - EIP-7825 (Fusaka / Base "Azul"): protocol-level 2^24 = 16,777,216 per-transaction cap.
/// Both caps also have to cover Pyth's own revealWithCallback overhead, so comparing the
/// callback's own need against the full cap is conservative.
contract DOSH2Test is DOSH2Base {
    bytes32 constant RND = keccak256("pyth-random");
    uint256 constant BASE_TX_GAS_CAP = 25_000_000;
    uint256 constant EIP7825_TX_GAS_CAP = 16_777_216;

    function _setupDrawing(uint256 lpAmount) internal returns (uint8 bb) {
        _deploy(lpAmount);
        bb = jp.getDrawingState(1).bonusballMax;
        _buy(50, bb);
        _runJackpot();
    }

    function test_gasVsBonusballMax_table() public {
        uint256[3] memory pools = [uint256(5_000_000e6), 7_500_000e6, 12_000_000e6];
        for (uint i = 0; i < pools.length; i++) {
            uint256 snap = vm.snapshotState();
            uint8 bb = _setupDrawing(pools[i]);
            uint256 need = _minGas(1, RND);
            emit log_named_uint("pool USDC", pools[i] / 1e6);
            emit log_named_uint("  bonusballMax", bb);
            emit log_named_uint("  min callback gas", need);
            emit log_named_uint("  requested limit", _requestedLimit(bb));
            vm.revertToState(snap);
        }
    }

    /// Pool just under lpPoolCap: bonusballMax 225, measured with gasleft() around the real callback.
    function test_fullPool_bb225_gas() public {
        emit log_named_uint("bonusballMax", _setupDrawing(27_900_000e6));
        uint256 used = _measure(1, RND);
        emit log_named_uint("callback gas (gasleft delta, cold)", used);
        assertGt(used, 2 * BASE_TX_GAS_CAP);
    }

    /// Control: a $5M pool settles with gas that fits in one Base transaction.
    function test_control_5M_fitsInOneTx() public {
        uint8 bb = _setupDrawing(5_000_000e6);
        _coolAll();
        (bool ok,) = _deliver(1, RND, BASE_TX_GAS_CAP);
        assertTrue(ok);
        assertEq(jp.currentDrawingId(), 2);
        emit log_named_uint("bonusballMax", bb);
    }

    /// $7.5M pool: needs more than the EIP-7825 2^24 cap.
    function test_7_5M_exceedsEIP7825Cap() public {
        uint8 bb = _setupDrawing(7_500_000e6);
        uint256 need = _minGas(1, RND);
        emit log_named_uint("bonusballMax", bb);
        emit log_named_uint("min callback gas", need);
        assertGt(need, EIP7825_TX_GAS_CAP);
        _coolAll();
        (bool ok,) = _deliver(1, RND, EIP7825_TX_GAS_CAP);
        assertFalse(ok);
        assertTrue(jp.getDrawingState(1).jackpotLock);
    }

    /// $12M pool (bb ~ 97, well below lpPoolCap of ~$28.06M): callback needs > 25M gas, so no
    /// transaction on Base can settle the drawing; owner unlock + re-run does not change the need.
    function test_12M_exceedsBaseTxCap_drawingStuck() public {
        uint8 bb = _setupDrawing(12_000_000e6);
        assertLt(12_000_000e6, lpm.lpPoolCap(), "reachable: below LP pool cap");
        uint256 need = _minGas(1, RND);
        emit log_named_uint("lpPoolCap USDC", lpm.lpPoolCap() / 1e6);
        emit log_named_uint("bonusballMax", bb);
        emit log_named_uint("min callback gas", need);
        emit log_named_uint("requested limit", _requestedLimit(bb));
        assertGt(need, BASE_TX_GAS_CAP, "settlement needs more gas than one Base tx may carry");

        // Keeper delivery and any manual retry are bounded by the per-tx cap: all fail.
        for (uint k = 0; k < 2; k++) {
            _coolAll();
            (bool ok,) = _deliver(1, RND, BASE_TX_GAS_CAP);
            assertFalse(ok, "retry within tx cap fails");
        }
        assertTrue(jp.getDrawingState(1).jackpotLock);
        vm.expectRevert(JackpotErrors.JackpotLocked.selector);
        jp.runJackpot{value: 1 ether}();

        // Owner recovery attempt: unlock and re-run. bonusballMax and tracker are fixed for the drawing,
        // so the new request needs the same gas and also fails within the cap.
        jp.unlockJackpot();
        jp.runJackpot{value: jp.getEntropyCallbackFee()}();
        assertEq(jp.getDrawingState(1).bonusballMax, bb);
        uint256 need2 = _minGas(2, RND);
        assertGt(need2, BASE_TX_GAS_CAP);
        _coolAll();
        (bool ok2,) = _deliver(2, RND, BASE_TX_GAS_CAP);
        assertFalse(ok2);
        assertEq(jp.currentDrawingId(), 1);
        assertTrue(jp.getDrawingState(1).jackpotLock);

        // Only an over-cap "transaction" settles it (not possible on Base); shows the cost is the only blocker.
        (bool ok3,) = _deliver(2, RND, need2 + 50_000);
        assertTrue(ok3);
    }
}
