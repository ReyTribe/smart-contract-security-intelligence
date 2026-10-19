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
abstract contract DOSH1Base is Test {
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

/// DOS-H1: requested Pyth callback gas (base 1M + 250k * bonusballMax) is below what the
/// settlement callback actually needs once the pool is a few $M, so Pyth's delivery fails.
contract DOSH1Test is DOSH1Base {
    bytes32 constant RND = keccak256("pyth-random");

    function _setupDrawing(uint256 lpAmount) internal returns (uint8 bb, uint256 forwarded) {
        _deploy(lpAmount);
        bb = jp.getDrawingState(1).bonusballMax;
        _buy(50, bb);
        _runJackpot();
        forwarded = _pythForwardedGas(_requestedLimit(bb));
    }

    function test_table() public {
        uint256[4] memory pools = [uint256(100_000e6), 1_000_000e6, 2_500_000e6, 5_000_000e6];
        for (uint i = 0; i < pools.length; i++) {
            uint256 snap = vm.snapshotState();
            (uint8 bb, uint256 fwd) = _setupDrawing(pools[i]);
            uint256 need = _minGas(1, RND);
            uint256 used = _measure(1, RND);
            emit log_named_uint("pool USDC", pools[i] / 1e6);
            emit log_named_uint("  bonusballMax", bb);
            emit log_named_uint("  pyth forwarded gas", fwd);
            emit log_named_uint("  min gas needed", need);
            emit log_named_uint("  gasleft delta (unlimited)", used);
            vm.revertToState(snap);
        }
    }

    /// Control: the same $5M drawing settles within the requested gas when the gas config is the one
    /// the project's own test fixture uses (base 10M, variable 500k, utils/test/jackpotFixture.ts),
    /// so the failure below is caused by the deployment gas config, not by the delivery model.
    function test_control_fixtureGasConfig_settlesWithinRequestedGas() public {
        _deploySystem();
        jp.setEntropyBaseGasLimit(10_000_000);
        jp.setEntropyVariableGasLimit(500_000);
        vm.prank(lp); jp.lpDeposit(5_000_000e6);
        jp.initializeJackpot(block.timestamp + 100);
        uint8 bb = jp.getDrawingState(1).bonusballMax;
        _buy(50, bb);
        _runJackpot();
        uint256 fwd = _pythForwardedGas(_requestedLimit(bb));
        emit log_named_uint("bonusballMax", bb);
        emit log_named_uint("forwarded gas", fwd);
        _coolAll();
        (bool ok,) = _deliver(1, RND, fwd);
        assertTrue(ok, "callback should succeed within requested gas");
        assertEq(jp.currentDrawingId(), 2);
        assertFalse(jp.getDrawingState(2).jackpotLock);
    }

    /// Attack/impact: pool of $5M (ordinary LP deposits). Pyth forwards the requested gas,
    /// the callback runs out of gas, the drawing stays locked until a manual high-gas retry.
    function test_5MPool_pythDeliveryFails_drawingLocked() public {
        (uint8 bb, uint256 fwd) = _setupDrawing(5_000_000e6);
        uint256 need = _minGas(1, RND);
        emit log_named_uint("bonusballMax", bb);
        emit log_named_uint("requested gas limit", _requestedLimit(bb));
        emit log_named_uint("pyth forwarded gas (rounded up to 10k)", fwd);
        emit log_named_uint("min gas the callback needs", need);
        assertGt(need, fwd, "callback needs more gas than requested");

        _coolAll();
        (bool ok, bytes memory ret) = _deliver(1, RND, fwd);
        assertFalse(ok, "Pyth delivery with requested gas fails");
        // revert carries ScaledEntropyProvider.CallbackFailed(selector): Pyth v2 records CALLBACK_FAILED
        // and publishes the random number (not modelled by the mock).
        assertEq(bytes4(ret), ScaledEntropyProvider.CallbackFailed.selector);

        // Impact: drawing locked, nothing settles, core flows blocked.
        assertEq(jp.currentDrawingId(), 1);
        assertTrue(jp.getDrawingState(1).jackpotLock);
        vm.expectRevert(JackpotErrors.JackpotLocked.selector);
        jp.runJackpot{value: 1 ether}();
        vm.prank(lp);
        vm.expectRevert(JackpotErrors.JackpotLocked.selector);
        jp.lpDeposit(1e6);
        IJackpot.Ticket[] memory t = new IJackpot.Ticket[](1);
        uint8[] memory n = new uint8[](5); n[0]=1;n[1]=2;n[2]=3;n[3]=4;n[4]=5;
        t[0] = IJackpot.Ticket(n, 1);
        vm.prank(player);
        vm.expectRevert();
        jp.buyTickets(t, player, new address[](0), new uint256[](0), bytes32(0));

        // Owner raising the variable gas limit does not help the in-flight request (gas fixed at request time).
        jp.setEntropyVariableGasLimit(400_000);
        _coolAll();
        (ok,) = _deliver(1, RND, fwd);
        assertFalse(ok, "in-flight request keeps its low gas limit");

        // Recovery is only a manual retry with more gas than requested (anyone, after the number is public).
        (ok,) = _deliver(1, RND, need + 50_000);
        assertTrue(ok, "manual high-gas retry settles");
        assertEq(jp.currentDrawingId(), 2);
    }
}
