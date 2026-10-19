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
abstract contract DOSH3Base is Test {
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

/// DOS-H3: lpPoolCap is sized so a full pool gives bonusballMax = 255 - normalBallMax (225).
/// One profitable drawing pushes LP value above the cap, the next drawing gets bonusballMax 226,
/// and a winning bonusball > 225 overflows uint8 in TicketComboTracker (1 << (bonusball + normalMax)),
/// so settlement reverts for that random number on every retry.
contract DOSH3Test is DOSH3Base {
    uint256 constant AMPLE_GAS = 300_000_000; // far above the ~60M the callback needs: failures are reverts, not OOG

    /// Ordinary flow: LPs fill the pool to lpPoolCap, 20 tickets sell, drawing 1 settles with LP profit.
    function _reachWindow() internal returns (uint8 bb2) {
        _deploySystem();
        uint256 cap = lpm.lpPoolCap();
        emit log_named_uint("lpPoolCap", cap);
        vm.prank(lp); jp.lpDeposit(cap);
        jp.initializeJackpot(block.timestamp + 100);
        uint8 bb1 = jp.getDrawingState(1).bonusballMax;
        emit log_named_uint("bonusballMax drawing 1", bb1);
        assertEq(uint256(bb1), 255 - 30, "full pool -> 255 - normalBallMax");
        _buy(20, 20);
        _runJackpot();
        (bool ok,) = _deliver(1, keccak256("r"), AMPLE_GAS);
        assertTrue(ok, "drawing 1 settles");
        bb2 = jp.getDrawingState(2).bonusballMax;
        emit log_named_uint("bonusballMax drawing 2", bb2);
        assertGt(uint256(bb2) + 30, 255, "window reached: bonusballMax > 255 - normalBallMax");
    }

    function _findRandom(uint8 bb, bool wantOverflow) internal pure returns (bytes32 r, uint256 ball) {
        for (uint i = 0; i < 5000; i++) {
            r = keccak256(abi.encode("rnd", i));
            ball = FisherYatesRejection.draw(1, bb, 1, uint256(r))[0];
            if ((ball > 255 - 30) == wantOverflow) return (r, ball);
        }
        revert("not found");
    }

    function test_control_winningBonusballInRange_settles() public {
        uint8 bb = _reachWindow();
        _runJackpot();
        (bytes32 good, uint256 ball) = _findRandom(bb, false);
        emit log_named_uint("winning bonusball (control)", ball);
        (bool ok,) = _deliver(2, good, AMPLE_GAS);
        assertTrue(ok);
        assertEq(jp.currentDrawingId(), 3);
    }

    function test_winningBonusballInWindow_bricksSettlement() public {
        uint8 bb = _reachWindow();

        // bonusballs in (225, bb] cannot even be sold
        IJackpot.Ticket[] memory t = new IJackpot.Ticket[](1);
        uint8[] memory n = new uint8[](5); n[0]=1;n[1]=2;n[2]=3;n[3]=4;n[4]=5;
        t[0] = IJackpot.Ticket(n, bb);
        vm.prank(player);
        vm.expectRevert(stdError.arithmeticError);
        jp.buyTickets(t, player, new address[](0), new uint256[](0), bytes32(0));

        _runJackpot();
        (bytes32 bad, uint256 ball) = _findRandom(bb, true);
        emit log_named_uint("winning bonusball", ball);

        // Root cause: Jackpot's settlement panics with uint8 overflow (0x11) for this draw.
        uint256[][] memory nums = new uint256[][](2);
        nums[0] = FisherYatesRejection.draw(1, 30, 5, uint256(bad));
        nums[1] = new uint256[](1); nums[1][0] = ball;
        uint256 snap = vm.snapshotState();
        vm.prank(address(sep));
        vm.expectRevert(stdError.arithmeticError);
        jp.scaledEntropyCallback{gas: AMPLE_GAS}(bytes32(0), nums, "");
        vm.revertToState(snap);

        // Pyth delivery and every retry of the same random number fail identically.
        for (uint k = 0; k < 3; k++) {
            (bool ok, bytes memory ret) = _deliver(2, bad, AMPLE_GAS);
            assertFalse(ok, "settlement reverts");
            assertEq(bytes4(ret), ScaledEntropyProvider.CallbackFailed.selector);
        }

        // Stuck lock: drawing 2 never settles, core flows blocked.
        assertEq(jp.currentDrawingId(), 2);
        assertTrue(jp.getDrawingState(2).jackpotLock);
        vm.expectRevert(JackpotErrors.JackpotLocked.selector);
        jp.runJackpot{value: 1 ether}();
        vm.prank(lp);
        vm.expectRevert(JackpotErrors.JackpotLocked.selector);
        jp.lpDeposit(1e6);
    }
}
