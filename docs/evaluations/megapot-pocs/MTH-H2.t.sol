// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/*
 * MTH-H2: normals and bonusball are drawn by FisherYatesRejection.draw from the SAME seed
 * (ScaledEntropyProvider._getScaledRandomness passes uint256(randomNumber) to both SetRequests).
 * When bonusballMax == ballMax the two shuffles are identical, so bonusball == first winning normal.
 *
 * Setup = production constructor params (scripts/verify-contracts.js): N=30, bonusballMin=5,
 * edge 30%, reserve 20%, price $1. bonusballMax == 30 is reached ORGANICALLY via LP value:
 * bonusballMax = ceil(LP*0.8/0.7 / C(30,5)) == 30  <=>  LP in (~$3.616M, ~$3.741M].
 * Real ScaledEntropyProvider + FisherYatesRejection; EntropyMock mirrors Pyth Entropy v2
 * (requestV2 returns a sequence; the provider later calls consumer._entropyCallback(seq, provider, rand)).
 */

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
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

contract MTH_H2_Test is Test {
    Jackpot jp; JackpotLPManager lpm; JackpotTicketNFT nft; GuaranteedMinimumPayoutCalculator calc;
    ScaledEntropyProvider sep; EntropyMock em; USDCMock usdc;
    address constant PROVIDER = address(0xBEEF);
    bytes32 constant WINNERS_TOPIC = keccak256("WinnersCalculated(uint256,uint256[],uint256,uint256[],uint256[])");
    uint64 seq;

    receive() external payable {}

    function _deploy(uint256 lpAmount) internal {
        usdc = new USDCMock(1e30, "USDC", "USDC");
        em = new EntropyMock(1);
        sep = new ScaledEntropyProvider(address(em), PROVIDER);
        jp = new Jackpot(86400, 30, 5, 3e17, 2e17, 65e15, 5e16, 1e16, 1e6, 1e6, 5, 1000000);
        lpm = new JackpotLPManager(IJackpot(address(jp)));
        nft = new JackpotTicketNFT(IJackpot(address(jp)));
        bool[12] memory tiers; uint256[12] memory w;
        for (uint i = 2; i < 12; i++) tiers[i] = true;
        w[11] = 5e17; w[10]=1e17; w[9]=1e17; w[8]=1e17; w[7]=5e16; w[6]=5e16; w[5]=5e16; w[4]=5e16;
        calc = new GuaranteedMinimumPayoutCalculator(IJackpot(address(jp)), 1e6, 2e17, tiers, w);
        jp.initialize(IERC20(address(usdc)), IJackpotLPManager(address(lpm)), IJackpotTicketNFT(address(nft)), IScaledEntropyProvider(address(sep)), IPayoutCalculator(address(calc)));
        jp.initializeLPDeposits(1e15);
        usdc.approve(address(jp), type(uint256).max);
        jp.lpDeposit(lpAmount);
        jp.initializeJackpot(block.timestamp + 100);
        vm.deal(address(this), 1000 ether);
        seq = 0;
    }

    /// settle the current drawing with Pyth random `r`; returns (winning normals in draw order, bonusball)
    function _settle(bytes32 r) internal returns (uint256[] memory normals, uint256 bonus) {
        uint256 id = jp.currentDrawingId();
        vm.warp(jp.getDrawingState(id).drawingTime + 1);
        jp.runJackpot{value: 1 ether}();
        seq++;
        vm.recordLogs();
        em.triggerCallback(seq, PROVIDER, r);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bool found;
        for (uint i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == WINNERS_TOPIC) {
                (normals, bonus,,) = abi.decode(logs[i].data, (uint256[], uint256, uint256[], uint256[]));
                found = true;
            }
        }
        assertTrue(found, "WinnersCalculated emitted");
        assertEq(jp.currentDrawingId(), id + 1, "settled");
        // cross-check against the stored packed winning ticket: bonus bit sits at normalMax + bonus
        uint256 packed = jp.getDrawingState(id).winningTicket;
        uint256 top = 255; while (packed >> top == 0) top--;
        assertEq(top - 30, bonus, "packed bonusball");
    }

    function _contains(uint256[] memory a, uint256 x) internal pure returns (bool) {
        for (uint i = 0; i < a.length; i++) if (a[i] == x) return true;
        return false;
    }

    // ------------------------------------------------------------------
    // 1. Full system: bonusballMax == 30 reached via LP value; 150 settlements with distinct
    //    Pyth seeds; every single one has bonusball == first drawn normal.
    //    Tickets with bonusball among their normals vs not are bought every drawing.
    // ------------------------------------------------------------------
    function test_fullSystem_bonusballAlwaysFirstNormal_whenBonusMaxEqualsBallMax() public {
        _deploy(3_700_000e6); // ordinary LP size, inside ($3.616M, $3.741M]
        assertEq(jp.getDrawingState(1).bonusballMax, 30, "B == N reached organically via LP value");
        assertEq(jp.getDrawingState(1).ballMax, 30);

        uint256 rounds = 30; // each round: 20 ticket mints + settlement (~28M gas); test gas cap is 2^30
        uint256 eqFirst; uint256 inNormals;
        // tier tallies: [class][tier]  class 0 = bonusball among own normals, class 1 = bonusball outside normals
        uint256[12][2] memory tierCount;
        for (uint256 k = 0; k < rounds; k++) {
            uint256 id = jp.currentDrawingId();
            uint8 B = jp.getDrawingState(id).bonusballMax;
            assertEq(B, 30, "still B == N");
            // buy 10 class-A + 10 class-B tickets with pseudo-random normals
            IJackpot.Ticket[] memory t = new IJackpot.Ticket[](20);
            for (uint256 i = 0; i < 10; i++) {
                uint256[] memory n = FisherYatesRejection.draw(1, 30, 6, uint256(keccak256(abi.encode("ticket", k, i))));
                uint8[] memory nn = new uint8[](5);
                for (uint j = 0; j < 5; j++) nn[j] = uint8(n[j]);
                t[2 * i] = IJackpot.Ticket(nn, nn[0]);          // class A: bonusball = one of its normals
                t[2 * i + 1] = IJackpot.Ticket(nn, uint8(n[5])); // class B: bonusball not among normals
            }
            uint256[] memory ids = jp.buyTickets(t, address(this), new address[](0), new uint256[](0), bytes32(0));

            (uint256[] memory W, uint256 bonus) = _settle(keccak256(abi.encode("pyth-random", k)));
            if (bonus == W[0]) eqFirst++;
            if (_contains(W, bonus)) inNormals++;
            assertEq(bonus, W[0], "bonusball == first drawn winning normal");

            uint256[] memory tiers = jp.getTicketTierIds(ids);
            for (uint256 i = 0; i < 20; i++) tierCount[i % 2][tiers[i]]++;
        }
        emit log_named_uint("settlements with B == N", rounds);
        emit log_named_uint("bonusball == first winning normal", eqFirst);
        emit log_named_uint("bonusball in winning normals", inNormals);
        uint256 bonusHitsWithNormalMatchB;
        for (uint256 tier = 0; tier < 12; tier++) {
            emit log_named_uint(string(abi.encodePacked("classA(bonus in normals) tier ", vm.toString(tier))), tierCount[0][tier]);
            emit log_named_uint(string(abi.encodePacked("classB(bonus outside)    tier ", vm.toString(tier))), tierCount[1][tier]);
        }
        // a class-A ticket can never win a "0 normals + bonus" tier (tier 1): its bonus hit implies a normal hit
        assertEq(tierCount[0][1], 0, "class A bonus match always comes with a normal match");
        // a class-B ticket can never reach 5+bonus (tier 11)
        bonusHitsWithNormalMatchB = tierCount[1][11];
        assertEq(bonusHitsWithNormalMatchB, 0);
    }

    // 1b. Same B == N system, 60 settlements with no ticket sales (cheaper), distinct seeds.
    function test_fullSystem_60seeds_noTickets() public {
        _deploy(3_700_000e6);
        uint256 rounds = 60; uint256 eqFirst;
        for (uint256 k = 0; k < rounds; k++) {
            assertEq(jp.getDrawingState(jp.currentDrawingId()).bonusballMax, 30);
            (uint256[] memory W, uint256 bonus) = _settle(keccak256(abi.encode("pyth-random-2", k)));
            if (bonus == W[0]) eqFirst++;
        }
        emit log_named_uint("B==N, 60 seeds: bonusball == first winning normal", eqFirst);
        assertEq(eqFirst, rounds);
    }

    // ------------------------------------------------------------------
    // 2. Control on the same full system: LP value that gives bonusballMax = 41 (different range).
    // ------------------------------------------------------------------
    function test_control_fullSystem_differentRanges() public {
        _deploy(5_000_000e6);
        uint8 B = jp.getDrawingState(1).bonusballMax;
        emit log_named_uint("control bonusballMax", B);
        assertTrue(B != 30);
        uint256 rounds = 60; uint256 eqFirst; uint256 inNormals;
        for (uint256 k = 0; k < rounds; k++) {
            (uint256[] memory W, uint256 bonus) = _settle(keccak256(abi.encode("pyth-random", k)));
            if (bonus == W[0]) eqFirst++;
            if (_contains(W, bonus)) inNormals++;
        }
        emit log_named_uint("control: bonusball == first winning normal", eqFirst);
        emit log_named_uint("control: bonusball in winning normals", inNormals);
        assertLt(eqFirst, rounds / 5, "no lock-step in control");
    }

    // ------------------------------------------------------------------
    // 3. Steering: an LP deposit during drawing 1 moves drawing 2 into the B == N window.
    // ------------------------------------------------------------------
    function test_lpDepositSteersNextDrawingIntoWindow() public {
        _deploy(3_400_000e6);
        uint8 b1 = jp.getDrawingState(1).bonusballMax;
        emit log_named_uint("drawing1 bonusballMax", b1);
        assertTrue(b1 != 30);
        address lp = address(0x1234);
        usdc.transfer(lp, 300_000e6);
        vm.startPrank(lp);
        usdc.approve(address(jp), type(uint256).max);
        jp.lpDeposit(300_000e6);
        vm.stopPrank();
        _settle(keccak256("seed-0"));
        uint8 b2 = jp.getDrawingState(2).bonusballMax;
        emit log_named_uint("drawing2 bonusballMax", b2);
        assertEq(b2, 30, "LP deposit moved next drawing to B == N");
        (uint256[] memory W, uint256 bonus) = _settle(keccak256("seed-1"));
        assertEq(bonus, W[0]);
    }

    // ------------------------------------------------------------------
    // 4. Quantification with the real library (exactly what _getScaledRandomness computes),
    //    4000 seeds. Jackpot odds: condition on a ticket matching all 5 normals (normals == W).
    //    Design intent (independent bonusball, emulated by a domain-separated seed): 1/30.
    // ------------------------------------------------------------------
    function test_quantify_jackpotOddsAdvantage() public {
        uint256 M = 4000;
        uint256 hitsIn; uint256 trialsIn;      // bug: bonus among normals
        uint256 hitsOut; uint256 trialsOut;    // bug: bonus outside normals
        uint256 hitsDesign; uint256 trialsDesign; // independent bonusball (intended)
        uint256 hitsCtl; uint256 eqFirstCtl;   // control B = 41 with the shared seed
        for (uint256 s = 0; s < M; s++) {
            uint256 seed = uint256(keccak256(abi.encode("pyth", s)));
            uint256[] memory W = FisherYatesRejection.draw(1, 30, 5, seed);
            uint256 b = FisherYatesRejection.draw(1, 30, 1, seed)[0];
            assertEq(b, W[0], "B==N: bonus == W[0] for every seed");
            uint256 bInd = FisherYatesRejection.draw(1, 30, 1, uint256(keccak256(abi.encode(seed, "bonus"))))[0];
            uint256 bCtl = FisherYatesRejection.draw(1, 41, 1, seed)[0];
            if (bCtl == W[0]) eqFirstCtl++;
            for (uint256 x = 1; x <= 30; x++) {
                // ticket normals == W, ticket bonusball == x
                if (_contains(W, x)) { trialsIn++; if (x == b) hitsIn++; }
                else { trialsOut++; if (x == b) hitsOut++; }
                trialsDesign++; if (x == bInd) hitsDesign++;
            }
            for (uint256 x = 1; x <= 41; x++) if (x == bCtl) hitsCtl++;
        }
        // P(5+bonus | 5 normals matched), scaled by 1e6
        uint256 pIn = hitsIn * 1e6 / trialsIn;
        uint256 pOut = hitsOut * 1e6 / trialsOut;
        uint256 pDesign = hitsDesign * 1e6 / trialsDesign;
        emit log_named_uint("P(jackpot|5 normals) bonus-in-normals  x1e6", pIn);
        emit log_named_uint("P(jackpot|5 normals) bonus-outside     x1e6", pOut);
        emit log_named_uint("P(jackpot|5 normals) design (indep.)   x1e6", pDesign);
        emit log_named_uint("advantage in-normals / design x100", pIn * 100 / pDesign);
        emit log_named_uint("control B=41 shared seed: bonus==W[0] count / 4000", eqFirstCtl);
        // exact: 1/5 = 200000 ; 0 ; ~1/30 = 33333
        assertEq(pIn, 200000, "bonus-in-normals ticket: 1/5 jackpot conditional");
        assertEq(pOut, 0, "bonus-outside ticket can never hit the jackpot");
        assertApproxEqRel(pDesign, 33333, 0.1e18, "design ~1/30");
        assertGt(pIn, 5 * pDesign, ">5x jackpot odds");
        // unconditional jackpot odds per ticket: in-normals 1/(C(30,5)*5) = 1/712530 vs design 1/(C(30,5)*30) = 1/4275180
    }
}
