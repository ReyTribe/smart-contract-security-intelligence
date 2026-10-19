// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Test.sol";
import {Jackpot} from "../../contracts/Jackpot.sol";
import {JackpotLPManager} from "../../contracts/JackpotLPManager.sol";
import {JackpotTicketNFT} from "../../contracts/JackpotTicketNFT.sol";
import {JackpotBridgeManager} from "../../contracts/JackpotBridgeManager.sol";
import {GuaranteedMinimumPayoutCalculator} from "../../contracts/GuaranteedMinimumPayoutCalculator.sol";
import {ScaledEntropyProvider} from "../../contracts/ScaledEntropyProvider.sol";
import {EntropyMock} from "../../contracts/mocks/EntropyMock.sol";
import {USDCMock} from "../../contracts/mocks/USDCMock.sol";
import {IJackpot} from "../../contracts/interfaces/IJackpot.sol";
import {IJackpotLPManager} from "../../contracts/interfaces/IJackpotLPManager.sol";
import {IJackpotTicketNFT} from "../../contracts/interfaces/IJackpotTicketNFT.sol";
import {IScaledEntropyProvider} from "../../contracts/interfaces/IScaledEntropyProvider.sol";
import {IPayoutCalculator} from "../../contracts/interfaces/IPayoutCalculator.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// MTH-H3: JackpotBridgeManager.buyTickets prices tickets with the live global
/// jackpot.ticketPrice(), while Jackpot.buyTickets charges the drawing's
/// snapshotted drawingState[id].ticketPrice. A routine mid-drawing
/// setTicketPrice (meant for the next drawing) makes them diverge.
contract MTH_H3_Test is Test {
    Jackpot jp; JackpotLPManager lpm; JackpotTicketNFT nft; GuaranteedMinimumPayoutCalculator calc;
    ScaledEntropyProvider sep; EntropyMock em; USDCMock usdc; JackpotBridgeManager bridge;

    address user = address(0xA11CE);
    address directUser = address(0xB0B);
    uint256 constant OLD_PRICE = 1e6;
    uint256 constant N = 10;

    function setUp() public {
        usdc = new USDCMock(1e30, "USDC", "USDC");
        em = new EntropyMock(1);
        sep = new ScaledEntropyProvider(address(em), address(0xBEEF));
        jp = new Jackpot(86400, 30, 5, 3e17, 2e17, 65e15, 5e16, 1e16, OLD_PRICE, 1e6, 5, 1000000);
        lpm = new JackpotLPManager(IJackpot(address(jp)));
        nft = new JackpotTicketNFT(IJackpot(address(jp)));
        bool[12] memory tiers; uint256[12] memory w;
        for (uint i = 2; i < 12; i++) tiers[i] = true;
        w[11] = 5e17; w[10]=1e17; w[9]=1e17; w[8]=1e17; w[7]=5e16; w[6]=5e16; w[5]=5e16; w[4]=5e16;
        calc = new GuaranteedMinimumPayoutCalculator(IJackpot(address(jp)), 1e6, 2e17, tiers, w);
        jp.initialize(IERC20(address(usdc)), IJackpotLPManager(address(lpm)), IJackpotTicketNFT(address(nft)), IScaledEntropyProvider(address(sep)), IPayoutCalculator(address(calc)));
        jp.initializeLPDeposits(1e15);
        usdc.approve(address(jp), type(uint256).max);
        jp.lpDeposit(1_400_000e6);
        jp.initializeJackpot(block.timestamp + 1 days);

        bridge = new JackpotBridgeManager(IJackpot(address(jp)), IJackpotTicketNFT(address(nft)), IERC20(address(usdc)), "MegapotBridgeManager", "1.0.0");

        usdc.transfer(user, 1_000e6);
        usdc.transfer(directUser, 1_000e6);
        vm.prank(user); usdc.approve(address(bridge), type(uint256).max);
        vm.prank(directUser); usdc.approve(address(jp), type(uint256).max);
    }

    function _tickets(uint256 n, uint256 salt) internal view returns (IJackpot.Ticket[] memory t) {
        uint8 bbm = jp.getDrawingState(jp.currentDrawingId()).bonusballMax;
        t = new IJackpot.Ticket[](n);
        for (uint i = 0; i < n; i++) {
            uint8[] memory nums = new uint8[](5);
            for (uint j = 0; j < 5; j++) nums[j] = uint8(1 + (i + salt + j * 6) % 30);
            t[i] = IJackpot.Ticket(nums, uint8(1 + (i + salt) % bbm));
        }
    }

    function _bridgeBuy(uint256 n, uint256 salt) internal returns (uint256[] memory) {
        IJackpot.Ticket[] memory t = _tickets(n, salt);
        vm.prank(user);
        return bridge.buyTickets(t, user, new address[](0), new uint256[](0), bytes32(0));
    }

    // Control: with no price change, bridge buyer pays exactly the drawing price, bridge holds nothing.
    function test_control_noPriceChange() public {
        uint256 u0 = usdc.balanceOf(user); uint256 j0 = usdc.balanceOf(address(jp));
        _bridgeBuy(N, 0);
        assertEq(u0 - usdc.balanceOf(user), N * OLD_PRICE);
        assertEq(usdc.balanceOf(address(jp)) - j0, N * OLD_PRICE);
        assertEq(usdc.balanceOf(address(bridge)), 0);
    }

    // (a) Price raised mid-drawing: bridged buyer overpays, excess stranded in bridge.
    function test_a_priceRaised_userOverpays_excessStuckInBridge() public {
        uint256 newPrice = 2e6;
        jp.setTicketPrice(newPrice); // routine owner action, intended for next drawing
        uint256 drawingPrice = jp.getDrawingState(1).ticketPrice;
        assertEq(drawingPrice, OLD_PRICE, "drawing keeps snapshotted price");
        assertEq(jp.ticketPrice(), newPrice);

        // Control: direct Jackpot buyer pays the snapshotted price.
        uint256 d0 = usdc.balanceOf(directUser);
        IJackpot.Ticket[] memory td = _tickets(N, 7);
        vm.prank(directUser);
        jp.buyTickets(td, directUser, new address[](0), new uint256[](0), bytes32(0));
        assertEq(d0 - usdc.balanceOf(directUser), N * OLD_PRICE, "direct buyer pays drawing price");

        uint256 u0 = usdc.balanceOf(user); uint256 j0 = usdc.balanceOf(address(jp));
        uint256[] memory ids = _bridgeBuy(N, 0);
        uint256 paid = u0 - usdc.balanceOf(user);
        uint256 received = usdc.balanceOf(address(jp)) - j0;
        emit log_named_uint("bridge user paid", paid);
        emit log_named_uint("jackpot received", received);
        emit log_named_uint("stranded in bridge", usdc.balanceOf(address(bridge)));

        assertEq(ids.length, N, "same 10 tickets as direct buyer");
        assertEq(paid, N * newPrice, "bridge user charged live price");
        assertEq(received, N * OLD_PRICE, "jackpot charged snapshot price");
        assertEq(paid - received, N * (newPrice - OLD_PRICE), "user loss");
        assertEq(usdc.balanceOf(address(bridge)), N * (newPrice - OLD_PRICE), "excess stuck in bridge");
        assertEq(usdc.allowance(address(bridge), address(jp)), N * (newPrice - OLD_PRICE), "dangling allowance only");

        // Nothing returns it: the bridge has no sweep/rescue; the only USDC outflows are
        // jackpot.buyTickets (pulls exactly drawingPrice*n, and the next call's approve()
        // overwrites the dangling allowance) and _bridgeFunds (must move exactly the
        // freshly claimed amount). A later bridge purchase strands more instead.
        _bridgeBuy(N, 3);
        assertEq(usdc.balanceOf(address(bridge)), 2 * N * (newPrice - OLD_PRICE), "losses accumulate");
    }

    // (b) Price lowered mid-drawing: every bridged purchase reverts for the rest of the drawing.
    function test_b_priceLowered_bridgePurchasesRevert() public {
        uint256 newPrice = 5e5;
        jp.setTicketPrice(newPrice);
        assertEq(jp.getDrawingState(1).ticketPrice, OLD_PRICE);

        IJackpot.Ticket[] memory t = _tickets(N, 0);
        vm.prank(user);
        vm.expectRevert(); // Jackpot pulls OLD_PRICE*N but bridge only approved newPrice*N
        bridge.buyTickets(t, user, new address[](0), new uint256[](0), bytes32(0));

        IJackpot.Ticket[] memory t1 = _tickets(1, 5);
        vm.prank(user);
        vm.expectRevert();
        bridge.buyTickets(t1, user, new address[](0), new uint256[](0), bytes32(0));

        // Control: direct purchases in the same drawing still work at the snapshotted price.
        uint256 d0 = usdc.balanceOf(directUser);
        IJackpot.Ticket[] memory td = _tickets(N, 7);
        vm.prank(directUser);
        jp.buyTickets(td, directUser, new address[](0), new uint256[](0), bytes32(0));
        assertEq(d0 - usdc.balanceOf(directUser), N * OLD_PRICE);

        // Still DoSed later in the drawing (just before drawing time).
        vm.warp(jp.getDrawingState(1).drawingTime - 1);
        vm.prank(user);
        vm.expectRevert();
        bridge.buyTickets(t, user, new address[](0), new uint256[](0), bytes32(0));
        assertEq(bridge.getUserTickets(user, 1).length, 0);
    }
}
