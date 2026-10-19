// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import { Test } from "forge-std/Test.sol";
import { StdInvariant } from "forge-std/StdInvariant.sol";
import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import { JackpotHandler } from "./JackpotHandler.sol";
import { Jackpot } from "../../../contracts/Jackpot.sol";
import { JackpotBridgeManager } from "../../../contracts/JackpotBridgeManager.sol";
import { IJackpot } from "../../../contracts/interfaces/IJackpot.sol";
import { IJackpotTicketNFT } from "../../../contracts/interfaces/IJackpotTicketNFT.sol";
import { ScaledEntropyProviderMock } from "../../../contracts/mocks/ScaledEntropyProviderMock.sol";

/// Relay route target: pulls exactly the approved amount from the bridge (like Relay's approval proxy).
contract RelayReceiver {
    function pull(IERC20 token, address from, uint256 amount) external {
        token.transferFrom(from, address(this), amount);
    }
}

contract BridgeHandler is Test {
    JackpotHandler public h;
    Jackpot public jackpot;
    JackpotBridgeManager public bridge;
    IERC20 public usdc;
    RelayReceiver public receiver;
    bool public immutable adminMode;

    uint256[] public pks;
    address[] public users;
    address public payer = address(0xB0B);
    address public attacker = address(0xA77AC);
    uint256 constant ATTACKER_PK = 0xA77AC;

    uint256[] public bridgeTickets; // all ticket ids bought through the bridge
    mapping(uint256 => address) public ghostOwner; // ticket => intended owner (recipient)
    mapping(uint256 => uint256) public ghostDrawing;
    mapping(uint256 => uint256) public violations;
    mapping(uint256 => string) public violationMsg;
    mapping(string => uint256) public calls;

    constructor(bool _adminMode) {
        adminMode = _adminMode;
        h = new JackpotHandler(_adminMode, false);
        jackpot = h.jackpot();
        usdc = IERC20(address(h.usdc()));
        bridge = new JackpotBridgeManager(IJackpot(address(jackpot)), IJackpotTicketNFT(address(h.nft())), usdc, "MegapotBridgeManager", "1.0.0");
        receiver = new RelayReceiver();
        for (uint256 i = 0; i < 3; i++) {
            pks.push(0x5EED + i);
            users.push(vm.addr(0x5EED + i));
        }
        // the payer (custodian on this chain) funds bridge purchases
        vm.prank(h.buyers(0));
        usdc.transfer(payer, 100_000_000e6);
        vm.prank(payer);
        usdc.approve(address(bridge), type(uint256).max);
    }

    function _flag(uint256 inv, string memory why) internal {
        violations[inv]++;
        if (bytes(violationMsg[inv]).length == 0) violationMsg[inv] = why;
    }

    function ticketCount() external view returns (uint256) { return bridgeTickets.length; }

    function _r(uint256 s, uint256 salt) internal pure returns (uint256) { return uint256(keccak256(abi.encode(s, salt))); }

    function buy(uint256 userSeed, uint256 n, uint256 seed) external {
        Jackpot.DrawingState memory ds = jackpot.getDrawingState(jackpot.currentDrawingId());
        if (ds.jackpotLock || jackpot.emergencyMode()) return;
        n = bound(n, 1, 4);
        address user = users[userSeed % users.length];
        IJackpot.Ticket[] memory t = new IJackpot.Ticket[](n);
        for (uint256 i = 0; i < n; i++) {
            uint8[] memory nn = new uint8[](5);
            uint256 bits;
            uint256 p;
            uint256 salt;
            while (p < 5) {
                uint8 x = uint8(1 + _r(seed, i * 100 + salt++) % ds.ballMax);
                if (bits & (1 << x) == 0) { bits |= 1 << x; nn[p++] = x; }
            }
            t[i] = IJackpot.Ticket({ normals: nn, bonusball: uint8(1 + _r(seed, i) % ds.bonusballMax) });
        }
        vm.prank(payer);
        uint256[] memory ids = bridge.buyTickets(t, user, new address[](0), new uint256[](0), bytes32(0));
        calls["buy.ok"]++;
        for (uint256 i = 0; i < ids.length; i++) {
            bridgeTickets.push(ids[i]);
            ghostOwner[ids[i]] = user;
            ghostDrawing[ids[i]] = jackpot.currentDrawingId();
            if (bridge.ticketOwner(ids[i]) != user) _flag(17, "ticketOwner != recipient after bridge buy");
            if (h.nft().ownerOf(ids[i]) != address(bridge)) _flag(17, "bridge-bought ticket not held by the bridge");
        }
    }

    function settle(uint256 seed) external {
        h.runJackpot(seed);
        uint256 d = jackpot.currentDrawingId();
        Jackpot.DrawingState memory ds = jackpot.getDrawingState(d);
        if (!ds.jackpotLock) return;
        uint256[][] memory nums = new uint256[][](2);
        nums[0] = new uint256[](5);
        nums[1] = new uint256[](1);
        // bias to a bridge ticket of this drawing
        uint256 picked;
        for (uint256 j = 0; j < bridgeTickets.length; j++) {
            uint256 id = bridgeTickets[(seed + j) % bridgeTickets.length];
            if (ghostDrawing[id] == d) { picked = id; break; }
        }
        if (picked != 0 && seed % 3 != 0) {
            (uint8[] memory nn, uint8 bb) = jackpot.getUnpackedTicket(d, h.nft().getTicketInfo(picked).packedTicket);
            for (uint256 i = 0; i < 5; i++) nums[0][i] = nn[i];
            nums[1][0] = seed % 2 == 0 ? bb : 1 + _r(seed, 7) % ds.bonusballMax;
        } else {
            uint256 bits; uint256 p; uint256 salt;
            while (p < 5) {
                uint256 x = 1 + _r(seed, salt++) % ds.ballMax;
                if (bits & (1 << x) == 0) { bits |= 1 << x; nums[0][p++] = x; }
            }
            nums[1][0] = 1 + _r(seed, 9) % ds.bonusballMax;
        }
        ScaledEntropyProviderMock ent = h.entropy();
        ent.randomnessCallback(nums);
        calls["settle.ok"]++;
    }

    function _sign(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function claimWinnings(uint256 userSeed, uint256 start) external {
        uint256 ui = userSeed % users.length;
        address user = users[ui];
        uint256 d = jackpot.currentDrawingId();
        uint256[] memory tmp = new uint256[](3);
        uint256 n;
        uint256 net;
        for (uint256 j = 0; j < bridgeTickets.length && n < 3; j++) {
            uint256 id = bridgeTickets[(start + j) % bridgeTickets.length];
            if (ghostOwner[id] != user || ghostDrawing[id] >= d || bridge.ticketOwner(id) != user) continue;
            (bool exists,) = address(h.nft()).staticcall(abi.encodeWithSignature("ownerOf(uint256)", id));
            if (!exists) continue;
            uint256[] memory one = new uint256[](1);
            one[0] = id;
            uint256 tier = jackpot.getTicketTierIds(one)[0];
            uint256 p = jackpot.payoutCalculator().getTierPayout(ghostDrawing[id], tier);
            net += p - p * jackpot.getDrawingState(ghostDrawing[id]).referralWinShare / 1e18;
            tmp[n++] = id;
        }
        if (n == 0 || net == 0) return;
        uint256[] memory ids = new uint256[](n);
        for (uint256 j = 0; j < n; j++) ids[j] = tmp[j];
        JackpotBridgeManager.RelayTxData memory relay = JackpotBridgeManager.RelayTxData({
            approveTo: address(receiver), to: address(receiver),
            data: abi.encodeCall(RelayReceiver.pull, (usdc, address(bridge), net))
        });
        bytes32 digest = bridge.createClaimWinningsEIP712Hash(ids, relay);

        // attacker signature over the same tickets must fail
        bytes memory badSig = _sign(ATTACKER_PK, digest);
        vm.prank(attacker);
        try bridge.claimWinnings(ids, relay, badSig) { _flag(17, "non-owner signature claimed bridge winnings"); } catch {}

        // attacker re-routes funds using the owner's signature (different relay) must fail
        bytes memory sig = _sign(pks[ui], digest);
        JackpotBridgeManager.RelayTxData memory evil = JackpotBridgeManager.RelayTxData({
            approveTo: attacker, to: address(usdc), data: abi.encodeWithSignature("approve(address,uint256)", attacker, net)
        });
        vm.prank(attacker);
        try bridge.claimWinnings(ids, evil, sig) { _flag(17, "signature applied to a different route"); } catch {}

        uint256 rb = usdc.balanceOf(address(receiver));
        vm.prank(attacker); // relayer is untrusted
        try bridge.claimWinnings(ids, relay, sig) {
            calls["claim.ok"]++;
        } catch {
            _flag(17, "valid signed bridge claim reverted");
            return;
        }
        if (usdc.balanceOf(address(receiver)) - rb != net) _flag(17, "claimed USDC did not leave exactly via the signed route");
        // replay must fail
        vm.prank(attacker);
        try bridge.claimWinnings(ids, relay, sig) { _flag(17, "bridge claim replayed"); } catch {}
    }

    function claimTickets(uint256 userSeed, uint256 start, uint256 toSeed) external {
        uint256 ui = userSeed % users.length;
        address user = users[ui];
        uint256 id;
        for (uint256 j = 0; j < bridgeTickets.length; j++) {
            uint256 c = bridgeTickets[(start + j) % bridgeTickets.length];
            if (bridge.ticketOwner(c) != user) continue;
            (bool exists,) = address(h.nft()).staticcall(abi.encodeWithSignature("ownerOf(uint256)", c));
            if (exists) { id = c; break; } // burned (claimed) tickets keep a stale ticketOwner entry
        }
        if (id == 0) return;
        uint256[] memory ids = new uint256[](1);
        ids[0] = id;
        address to = address(uint160(0xC0FFEE + toSeed % 3));
        bytes32 digest = bridge.createClaimTicketEIP712Hash(ids, to);
        vm.prank(attacker);
        try bridge.claimTickets(ids, attacker, _sign(pks[ui], digest)) { _flag(17, "claimTickets redirected to another recipient"); } catch {}
        bytes memory sig = _sign(pks[ui], digest);
        bridge.claimTickets(ids, to, sig);
        calls["claimTickets.ok"]++;
        ghostOwner[id] = to;
        if (h.nft().ownerOf(id) != to) _flag(17, "claimTickets did not deliver the NFT");
        try bridge.claimTickets(ids, to, sig) { _flag(17, "claimTickets replayed"); } catch {}
    }

    function adminSetTicketPrice(uint256 v) external {
        if (!adminMode) return;
        vm.prank(address(h));
        jackpot.setTicketPrice(bound(v, 0.5e6, 3e6));
        calls["admin.ticketPrice"]++;
    }

    // views
    function bridgeIsClean() external view returns (uint256 bal, uint256 allowJackpot, uint256 allowReceiver) {
        bal = usdc.balanceOf(address(bridge));
        allowJackpot = usdc.allowance(address(bridge), address(jackpot));
        allowReceiver = usdc.allowance(address(bridge), address(receiver));
    }
}

abstract contract BridgeInvBase is StdInvariant, Test {
    BridgeHandler internal b;

    function _deploy(bool admin) internal {
        b = new BridgeHandler(admin);
        targetContract(address(b));
        bytes4[] memory sels = new bytes4[](6);
        sels[0] = b.buy.selector;
        sels[1] = b.settle.selector;
        sels[2] = b.claimWinnings.selector;
        sels[3] = b.claimTickets.selector;
        sels[4] = b.adminSetTicketPrice.selector;
        sels[5] = b.buy.selector;
        targetSelector(FuzzSelector({ addr: address(b), selectors: sels }));
    }

    function invariant_INV17_bridge_access() public view {
        assertEq(b.violations(17), 0, string(abi.encodePacked("INV-17: ", b.violationMsg(17))));
    }

    function invariant_INV17_bridge_retains_nothing() public view {
        (uint256 bal, uint256 aj, uint256 ar) = b.bridgeIsClean();
        assertEq(bal, 0, "INV-17: bridge retains USDC");
        assertEq(aj, 0, "INV-17: bridge left an allowance to Jackpot");
        assertEq(ar, 0, "INV-17: bridge left an allowance to the route");
    }

    function invariant_INV17_custody() public view {
        uint256 n = b.ticketCount();
        for (uint256 i = 0; i < n; i++) {
            uint256 id = b.bridgeTickets(i);
            address o = b.bridge().ticketOwner(id);
            if (o != address(0)) assertEq(o, b.ghostOwner(id), "INV-17: ticketOwner changed without the owner's signature");
        }
    }
}

contract BridgeInvariants is BridgeInvBase {
    function invariant_zz_calls() public {
        emit log_named_uint("buy.ok", b.calls("buy.ok"));
        emit log_named_uint("settle.ok", b.calls("settle.ok"));
        emit log_named_uint("claim.ok", b.calls("claim.ok"));
        emit log_named_uint("claimTickets.ok", b.calls("claimTickets.ok"));
    }

    function setUp() public { _deploy(false); }
}

/// Owner changes the global ticketPrice (routine; README says changes apply to future drawings).
contract BridgeAdminInvariants is BridgeInvBase {
    function setUp() public { _deploy(true); }
}
