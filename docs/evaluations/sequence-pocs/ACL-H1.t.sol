// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.27;

import { Test } from "forge-std/Test.sol";

import { Factory } from "src/Factory.sol";
import { Stage1Module } from "src/Stage1Module.sol";
import { SessionErrors } from "src/extensions/sessions/SessionErrors.sol";
import { SessionManager } from "src/extensions/sessions/SessionManager.sol";
import { Permission, UsageLimit } from "src/extensions/sessions/explicit/Permission.sol";
import { Payload } from "src/modules/Payload.sol";

import { ScsiLib } from "./invariants/ScsiBase.sol";
import { SessLib } from "./invariants/SessionInvariants.t.sol";

interface IW_ACL {

  function execute(bytes calldata, bytes calldata) external payable;
  function readNonce(uint256) external view returns (uint256);

}

/// ACL-H1: SessionManager reads usage of msg.sender (the child wallet C that holds the session config),
/// while the increment call is executed by the parent wallet P and writes limitUsage[P].
contract ACL_H1_Test is Test {

  Factory factory;
  Stage1Module module;
  SessionManager sm;

  uint256 sessionPk = 0x5E55;
  address sessionKey;
  address payable R = payable(address(0xBEEF0001));
  address blacklisted = address(0xB1AC);
  address identity = address(0x1D1D);
  uint64 deadline;

  bytes sessionCfg;
  bytes32 sessionRoot;
  bytes32 hashV;

  address C;
  address P;

  function setUp() public {
    factory = new Factory();
    module = new Stage1Module(address(factory), address(0));
    sm = new SessionManager();
    sessionKey = vm.addr(sessionPk);
    deadline = uint64(block.timestamp + 10 days);

    Permission[] memory perms = new Permission[](1);
    perms[0].target = R; // no rules
    bytes memory permBody = SessLib.encodeSessionPerms(sessionKey, 0, 1 ether, deadline, perms);
    bytes32 l1 = keccak256(abi.encodePacked(uint8(0), permBody));
    bytes32 l2 = keccak256(abi.encodePacked(uint8(3), blacklisted));
    bytes32 l3 = keccak256(abi.encodePacked(uint8(4), identity));
    sessionRoot = keccak256(abi.encodePacked(keccak256(abi.encodePacked(l1, l2)), l3));
    sessionCfg = abi.encodePacked(uint8(0x00), permBody, uint8(0x31), blacklisted, uint8(0x40), identity);
    hashV = keccak256(abi.encode(sessionKey, sm.VALUE_TRACKING_ADDRESS()));

    C = factory.deploy(address(module), ScsiLib.imageHash(_cLeaves(), 1, 0, address(0)));
    P = factory.deploy(address(module), ScsiLib.imageHash(_pLeaves(), 1, 0, address(0)));
    vm.deal(C, 10 ether);
    vm.deal(P, 10 ether);
  }

  // ---------------- encoding ----------------

  function _cLeaves() internal view returns (ScsiLib.Leaf[] memory l) {
    l = new ScsiLib.Leaf[](1);
    l[0] = ScsiLib.Leaf(ScsiLib.LEAF_SAPIENT, address(sm), 1, sessionRoot);
  }

  function _pLeaves() internal view returns (ScsiLib.Leaf[] memory l) {
    l = new ScsiLib.Leaf[](1);
    // C's BaseAuth.recoverSapientSignature returns bytes32(1)
    l[0] = ScsiLib.Leaf(ScsiLib.LEAF_SAPIENT, C, 1, bytes32(uint256(1)));
  }

  function _cSig(
    bytes memory sessionSig
  ) internal view returns (bytes memory) {
    bytes[] memory parts = new bytes[](1);
    parts[0] = sessionSig;
    return ScsiLib.encodeSig(_cLeaves(), parts, 1, 0);
  }

  function _pSig(
    bytes memory sessionSig
  ) internal view returns (bytes memory) {
    bytes[] memory parts = new bytes[](1);
    parts[0] = _cSig(sessionSig);
    return ScsiLib.encodeSig(_pLeaves(), parts, 1, 0);
  }

  function _sessionSig(
    Payload.Decoded memory d
  ) internal view returns (bytes memory out) {
    out = abi.encodePacked(uint24(sessionCfg.length), sessionCfg, uint8(0));
    for (uint256 i = 0; i < d.calls.length; i++) {
      // explicit, permission index 0
      out = abi.encodePacked(out, uint8(0), ScsiLib.signCompact(sessionPk, SessLib.callHash(d, i)));
    }
  }

  /// [incrementUsageLimit([{hashV, incAmount}]), R.call{value: 0.6 ether}("")]
  function _calls(
    uint256 incAmount
  ) internal view returns (Payload.Call[] memory calls) {
    UsageLimit[] memory limits = new UsageLimit[](1);
    limits[0] = UsageLimit(hashV, incAmount);
    calls = new Payload.Call[](2);
    calls[0] = ScsiLib.call_(address(sm), 0, abi.encodeCall(sm.incrementUsageLimit, (limits)));
    calls[1] = ScsiLib.call_(R, 0.6 ether, "");
  }

  bytes lastErr;

  function _exec(address wallet, uint256 nonce, uint256 incAmount, bool nested) internal returns (bool ok) {
    Payload.Call[] memory calls = _calls(incAmount);
    Payload.Decoded memory d = ScsiLib.decoded(0, nonce, calls);
    bytes memory ssig = _sessionSig(d);
    bytes memory sig = nested ? _pSig(ssig) : _cSig(ssig);
    vm.prank(address(0xBA5E)); // any relayer
    try IW_ACL(wallet).execute(ScsiLib.pack(0, nonce, calls), sig) {
      ok = true;
    } catch (bytes memory err) {
      emit log_named_bytes("revert data", err);
      lastErr = err;
      ok = false;
    }
  }

  // ---------------- tests ----------------

  /// Case 1: C used directly. The value limit (1 ether) is enforced across payloads.
  function test_case1_directLimitEnforced() public {
    assertTrue(_exec(C, 0, 0.6 ether, false), "first direct payload should succeed");
    assertEq(R.balance, 0.6 ether);
    assertEq(sm.getLimitUsage(C, hashV), 0.6 ether, "usage of C after first payload");

    // Second payload: honest increment would be 1.2 ether > valueLimit -> InvalidValue during validation
    assertFalse(_exec(C, 1, 1.2 ether, false), "second direct payload must revert (limit)");
    assertEq(bytes4(lastErr), SessionErrors.InvalidValue.selector, "reverted because of the value limit");
    // Also: lying about the increment (0.6) does not help
    assertFalse(_exec(C, 1, 0.6 ether, false), "second direct payload with stale increment must revert");
    assertTrue(
      bytes4(lastErr) == SessionErrors.InvalidValue.selector
        || bytes4(lastErr) == SessionErrors.InvalidLimitUsageIncrement.selector,
      "stale increment rejected by the session limit logic"
    );
    assertEq(R.balance, 0.6 ether);
    assertEq(IW_ACL(C).readNonce(0), 1);
  }

  /// Case 2: through parent P (C is P's sapient signer). Every payload validates against limitUsage[C] == 0,
  /// while the increment writes limitUsage[P]. The 1 ether value limit is exceeded.
  function test_case2_parentBypassesValueLimit() public {
    bool[3] memory ok;
    for (uint256 n = 0; n < 3; n++) {
      ok[n] = _exec(P, n, 0.6 ether, true);
      emit log_named_uint("P payload nonce", n);
      emit log_named_uint("  success", ok[n] ? 1 : 0);
      emit log_named_uint("  usage[C]", sm.getLimitUsage(C, hashV));
      emit log_named_uint("  usage[P]", sm.getLimitUsage(P, hashV));
    }
    assertTrue(ok[0] && ok[1] && ok[2], "all three P payloads executed");
    assertEq(R.balance, 1.8 ether, "R received 1.8 ether");
    assertGt(R.balance, 1 ether, "session valueLimit of 1 ether exceeded");
    assertEq(sm.getLimitUsage(C, hashV), 0, "C's usage (the one validated) never grows");
    assertEq(sm.getLimitUsage(P, hashV), 0.6 ether, "P's usage is written but never read");
    assertEq(P.balance, 10 ether - 1.8 ether);
    assertEq(IW_ACL(P).readNonce(0), 3);
  }

}
