// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.27;

import { Test, Vm, console2 } from "forge-std/Test.sol";

import { Factory } from "../../src/Factory.sol";
import { Stage1Module } from "../../src/Stage1Module.sol";
import { Calls } from "../../src/modules/Calls.sol";
import { Nonce } from "../../src/modules/Nonce.sol";
import { Payload } from "../../src/modules/Payload.sol";
import { ScsiLib } from "./invariants/ScsiBase.sol";

/// @notice Gas-hungry target standing in for a mint / swap: `work(n)` writes n fresh storage slots.
contract HeavyTarget {

  mapping(uint256 => uint256) public slots;
  uint256 public done;

  function work(
    uint256 n
  ) external {
    for (uint256 i = 0; i < n; i++) {
      slots[i] = i + 1;
    }
    done += 1;
  }

}

/// @notice Cheap follow-up target: `refund()` is the signed onlyFallback path, `hit()` a normal follow-up call.
contract FollowTarget {

  uint256 public refunds = 1; // pre-initialised so the write is nonzero -> nonzero
  uint256 public hits = 1;

  function refund() external {
    refunds += 1;
  }

  function hit() external {
    hits += 1;
  }

}

/// EXT-H1 / DOS-H1: a third party relaying a signed payload picks the tx gas so that an IGNORE_ERROR /
/// ABORT_ON_ERROR call runs out of gas while `execute` succeeds and burns the nonce.
contract EXT_H1_Test is Test {

  Factory factory;
  Stage1Module stage1;
  HeavyTarget heavy;
  FollowTarget follow;
  address payable wallet;

  uint256 constant SIGNER_PK = 0xA11CE;
  address constant GRIEFER = address(0xBEEF); // unrelated third party, not a wallet signer

  bytes32 constant CALL_FAILED = keccak256("CallFailed(bytes32,uint256,bytes)");
  bytes32 constant CALL_ABORTED = keccak256("CallAborted(bytes32,uint256,bytes)");

  uint256 constant N_HEAVY = 40; // ~0.9M gas inside the callee

  function setUp() public {
    factory = new Factory();
    stage1 = new Stage1Module(address(factory), address(0));
    heavy = new HeavyTarget();
    follow = new FollowTarget();
    bytes32 ih = ScsiLib.imageHash(_leaves(), 1, 0, address(0));
    wallet = payable(factory.deploy(address(stage1), ih));
    assertGt(wallet.code.length, 0, "wallet deployed via Factory");
  }

  // ---------------- helpers ----------------

  function _leaves() internal pure returns (ScsiLib.Leaf[] memory l) {
    l = new ScsiLib.Leaf[](1);
    l[0] = ScsiLib.Leaf({ kind: ScsiLib.LEAF_ECDSA, addr: vm.addr(SIGNER_PK), weight: 1, extra: bytes32(0) });
  }

  /// Owner signs: call 0 = heavy.work(N) with (gasLimit, behavior); call 1 = follow-up
  /// (onlyFallback refund for IGNORE, plain hit for ABORT).
  function _signed(
    uint256 gasLimit,
    uint256 behavior,
    bool followIsFallback
  ) internal view returns (bytes memory payload, bytes memory sig) {
    Payload.Call[] memory calls = new Payload.Call[](2);
    calls[0].to = address(heavy);
    calls[0].data = abi.encodeCall(HeavyTarget.work, (N_HEAVY));
    calls[0].gasLimit = gasLimit;
    calls[0].behaviorOnError = behavior;
    calls[1].to = address(follow);
    calls[1].data =
      followIsFallback ? abi.encodeCall(FollowTarget.refund, ()) : abi.encodeCall(FollowTarget.hit, ());
    calls[1].onlyFallback = followIsFallback;
    calls[1].behaviorOnError = Payload.BEHAVIOR_REVERT_ON_ERROR;

    payload = ScsiLib.pack(0, 0, calls);
    bytes32 h = Payload.hashFor(ScsiLib.decoded(0, 0, calls), wallet);
    bytes[] memory parts = new bytes[](1);
    parts[0] = ScsiLib.signCompact(SIGNER_PK, h);
    sig = ScsiLib.encodeSig(_leaves(), parts, 1, 0);
  }

  function _exec(bytes memory payload, bytes memory sig, uint256 g) internal returns (bool ok) {
    vm.prank(GRIEFER);
    (ok,) = wallet.call{ gas: g }(abi.encodeWithSelector(Calls.execute.selector, payload, sig));
  }

  /// Smallest outer gas for which `execute` does not revert (binary search, every probe from the same snapshot).
  function _minOkGas(bytes memory payload, bytes memory sig, uint256 lo, uint256 hi) internal returns (uint256) {
    uint256 snap = vm.snapshotState();
    require(_exec(payload, sig, hi), "hi must succeed");
    vm.revertToState(snap);
    while (lo + 1 < hi) {
      uint256 mid = (lo + hi) / 2;
      bool ok = _exec(payload, sig, mid);
      vm.revertToState(snap);
      if (ok) {
        hi = mid;
      } else {
        lo = mid;
      }
    }
    return hi;
  }

  function _sawEvent(Vm.Log[] memory logs, bytes32 topic) internal view returns (bool) {
    for (uint256 i = 0; i < logs.length; i++) {
      if (logs[i].emitter == wallet && logs[i].topics[0] == topic) {
        (, uint256 idx,) = abi.decode(logs[i].data, (bytes32, uint256, bytes));
        if (idx == 0) {
          return true;
        }
      }
    }
    return false;
  }

  /// Griefer submits with gas `g`; assert the full impact.
  function _griefAndAssert(
    bytes memory payload,
    bytes memory sig,
    uint256 g,
    bool followIsFallback,
    bytes32 expectedEvent
  ) internal {
    vm.recordLogs();
    bool ok = _exec(payload, sig, g);
    Vm.Log[] memory logs = vm.getRecordedLogs();

    assertTrue(ok, "griefer's outer execute succeeded");
    assertEq(Stage1Module(wallet).readNonce(0), 1, "nonce consumed");
    assertEq(heavy.done(), 0, "intended call 0 had no effect");
    assertEq(heavy.slots(0), 0, "no state written by call 0");
    assertTrue(_sawEvent(logs, expectedEvent), "wallet emitted CallFailed/CallAborted for call 0");
    if (followIsFallback) {
      assertEq(follow.refunds(), 2, "onlyFallback branch forced to run");
    } else {
      assertEq(follow.hits(), 1, "follow-up call skipped by abort");
    }

    // The signed payload is dead: an honest relayer with ample gas now hits BadNonce.
    vm.expectRevert(abi.encodeWithSelector(Nonce.BadNonce.selector, 0, 0, 1));
    Stage1Module(wallet).execute(payload, sig);
  }

  // ---------------- controls (ample gas) ----------------

  function test_control_ampleGas_ignore() external {
    (bytes memory p, bytes memory s) = _signed(0, Payload.BEHAVIOR_IGNORE_ERROR, true);
    assertTrue(_exec(p, s, 5_000_000));
    assertEq(heavy.done(), 1, "call 0 succeeds with ample gas");
    assertEq(heavy.slots(N_HEAVY - 1), N_HEAVY, "all slots written");
    assertEq(follow.refunds(), 1, "fallback skipped");
    assertEq(Stage1Module(wallet).readNonce(0), 1);
  }

  function test_control_ampleGas_abort() external {
    (bytes memory p, bytes memory s) = _signed(0, Payload.BEHAVIOR_ABORT_ON_ERROR, false);
    assertTrue(_exec(p, s, 5_000_000));
    assertEq(heavy.done(), 1, "call 0 succeeds with ample gas");
    assertEq(follow.hits(), 2, "follow-up runs");
  }

  // ---------------- attacks: gasLimit 0 (forward all) ----------------

  function test_attack_gasLimit0_ignore_forcesFallback() external {
    (bytes memory p, bytes memory s) = _signed(0, Payload.BEHAVIOR_IGNORE_ERROR, true);
    uint256 g = _minOkGas(p, s, 21_000, 5_000_000);
    console2.log("IGNORE_ERROR gasLimit 0: griefer outer gas =", g);
    _griefAndAssert(p, s, g, true, CALL_FAILED);
  }

  function test_attack_gasLimit0_abort_skipsRest() external {
    (bytes memory p, bytes memory s) = _signed(0, Payload.BEHAVIOR_ABORT_ON_ERROR, false);
    uint256 g = _minOkGas(p, s, 21_000, 5_000_000);
    console2.log("ABORT_ON_ERROR gasLimit 0: griefer outer gas =", g);
    _griefAndAssert(p, s, g, false, CALL_ABORTED);
  }

  // ---------------- attack: non-zero signer gasLimit with ~1% headroom ----------------

  /// The `gasleft() < gasLimit` guard ignores the 63/64 rule, so the callee can receive ~1.6% less than
  /// gasLimit. A signer who sets gasLimit = 1.01 x (minimal sufficient limit) can still be griefed.
  function test_attack_tightGasLimit_abort() external {
    // minimal gasLimit that lets call 0 succeed when fully forwarded (binary search over signed payloads)
    uint256 lo = 100_000;
    uint256 hi = 2_000_000;
    uint256 snap = vm.snapshotState();
    while (lo + 1 < hi) {
      uint256 mid = (lo + hi) / 2;
      (bytes memory pm, bytes memory sm) = _signed(mid, Payload.BEHAVIOR_ABORT_ON_ERROR, false);
      _exec(pm, sm, 5_000_000);
      bool worked = heavy.done() == 1;
      vm.revertToState(snap);
      if (worked) {
        hi = mid;
      } else {
        lo = mid;
      }
    }
    uint256 L = hi + hi / 100; // 1% headroom
    (bytes memory p, bytes memory s) = _signed(L, Payload.BEHAVIOR_ABORT_ON_ERROR, false);

    // control: with ample gas this limit works
    assertTrue(_exec(p, s, 5_000_000));
    assertEq(heavy.done(), 1, "control: gasLimit L sufficient when fully forwarded");
    vm.revertToState(snap);

    uint256 g = _minOkGas(p, s, 21_000, 5_000_000);
    console2.log("minimal sufficient gasLimit:", hi);
    console2.log("signed gasLimit L (1% headroom):", L);
    console2.log("griefer outer gas:", g);
    _griefAndAssert(p, s, g, false, CALL_ABORTED);
  }

}
