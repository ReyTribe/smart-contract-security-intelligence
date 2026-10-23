// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.29;

import { TrustBondingBase } from "tests/unit/TrustBonding/TrustBondingBase.t.sol";

/// FZ-H1 (from the invariant fuzzer, INV-06 / INV-07 shrunk counterexamples):
/// TrustBonding snapshots epoch e at epochTimestampEnd(e), which is the FIRST second of epoch e+1 (the claim
/// window). A lock created in that second counts as bonded "at the end of epoch e", so a just-in-time locker
/// claims epoch-e rewards it never earned. Claims are computed against a moving total, so the epoch's claims
/// can exceed its emissions, and getUnclaimedRewardsForEpoch(e) then underflows (reclaim bricked).
contract FZ_H1_Test is TrustBondingBase {
    address internal attacker;

    function setUp() public override {
        super.setUp();
        vm.deal(address(protocol.satelliteEmissionsController), 100_000_000 ether);
        attacker = makeAddr("jitAttacker");
        vm.deal(attacker, 10_000_000 ether);
        vm.startPrank(attacker, attacker);
        protocol.wrappedTrust.deposit{ value: 1_000_000 ether }();
        protocol.wrappedTrust.approve(address(protocol.trustBonding), type(uint256).max);
        vm.stopPrank();
    }

    function _attackerLock(uint256 amount) internal {
        vm.prank(attacker, attacker);
        protocol.trustBonding.create_lock(amount, block.timestamp + 2 * 365 days - 1 weeks);
    }

    /// Shrunk INV-06 sequence: honest claim, then a lock + claim in the same first second of the next epoch.
    function test_FZH1_overDistributionAndUnclaimedUnderflow() external {
        _createLock(users.alice, initialTokens); // epoch 0, the only staker
        uint256 T = protocol.trustBonding.epochTimestampEnd(0);
        vm.warp(T); // first second of epoch 1
        assertEq(protocol.trustBonding.currentEpoch(), 1);
        uint256 maxE = protocol.satelliteEmissionsController.getEmissionsAtEpoch(0);

        uint256 a0 = users.alice.balance;
        vm.prank(users.alice);
        protocol.trustBonding.claimRewards(users.alice);
        uint256 aliceClaim = users.alice.balance - a0;
        assertEq(aliceClaim, maxE, "alice, sole staker, gets the whole epoch");

        _attackerLock(initialTokens); // never bonded during epoch 0
        uint256 b0 = attacker.balance;
        vm.prank(attacker, attacker);
        protocol.trustBonding.claimRewards(attacker);
        uint256 attackerClaim = attacker.balance - b0;

        assertGt(attackerClaim, 0, "attacker got epoch-0 rewards with a lock made in epoch 1");
        assertGt(protocol.trustBonding.totalClaimedRewardsForEpoch(0), maxE, "epoch 0 paid out more than its emissions");

        // two epochs later the reclaim path is bricked for epoch 0
        vm.warp(protocol.trustBonding.epochTimestampEnd(1) + 1);
        assertEq(protocol.trustBonding.currentEpoch(), 2);
        vm.expectRevert();
        protocol.trustBonding.getUnclaimedRewardsForEpoch(0);
        vm.prank(users.admin);
        vm.expectRevert();
        protocol.satelliteEmissionsController.withdrawUnclaimedEmissions(0, users.admin);
    }

    /// Shrunk INV-07 sequence: honest staker's claimable reward for an ENDED epoch drops when someone locks in
    /// the first second of the next epoch; the just-in-time locker takes most of the epoch.
    function test_FZH1_jitLockStealsEndedEpoch() external {
        _createLock(users.alice, initialTokens);
        uint256 T = protocol.trustBonding.epochTimestampEnd(0);
        vm.warp(T);
        (uint256 aliceBefore,) = protocol.trustBonding.getUserRewardsForEpoch(users.alice, 0);

        _attackerLock(9 * initialTokens);
        (uint256 aliceAfter,) = protocol.trustBonding.getUserRewardsForEpoch(users.alice, 0);
        (uint256 attackerReward,) = protocol.trustBonding.getUserRewardsForEpoch(attacker, 0);

        emit log_named_uint("alice claimable before JIT lock", aliceBefore);
        emit log_named_uint("alice claimable after JIT lock", aliceAfter);
        emit log_named_uint("attacker claimable (0s bonded in epoch 0)", attackerReward);
        assertLt(aliceAfter, aliceBefore / 5, "alice's ended-epoch reward collapsed");
        assertGt(attackerReward, aliceAfter, "attacker out-earns the only real staker");

        uint256 a0 = attacker.balance;
        vm.prank(attacker, attacker);
        protocol.trustBonding.claimRewards(attacker);
        assertEq(attacker.balance - a0, attackerReward);
    }
}
