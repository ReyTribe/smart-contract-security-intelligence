// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.29;

import { TrustBondingBase } from "tests/unit/TrustBonding/TrustBondingBase.t.sol";

contract RWDBoundaryTest is TrustBondingBase {
    function setUp() public override {
        super.setUp();
        vm.deal(address(protocol.satelliteEmissionsController), 100_000_000 ether);
    }

    function test_snapshotAtEpochEndMutableDuringClaimWindow() external {
        _createLock(users.alice, initialTokens);

        // Go to the exact first second of epoch 2 == epochTimestampEnd(1)
        uint256 T = protocol.trustBonding.epochTimestampEnd(1);
        vm.warp(T);
        assertEq(protocol.trustBonding.currentEpoch(), 2);

        uint256 emissions1 = protocol.trustBonding.emissionsForEpoch(1);

        // Alice claims epoch 1 first (she is the only staker at this point -> ~all emissions)
        uint256 aBefore = users.alice.balance;
        vm.prank(users.alice);
        protocol.trustBonding.claimRewards(users.alice);
        uint256 aliceClaim = users.alice.balance - aBefore;

        // Bob locks in epoch 2 at the same timestamp; his balance counts in epoch 1's snapshot
        _createLock(users.bob, initialTokens);
        uint256 bBefore = users.bob.balance;
        vm.prank(users.bob);
        protocol.trustBonding.claimRewards(users.bob);
        uint256 bobClaim = users.bob.balance - bBefore;

        emit log_named_uint("emissions epoch 1", emissions1);
        emit log_named_uint("alice claim", aliceClaim);
        emit log_named_uint("bob claim", bobClaim);
        assertGt(bobClaim, 0, "bob got epoch-1 rewards with a lock made in epoch 2");
        assertGt(aliceClaim + bobClaim, emissions1, "over-distribution");
        assertGt(protocol.trustBonding.totalClaimedRewardsForEpoch(1), protocol.trustBonding.emissionsForEpoch(1));

        // Two epochs later the unclaimed-rewards getter underflows -> reclaim of epoch 1 is bricked
        vm.warp(protocol.trustBonding.epochTimestampEnd(2) + 1);
        assertEq(protocol.trustBonding.currentEpoch(), 3);
        vm.expectRevert();
        protocol.trustBonding.getUnclaimedRewardsForEpoch(1);
    }
}
