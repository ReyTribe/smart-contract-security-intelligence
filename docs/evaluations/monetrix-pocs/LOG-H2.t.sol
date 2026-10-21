// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import "../Monetrix.t.sol";

/// LOG-H2: setYieldEscrow strands settled-but-undistributed yield in the old
/// YieldEscrow. It can no longer be distributed and is not counted as backing.
contract LOG_H2_Test is MonetrixV2Test {
    function _newYieldEscrow() internal returns (YieldEscrow e2) {
        vm.startPrank(admin);
        YieldEscrow impl = new YieldEscrow();
        ERC1967Proxy p = new ERC1967Proxy(
            address(impl), abi.encodeCall(YieldEscrow.initialize, (address(usdc), address(vault), address(acl)))
        );
        vm.stopPrank();
        e2 = YieldEscrow(address(p));
    }

    function _settle() internal {
        _depositAs(user1, 10_000e6);
        _stakeAs(user1, 5_000e6);
        _primeDistributable(50e6);
        _setAnnualCapToMax();
        vm.warp(block.timestamp + 30 days);
        vm.prank(operator);
        vault.settle(10e6);
        assertEq(usdc.balanceOf(address(yieldEscrow)), 10e6);
        assertEq(accountant.totalSettledYield(), 10e6);
    }

    /// Control: no swap -> settled yield is distributed to stakers/insurance/foundation.
    function test_LOGH2_control_noSwap_yieldDistributed() public {
        _settle();
        uint256 assetsBefore = susdm.totalAssets();
        uint256 fdnBefore = usdc.balanceOf(foundation);
        uint256 insBefore = usdc.balanceOf(address(insurance));
        vm.prank(operator);
        vault.distributeYield();
        assertEq(usdc.balanceOf(address(yieldEscrow)), 0, "escrow drained");
        uint256 delivered = (susdm.totalAssets() - assetsBefore) + (usdc.balanceOf(foundation) - fdnBefore)
            + (usdc.balanceOf(address(insurance)) - insBefore);
        assertGt(susdm.totalAssets(), assetsBefore, "stakers received yield");
        assertEq(delivered, 10e6, "all yield delivered");
    }

    /// Exploit path: Governor rotates the yield escrow between settle and distribute.
    function test_LOGH2_swap_strandsSettledYield() public {
        _settle();
        YieldEscrow e1 = yieldEscrow;
        YieldEscrow e2 = _newYieldEscrow();

        int256 backingBefore = accountant.totalBackingSigned();
        vm.prank(admin); // Governor
        vault.setYieldEscrow(address(e2));

        uint256 assetsBefore = susdm.totalAssets();
        uint256 fdnBefore = usdc.balanceOf(foundation);
        uint256 insBefore = usdc.balanceOf(address(insurance));

        vm.prank(operator);
        vm.expectRevert("no yield");
        vault.distributeYield();

        // Stakers, insurance and foundation receive nothing.
        assertEq(susdm.totalAssets(), assetsBefore);
        assertEq(usdc.balanceOf(foundation), fdnBefore);
        assertEq(usdc.balanceOf(address(insurance)), insBefore);

        // The settled 10 USDC sits in E1; only the Vault may pull it, and the Vault
        // only ever calls the current escrow.
        assertEq(usdc.balanceOf(address(e1)), 10e6, "yield stranded in old escrow");
        vm.prank(admin);
        vm.expectRevert("YieldEscrow: caller is not vault");
        e1.pullForDistribution(10e6);
        vm.prank(operator);
        vm.expectRevert("YieldEscrow: caller is not vault");
        e1.pullForDistribution(10e6);

        // Not counted as backing either (YieldEscrow excluded by design); the swap
        // does not change backing, so the 10 USDC charged to surplus at settle is
        // neither backing nor distributable.
        assertEq(accountant.totalBackingSigned(), backingBefore, "stranded yield not in backing");
        assertEq(accountant.totalSettledYield(), 10e6, "accounting says 10 settled");
    }
}
