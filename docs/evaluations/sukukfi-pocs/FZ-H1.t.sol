// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {ERC7575VaultUpgradeable} from "../../src/ERC7575VaultUpgradeable.sol";
import {ShareTokenUpgradeable} from "../../src/ShareTokenUpgradeable.sol";
import {InvestmentSystem} from "./invariants/InvestmentInvariants.t.sol";
import {ScsiToken} from "./ScsiMocks.sol";
import {Test} from "forge-std/Test.sol";

/// FZ-H1: a partial redeem() of a fulfilled redeem whose reserved assets round to 0 deletes the whole claim
/// (redeem treats `assets == availableAssets` as "fully claimed"), stranding the unredeemed claimable shares in
/// the vault and leaving totalClaimableRedeemShares permanently larger than the sum of per-controller claims.
contract FZ_H1_Test is Test {
    InvestmentSystem sys;
    ShareTokenUpgradeable st;
    ERC7575VaultUpgradeable v6;
    ScsiToken usdc;
    address user = address(0xA11CE);

    function setUp() public {
        sys = new InvestmentSystem();
        sys.deploySystem();
        st = sys.st();
        v6 = sys.v6();
        usdc = sys.usdc();

        // user deposits 1,000 USDC through the normal async flow
        usdc.mint(user, 1000e6);
        vm.startPrank(user);
        usdc.approve(address(v6), 1000e6);
        v6.requestDeposit(1000e6, user, user);
        vm.stopPrank();
        vm.prank(sys.manager());
        v6.fulfillDeposit(user, 1000e6);
        vm.prank(user);
        v6.deposit(1000e6, user, user);
    }

    function test_FZ_H1_partialRedeemOfZeroAssetClaimStrandsShares() public {
        uint256 requested = 8817; // shares worth < 1 wei of USDC (6 decimals)
        vm.prank(user);
        v6.requestRedeem(requested, user, user);
        vm.prank(sys.manager()); // honest manager fulfils the pending request as-is
        uint256 assets = v6.fulfillRedeem(user, requested);
        assertEq(assets, 0, "claim reserves 0 assets");

        (uint256 totalBefore,) = v6.getClaimableSharesAndNormalizedAssets();
        assertEq(totalBefore, requested);
        uint256 supplyBefore = st.totalSupply();

        // user redeems only part of the claimable shares
        uint256 part = 2204;
        vm.prank(user);
        v6.redeem(part, user, user);

        // the whole claim was deleted although only `part` shares were burned
        assertEq(v6.claimableRedeemRequest(0, user), 0, "claim deleted");
        assertEq(supplyBefore - st.totalSupply(), part, "only part burned");
        (uint256 totalAfter,) = v6.getClaimableSharesAndNormalizedAssets();
        assertEq(totalAfter, requested - part, "total keeps stranded shares");
        // INV-05 broken: sum over controllers (0) != totalClaimableRedeemShares
        assertGt(totalAfter, v6.claimableRedeemRequest(0, user));

        // the stranded shares can no longer be redeemed, withdrawn or cancelled by the user
        vm.startPrank(user);
        vm.expectRevert();
        v6.redeem(requested - part, user, user);
        vm.expectRevert();
        v6.cancelRedeemRequest(0, user);
        vm.stopPrank();
        assertGe(st.balanceOf(address(v6)), requested - part, "shares remain stuck in the vault");
    }
}
