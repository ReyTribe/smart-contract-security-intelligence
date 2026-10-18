// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import { IAccessControl } from "../../contracts/interfaces/IAccessControl.sol";
import { TestDeployer } from "../deploy/TestDeployer.sol";
import { MockERC20 } from "../mocks/MockERC20.sol";
import { MockERC4626 } from "../mocks/MockERC4626.sol";
import { stdError } from "forge-std/StdError.sol";
import { console } from "forge-std/console.sol";

/// MTH-H1: FractionalReserveLogic.divest does `loaned -= divestAmount` where divestAmount can include
/// unrealized ERC4626 yield -> arithmetic underflow (panic 0x11) blocks large burns / borrows.
contract MTH_H1_Test is TestDeployer {
    address user;
    address borrower;
    MockERC4626 frVault;

    uint256 constant RESERVE = 20_000e6;
    uint256 constant USER_MINT = 100_000e6;

    function useMockBackingNetwork() internal pure override returns (bool) {
        return true;
    }

    function setUp() public {
        _deployCapTestEnvironment();
        _initTestVaultLiquidity(usdVault);

        user = makeAddr("mth_h1_user");
        borrower = makeAddr("mth_h1_borrower");

        vm.prank(env.users.access_control_admin);
        IAccessControl(env.infra.accessControl).grantAccess(cUSD.borrow.selector, address(cUSD), borrower);

        // user mints cUSD with USDT
        vm.startPrank(user);
        _initTestUserMintCapToken(usdVault, address(usdt), user, USER_MINT);
        vm.stopPrank();

        // zero-rate mock vault: yield only via explicit donation
        frVault = new MockERC4626(address(usdt), 0, "FR USDT", "frUSDT");

        vm.startPrank(env.users.vault_config_admin);
        cUSD.setReserve(address(usdt), RESERVE);
        cUSD.setFractionalReserveVault(address(usdt), address(frVault));
        cUSD.investAll(address(usdt));
        vm.stopPrank();
    }

    function _loaned() internal view returns (uint256) {
        // position principal == assets held by FR vault before donation
        return usdt.balanceOf(address(frVault));
    }

    function _donateYield(uint256 amount) internal {
        MockERC20(address(usdt)).mint(address(frVault), amount);
    }

    function _sizeBurn(uint256 target) internal view returns (uint256) {
        uint256 fullIn = cUSD.balanceOf(user);
        (uint256 fullOut, uint256 fullFee) = cUSD.getBurnAmount(address(usdt), fullIn);
        return fullIn * target / (fullOut + fullFee);
    }

    function _controlBurn(uint256 amountIn, uint256 out, uint256 loaned) internal {
        cUSD.realizeInterest(address(usdt));
        _logState("after realizeInterest:");
        uint256 posAfter = frVault.convertToAssets(frVault.balanceOf(address(cUSD)));
        console.log("  residual over loaned  ", posAfter > loaned ? posAfter - loaned : 0);
        uint256 before = usdt.balanceOf(user);
        vm.prank(user);
        try cUSD.burn(address(usdt), amountIn, 0, user, block.timestamp + 1 hours) returns (uint256 got) {
            console.log("burn WITH realizeInterest succeeded, out:", got);
            assertEq(usdt.balanceOf(user) - before, got);
            assertEq(got, out);
        } catch (bytes memory err) {
            console.log("burn WITH realizeInterest still reverted (1-wei residual case)");
            assertEq(keccak256(err), keccak256(stdError.arithmeticError), "residual underflow");
            assertGt(posAfter, loaned, "residual > loaned");
        }
    }

    function _logState(string memory tag) internal view {
        uint256 shares = frVault.balanceOf(address(cUSD));
        console.log(tag);
        console.log("  cUSD liquid USDT      ", usdt.balanceOf(address(cUSD)));
        console.log("  FR position value     ", frVault.convertToAssets(shares));
        console.log("  availableBalance      ", cUSD.availableBalance(address(usdt)));
        console.log("  claimableInterest     ", cUSD.claimableInterest(address(usdt)));
    }

    function test_burn_underflows_with_unrealized_yield() public {
        uint256 loaned = _loaned();
        uint256 balance = usdt.balanceOf(address(cUSD));
        assertEq(balance, RESERVE, "reserve kept liquid");
        uint256 yield_ = loaned / 100; // 1% yield
        _donateYield(yield_);
        console.log("loaned (principal)      ", loaned);
        console.log("donated yield           ", yield_);
        _logState("after yield, before burn:");

        // size the burn so that loaned < need < position value (withdraw branch)
        uint256 amountIn = _sizeBurn(loaned + yield_ / 2);
        (uint256 out, uint256 fee) = cUSD.getBurnAmount(address(usdt), amountIn);
        uint256 need = out + fee;
        uint256 positionValue = frVault.convertToAssets(frVault.balanceOf(address(cUSD)));
        console.log("burn cUSD amountIn      ", amountIn);
        console.log("burn needs (out+fee)    ", need);
        console.log("max safe burn (loaned+bal-reserve)", loaned + balance - RESERVE);

        // preconditions: burn is fully covered by accounting and real liquidity
        assertGt(need, loaned + balance - RESERVE, "needs more than principal");
        assertLe(need + RESERVE - balance, positionValue, "withdraw branch: position covers divestAmount");
        assertGe(cUSD.availableBalance(address(usdt)), need, "availableBalance covers burn");
        assertGe(balance + positionValue, need, "real liquidity covers burn");

        uint256 snap = vm.snapshotState();

        // Impact: burn reverts with arithmetic underflow (panic 0x11)
        vm.prank(user);
        vm.expectRevert(stdError.arithmeticError);
        cUSD.burn(address(usdt), amountIn, 0, user, block.timestamp + 1 hours);
        console.log("burn WITHOUT realizeInterest: reverted with panic 0x11");

        // Control: realize interest first, then the same burn
        vm.revertToState(snap);
        _controlBurn(amountIn, out, loaned);
    }

    function test_redeemAll_branch_underflows() public {
        // burn so large that previewWithdraw(divestAmount) > shares -> redeem-all branch, redeemed > loaned
        uint256 loaned = _loaned();
        uint256 yield_ = 100e6; // small yield
        _donateYield(yield_);
        uint256 amountIn = cUSD.balanceOf(user);
        (uint256 out, uint256 fee) = cUSD.getBurnAmount(address(usdt), amountIn);
        uint256 need = out + fee;
        uint256 positionValue = frVault.convertToAssets(frVault.balanceOf(address(cUSD)));
        uint256 balance = usdt.balanceOf(address(cUSD));
        console.log("loaned                  ", loaned);
        console.log("position value          ", positionValue);
        console.log("divestAmount requested  ", need + RESERVE - balance);
        assertGt(need + RESERVE - balance, positionValue, "redeem-all branch");
        assertGe(cUSD.availableBalance(address(usdt)), need);

        vm.prank(user);
        vm.expectRevert(stdError.arithmeticError);
        cUSD.burn(address(usdt), amountIn, 0, user, block.timestamp + 1 hours);
    }

    function test_agent_borrow_underflows_with_unrealized_yield() public {
        uint256 loaned = _loaned();
        _donateYield(loaned / 100);
        uint256 borrowAmt = loaned + 5_000e6; // > loaned + balance - reserve (= loaned)
        assertGe(cUSD.availableBalance(address(usdt)), borrowAmt);
        console.log("borrow amount           ", borrowAmt);
        console.log("loaned                  ", loaned);

        uint256 snap = vm.snapshotState();
        vm.prank(borrower);
        vm.expectRevert(stdError.arithmeticError);
        cUSD.borrow(address(usdt), borrowAmt, borrower);

        vm.revertToState(snap);
        cUSD.realizeInterest(address(usdt));
        vm.prank(borrower);
        try cUSD.borrow(address(usdt), borrowAmt, borrower) {
            assertEq(usdt.balanceOf(borrower), borrowAmt);
            console.log("borrow WITH realizeInterest succeeded");
        } catch (bytes memory err) {
            console.log("borrow WITH realizeInterest still reverted (residual)");
            assertEq(keccak256(err), keccak256(stdError.arithmeticError));
        }
    }
}
