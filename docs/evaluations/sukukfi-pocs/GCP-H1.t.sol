// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {ERC7575VaultUpgradeable} from "../../src/ERC7575VaultUpgradeable.sol";
import {ShareTokenUpgradeable} from "../../src/ShareTokenUpgradeable.sol";
import {WERC7575ShareToken} from "../../src/WERC7575ShareToken.sol";
import {WERC7575Vault} from "../../src/WERC7575Vault.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {Test} from "forge-std/Test.sol";
import {console} from "forge-std/console.sol";

/// Plain 6-decimal stablecoin (USDC-like): standard ERC20, no fee, no rebase. Not an in-scope contract.
contract GcpUSDC is ERC20 {
    constructor() ERC20("USD Coin", "USDC") {}

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

/// GCP-H1: totalAssets() floors (balance - reserved) at 0 while fulfillRedeem removes the full shares
/// from circulating supply. A redeem fulfilled beyond the vault's idle balance (normal after investAssets)
/// drops its shortfall out of NAV, so the next fulfilments are priced at an inflated NAV.
contract GCP_H1_Test is Test {
    GcpUSDC usdc;
    ShareTokenUpgradeable shareToken;
    ERC7575VaultUpgradeable vault;
    WERC7575ShareToken wShare;
    WERC7575Vault wVault;

    address owner = makeAddr("owner");
    address manager = makeAddr("investmentManager");
    uint256 validatorPk = uint256(keccak256("gcp-validator"));
    address validator;

    address alice = makeAddr("alice"); // redeemer 1
    address bob = makeAddr("bob"); // redeemer 2
    address carol = makeAddr("carol"); // remaining holder
    address dave = makeAddr("dave"); // depositor in the window

    function setUp() public {
        validator = vm.addr(validatorPk);
        vm.startPrank(owner);
        usdc = new GcpUSDC();

        // Settlement layer = investment target (real contracts)
        wShare = new WERC7575ShareToken("Settlement USD", "sUSD");
        wVault = new WERC7575Vault(address(usdc), wShare);
        wShare.registerVault(address(usdc), address(wVault));
        wShare.setValidator(validator);
        wShare.setKycAdmin(validator);
        wShare.setRevenueAdmin(validator);

        // Investment layer (upgradeable, behind proxies)
        ShareTokenUpgradeable stImpl = new ShareTokenUpgradeable();
        shareToken = ShareTokenUpgradeable(
            address(new ERC1967Proxy(address(stImpl), abi.encodeWithSelector(ShareTokenUpgradeable.initialize.selector, "Invest Shares", "IVS", owner)))
        );
        ERC7575VaultUpgradeable vImpl = new ERC7575VaultUpgradeable();
        vault = ERC7575VaultUpgradeable(
            address(new ERC1967Proxy(address(vImpl), abi.encodeWithSelector(ERC7575VaultUpgradeable.initialize.selector, IERC20(address(usdc)), address(shareToken), owner)))
        );
        shareToken.registerVault(address(usdc), address(vault));
        shareToken.setInvestmentManager(manager);
        shareToken.setInvestmentShareToken(address(wShare));
        vm.stopPrank();

        vm.prank(validator);
        wShare.setKycVerified(address(shareToken), true);
        _selfPermit(); // validator-signed self-allowance so withdrawFromInvestment can redeem

        // Users deposit and get fulfilled: Alice 3000, Bob 3000, Carol 4000 USDC
        _depositAndClaim(alice, 3000e6);
        _depositAndClaim(bob, 3000e6);
        _depositAndClaim(carol, 4000e6);
        assertEq(shareToken.totalSupply(), 10_000e18);
        assertEq(vault.totalAssets(), 10_000e6);

        // Manager invests most idle assets (normal use of investAssets)
        vm.prank(manager);
        vault.investAssets(9000e6);
        assertEq(usdc.balanceOf(address(vault)), 1000e6);
        assertEq(wShare.balanceOf(address(shareToken)), 9000e18);
        (, uint256 nav) = shareToken.getCirculatingSupplyAndAssets();
        assertEq(nav, 10_000e18, "NAV unchanged by investing");

        // Alice and Bob request redeems of all their shares
        vm.prank(alice);
        vault.requestRedeem(3000e18, alice, alice);
        vm.prank(bob);
        vault.requestRedeem(3000e18, bob, bob);
    }

    // ---------------------------------------------------------------- helpers

    function _depositAndClaim(address u, uint256 amt) internal {
        usdc.mint(u, amt);
        vm.startPrank(u);
        usdc.approve(address(vault), amt);
        vault.requestDeposit(amt, u, u);
        vm.stopPrank();
        vm.prank(manager);
        vault.fulfillDeposit(u, amt);
        vm.prank(u);
        vault.deposit(amt, u, u);
    }

    function _selfPermit() internal {
        address st = address(shareToken);
        uint256 deadline = block.timestamp + 365 days;
        bytes32 structHash = keccak256(
            abi.encode(keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"), st, st, type(uint256).max, wShare.nonces(st), deadline)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", wShare.DOMAIN_SEPARATOR(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(validatorPk, digest);
        wShare.permit(st, st, type(uint256).max, deadline, v, r, s);
    }

    function _claimRedeem(address u) internal returns (uint256 got) {
        uint256 shares = vault.claimableRedeemRequest(0, u);
        uint256 before = usdc.balanceOf(u);
        vm.prank(u);
        vault.redeem(shares, u, u);
        got = usdc.balanceOf(u) - before;
    }

    // ---------------------------------------------------------------- bug: fulfil both, then withdraw

    function test_GCP_H1_secondRedeemerOverpaid_remainingHolderDiluted() public {
        vm.startPrank(manager);
        uint256 aliceAssets = vault.fulfillRedeem(alice, 3000e18);
        // after the first fulfilment the vault reserve (3000) exceeds idle balance (1000); totalAssets floors at 0
        assertEq(vault.totalAssets(), 0);
        (uint256 circ, uint256 nav) = shareToken.getCirculatingSupplyAndAssets();
        console.log("after fulfil #1: circulating supply", circ / 1e18, "NAV", nav / 1e18);
        assertEq(circ, 7000e18);
        assertEq(nav, 9000e18, "shortfall of 2000 not deducted: NAV should be 7000");
        uint256 bobAssets = vault.fulfillRedeem(bob, 3000e18);
        vm.stopPrank();

        console.log("Alice assets for 3000 shares (USDC 6dp):", aliceAssets);
        console.log("Bob   assets for 3000 shares (USDC 6dp):", bobAssets);
        assertEq(aliceAssets, 3000e6, "first redeemer at fair NAV 1.0");
        assertGt(bobAssets, aliceAssets, "second redeemer gets more per share");
        assertApproxEqAbs(bobAssets, 3857_142857, 2, "3000 * 9000/7000");
        uint256 overpay = bobAssets - 3000e6;
        console.log("Bob overpayment vs fair NAV:", overpay);

        // manager now withdraws from the investment to cover the claims
        vm.prank(manager);
        vault.withdrawFromInvestment(9000e6);
        assertEq(_claimRedeem(alice), 3000e6);
        assertEq(_claimRedeem(bob), bobAssets);

        // Carol (remaining holder, 4000 shares worth 4000 USDC before) has lost exactly Bob's overpayment
        uint256 carolValue = vault.convertToAssets(4000e18);
        console.log("Carol value of 4000 shares after:", carolValue);
        assertApproxEqAbs(carolValue, 4000e6 - overpay, 2, "Carol loses Bob's excess");
        assertLt(carolValue, 4000e6);

        // realise it: Carol redeems everything
        vm.prank(carol);
        vault.requestRedeem(4000e18, carol, carol);
        vm.prank(manager);
        uint256 carolAssets = vault.fulfillRedeem(carol, 4000e18);
        assertEq(_claimRedeem(carol), carolAssets);
        console.log("Carol realised for 4000 shares:", carolAssets);
        assertApproxEqAbs(carolAssets, 3142_857143, 3);
        assertApproxEqAbs(carolAssets + overpay, 4000e6, 3, "value moved from Carol to Bob");
        assertLe(usdc.balanceOf(address(vault)), 2, "vault emptied");
    }

    // ---------------------------------------------------------------- bug: deposit in the window

    function test_GCP_H1_depositInWindowGetsFewerShares() public {
        vm.prank(manager);
        vault.fulfillRedeem(alice, 3000e18);

        usdc.mint(dave, 2000e6);
        vm.startPrank(dave);
        usdc.approve(address(vault), 2000e6);
        vault.requestDeposit(2000e6, dave, dave);
        vm.stopPrank();
        vm.prank(manager);
        uint256 daveShares = vault.fulfillDeposit(dave, 2000e6);
        console.log("Dave shares for 2000 USDC in the window (fair 2000e18):", daveShares);
        assertApproxEqAbs(daveShares, 1555_555555555555555555, 1e6, "2000 * 7000/9000");
        assertLt(daveShares, 2000e18, "depositor underpaid");
    }

    // ---------------------------------------------------------------- control: documented order

    function test_GCP_H1_control_withdrawFirst_samePrice() public {
        vm.startPrank(manager);
        vault.withdrawFromInvestment(6000e6); // cover the queue first (documented order)
        uint256 aliceAssets = vault.fulfillRedeem(alice, 3000e18);
        uint256 bobAssets = vault.fulfillRedeem(bob, 3000e18);
        vm.stopPrank();
        console.log("control Alice:", aliceAssets, "Bob:", bobAssets);
        assertEq(aliceAssets, 3000e6);
        assertEq(bobAssets, aliceAssets, "same price for both");

        // a deposit fulfilled now gets the fair amount of shares
        usdc.mint(dave, 2000e6);
        vm.startPrank(dave);
        usdc.approve(address(vault), 2000e6);
        vault.requestDeposit(2000e6, dave, dave);
        vm.stopPrank();
        vm.prank(manager);
        uint256 daveShares = vault.fulfillDeposit(dave, 2000e6);
        assertEq(daveShares, 2000e18);

        assertEq(_claimRedeem(alice), 3000e6);
        assertEq(_claimRedeem(bob), 3000e6);
        assertEq(vault.convertToAssets(4000e18), 4000e6, "Carol keeps full value");
    }

    // ---------------------------------------------------------------- skeptic note: claims paid from reserved deposits

    function test_GCP_H1_claimBeforeWithdrawSpendsPendingDeposits() public {
        // Dave has a pending (unfulfilled) deposit sitting in the vault as reserved assets
        usdc.mint(dave, 2000e6);
        vm.startPrank(dave);
        usdc.approve(address(vault), 2000e6);
        vault.requestDeposit(2000e6, dave, dave);
        vm.stopPrank();
        assertEq(usdc.balanceOf(address(vault)), 3000e6); // 1000 idle + 2000 Dave pending

        vm.prank(manager);
        vault.fulfillRedeem(alice, 3000e18);
        // Alice claims before the manager withdraws from the investment: no liquidity check, paid from Dave's reserve
        assertEq(_claimRedeem(alice), 3000e6);
        assertEq(usdc.balanceOf(address(vault)), 0);
        assertEq(vault.pendingDepositRequest(0, dave), 2000e6, "Dave's deposit still recorded as pending");

        // Dave cancels; his cancel claim cannot be paid out
        vm.prank(dave);
        vault.cancelDepositRequest(0, dave);
        vm.prank(manager);
        vault.fulfillCancelDepositRequest(dave);
        vm.prank(dave);
        vm.expectRevert();
        vault.claimCancelDepositRequest(0, dave, dave);
        console.log("Dave's 2000 USDC reserve was used to pay Alice; cancel claim reverts until manager withdraws");
    }
}
