// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {Pool} from "allbridge-core-evm-contracts/contracts/Pool.sol";
import {PortfolioToken} from "../../contracts/PortfolioToken.sol";
import {IPool} from "../../contracts/interfaces/IPool.sol";

contract MockUSDT is ERC20 {
    constructor() ERC20("Tether USD", "USDT") {}
    function decimals() public pure override returns (uint8) { return 6; }
    function mint(address to, uint amt) external { _mint(to, amt); }
}

contract GBLH2Test is Test {
    MockUSDT usdt;
    Pool pool;
    PortfolioToken portfolio;

    address poolOwner = address(this); // deployer of Pool = owner = default stopAuthority
    address stopAuth = makeAddr("stopAuthority");
    address user = makeAddr("user");
    address lp = makeAddr("directLP");
    address attacker = makeAddr("attacker");
    address router; // this test acts as router to generate swap fees

    function setUp() public {
        usdt = new MockUSDT();
        router = address(this);
        // Pool(router, a, token, feeShareBP, balanceRatioMinBP, name, symbol)
        pool = new Pool(router, 20, ERC20(address(usdt)), 15, 1, "Allbridge USDT LP", "LP-USDT");
        pool.setStopAuthority(stopAuth);

        portfolio = new PortfolioToken("Core Yield", "CYD");
        portfolio.setPool(0, IPool(address(pool))); // as ignition/modules/PortfolioToken.ts does

        usdt.mint(user, 10_000e6);
        usdt.mint(lp, 10_000e6);
        usdt.mint(attacker, 1e6);

        vm.startPrank(user);
        usdt.approve(address(portfolio), type(uint).max);
        portfolio.deposit(10_000e6, 0);
        vm.stopPrank();

        vm.startPrank(lp);
        usdt.approve(address(pool), type(uint).max);
        pool.deposit(10_000e6);
        vm.stopPrank();

        assertGt(portfolio.balanceOf(user), 0);
        assertGt(pool.balanceOf(lp), 0);
    }

    function _stopDeposits() internal {
        vm.prank(stopAuth);
        pool.stopDeposit();
        assertEq(pool.canDeposit(), 0);
        assertEq(pool.canWithdraw(), 1);
    }

    function _donateDust() internal {
        vm.prank(attacker);
        usdt.transfer(address(portfolio), 1000); // 0.001 USDT == 1 system-precision unit
    }

    // Main impact: dust + stopDeposit => PortfolioToken exits frozen, direct LP still exits
    function test_dustBlocksPortfolioWithdrawWhileDirectLPExits() public {
        _stopDeposits();
        _donateDust();

        uint bal = portfolio.balanceOf(user);
        uint userUsdtBefore = usdt.balanceOf(user);

        vm.prank(user);
        vm.expectRevert(bytes("Pool: deposit prohibited"));
        portfolio.withdraw(bal);

        vm.prank(user);
        vm.expectRevert(bytes("Pool: deposit prohibited"));
        portfolio.subWithdraw(bal, 0);

        // even a tiny partial exit is blocked
        vm.prank(user);
        vm.expectRevert(bytes("Pool: deposit prohibited"));
        portfolio.subWithdraw(1, 0);

        assertEq(usdt.balanceOf(user), userUsdtBefore, "user got nothing");
        assertEq(portfolio.balanceOf(user), bal, "user position stuck");

        // Direct LP in the same pool, same state, exits fine
        uint lpBal = pool.balanceOf(lp);
        vm.prank(lp);
        pool.withdraw(lpBal);
        assertEq(pool.balanceOf(lp), 0);
        assertApproxEqAbs(usdt.balanceOf(lp), 10_000e6, 1e3);
    }

    // Trigger also reachable with no attacker: accrued swap-fee rewards (swaps continue while deposits stopped)
    function test_accruedRewardsAloneBlockWithdraw() public {
        _stopDeposits();
        // router-driven swap into the pool generates fees -> rewards for LP holders incl. PortfolioToken
        usdt.mint(address(pool), 1_000e6);
        pool.swapToVUsd(address(0xBEEF), 1_000e6, false);
        uint pending = portfolio.getRewardsAmount(0);
        assertGe(pending, 1000, "rewards >= 1 SP");

        uint bal = portfolio.balanceOf(user);
        vm.prank(user);
        vm.expectRevert(bytes("Pool: deposit prohibited"));
        portfolio.withdraw(bal);
        vm.prank(user);
        vm.expectRevert(bytes("Pool: deposit prohibited"));
        portfolio.subWithdraw(bal, 0);
    }

    // Control: without the dust/reward balance, withdraw works even while deposits are stopped
    function test_control_noDustWithdrawSucceeds() public {
        _stopDeposits();
        assertEq(usdt.balanceOf(address(portfolio)), 0);
        assertEq(portfolio.getRewardsAmount(0), 0);

        uint bal = portfolio.balanceOf(user);
        vm.prank(user);
        portfolio.withdraw(bal);
        assertEq(portfolio.balanceOf(user), 0);
        assertApproxEqAbs(usdt.balanceOf(user), 10_000e6, 1e3);
    }

    // Recovery: after owner startDeposit(), withdrawals work again (funds delayed, not lost)
    function test_recoveryAfterStartDeposit() public {
        _stopDeposits();
        _donateDust();

        uint bal = portfolio.balanceOf(user);
        vm.prank(user);
        vm.expectRevert(bytes("Pool: deposit prohibited"));
        portfolio.withdraw(bal);

        pool.startDeposit(); // only Pool owner
        vm.prank(user);
        portfolio.withdraw(bal);
        assertEq(portfolio.balanceOf(user), 0);
        assertApproxEqAbs(usdt.balanceOf(user), 10_000e6, 1e4);
    }
}
