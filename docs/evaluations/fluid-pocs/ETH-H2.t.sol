//SPDX-License-Identifier: MIT
pragma solidity ^0.8.29;

import "forge-std/Test.sol";
import "forge-std/console2.sol";

import { DexV2BaseSetup } from "../foundry/dexV2/baseSetup.t.sol";
import { FluidDexV2D3AdminModule } from "../../contracts/protocols/dexV2/dexTypes/d3/admin/main.sol";
import { FluidDexV2D3UserModule } from "../../contracts/protocols/dexV2/dexTypes/d3/core/userModule.sol";
import "../../contracts/protocols/dexV2/dexTypes/d3/other/structs.sol";

/// ETH-H2: when DexV2.settle pays out (net outflow) and the try/catch'd LIQUIDITY.operate fails,
/// main.sol:189 credits _userStoredTokenAmount[to_][token] instead of paying `to_`. The only reader/decrement
/// of that mapping (_updateSettledAmountsOnStorage, helpers.sol:62) is keyed by msg.sender of settle, and settle
/// requires an active operation, which startOperation only opens by calling back msg.sender.startOperationCallback.
/// An EOA `to_` therefore can never spend the credit.
///
/// Liquidity failure induced REALISTICALLY via utilisation: another Liquidity protocol (the fixture's
/// mockProtocol, an ordinary whitelisted borrower) borrows almost all idle USDT at Liquidity (utilisation
/// ~99.999%, under the 100% default max utilisation). The DexV2 USDT withdrawal then cannot be paid by
/// Liquidity (insufficient token balance) and LIQUIDITY.operate reverts. No admin action, no protocol change.
contract ETH_H2 is DexV2BaseSetup {
    uint256 internal constant DEX_TYPE = DEX_TYPE_D3;
    uint256 internal constant USER_MODULE_ID = 2;

    address internal eoa = makeAddr("eth_h2_eoa_recipient");

    // values passed out of callbacks
    int256 internal lastPendingUsdt;
    int256 internal lastPendingUsdc;
    uint256 internal storeClaimAmount;

    receive() external payable {}

    function setUp() public virtual override {
        super.setUp();
        deal(address(USDT), address(this), 1000 * 1e6);
        deal(address(USDC), address(this), 1000 * 1e6);
        bytes memory d_ = abi.encodeWithSelector(FluidDexV2D3AdminModule.updateUserWhitelist.selector, address(this), true);
        dexV2.operateAdmin(DEX_TYPE, ADMIN_MODULE_ID_D3, d_);
    }

    function _dexKey() internal view returns (DexKey memory) {
        return DexKey({ token0: address(USDT), token1: address(USDC), fee: 100, tickSpacing: 1, controller: address(0) });
    }

    function _storedAmount(address user_, address token_) internal view returns (uint256) {
        // DexV2BaseSlotsLink.DEX_V2_USER_STORED_TOKEN_AMOUNT_MAPPING_SLOT = 2; triple mapping (BASE_SLOT, user, token)
        bytes32 s1_ = keccak256(abi.encode(BASE_SLOT, uint256(2)));
        bytes32 s2_ = keccak256(abi.encode(bytes32(uint256(uint160(user_))), s1_));
        bytes32 s3_ = keccak256(abi.encode(bytes32(uint256(uint160(token_))), s2_));
        uint256 viaHelper_ = dexV2.readFromStorage(s3_);
        assert(viaHelper_ == uint256(vm.load(address(dexV2), s3_)));
        return viaHelper_;
    }

    // ---------------- callbacks (run inside startOperation) ----------------

    function cbInitAndDeposit() public returns (bytes memory) {
        DexKey memory k_ = _dexKey();
        dexV2.operate(DEX_TYPE, USER_MODULE_ID, abi.encodeWithSelector(
            FluidDexV2D3UserModule.initialize.selector, InitializeParams({ dexKey: k_, sqrtPriceX96: (1 << 96) })));
        DepositParams memory p_ = DepositParams({
            dexKey: k_, tickLower: -100, tickUpper: 100, positionSalt: bytes32("0x1"),
            amount0: 100 * 1e6, amount1: 100 * 1e6, amount0Min: 0, amount1Min: 0
        });
        dexV2.operate(DEX_TYPE, USER_MODULE_ID, abi.encodeWithSelector(FluidDexV2D3UserModule.deposit.selector, p_));
        int256 ps0_ = _getPendingSupply(address(this), address(USDT));
        int256 ps1_ = _getPendingSupply(address(this), address(USDC));
        dexV2.settle(address(USDT), ps0_, 0, 0, address(this), true);
        dexV2.settle(address(USDC), ps1_, 0, 0, address(this), true);
        return "";
    }

    /// withdraw the whole position and settle both tokens with to_ = EOA
    function cbWithdrawToEoa() public returns (bytes memory) {
        DexKey memory k_ = _dexKey();
        WithdrawParams memory w_ = WithdrawParams({
            dexKey: k_, tickLower: -100, tickUpper: 100, positionSalt: bytes32("0x1"),
            amount0: 100 * 1e6, amount1: 100 * 1e6, amount0Min: 0, amount1Min: 0
        });
        dexV2.operate(DEX_TYPE, USER_MODULE_ID, abi.encodeWithSelector(FluidDexV2D3UserModule.withdraw.selector, w_));
        lastPendingUsdt = _getPendingSupply(address(this), address(USDT));
        lastPendingUsdc = _getPendingSupply(address(this), address(USDC));
        require(lastPendingUsdt < 0 && lastPendingUsdc < 0, "withdraw produced no payout");
        dexV2.settle(address(USDT), lastPendingUsdt, 0, 0, eoa, false);
        dexV2.settle(address(USDC), lastPendingUsdc, 0, 0, eoa, false);
        return "";
    }

    /// try to withdraw again from the (now empty) position
    function cbWithdrawAgain() public returns (bytes memory) {
        DexKey memory k_ = _dexKey();
        WithdrawParams memory w_ = WithdrawParams({
            dexKey: k_, tickLower: -100, tickUpper: 100, positionSalt: bytes32("0x1"),
            amount0: 100 * 1e6, amount1: 100 * 1e6, amount0Min: 0, amount1Min: 0
        });
        bytes memory r_ = dexV2.operate(DEX_TYPE, USER_MODULE_ID, abi.encodeWithSelector(FluidDexV2D3UserModule.withdraw.selector, w_));
        (againAmount0, againAmount1, , , againLiquidity) = abi.decode(r_, (uint256, uint256, uint256, uint256, uint256));
        return "";
    }

    uint256 internal againAmount0;
    uint256 internal againAmount1;
    uint256 internal againLiquidity;

    /// router (msg.sender of the original withdraw) tries to spend the stored amount on the EOA's behalf
    function cbRouterUnstore() public returns (bytes memory) {
        dexV2.settle(address(USDT), 0, 0, -int256(storeClaimAmount), eoa, false);
        return "";
    }

    // ---------------- helpers ----------------

    function _depositPosition() internal {
        dexV2.startOperation(abi.encodeWithSelector(this.cbInitAndDeposit.selector));
        assertEq(USDT.balanceOf(address(dexV2)), 0, "dexV2 holds no idle USDT (forces Liquidity path)");
    }

    /// ordinary usage: another protocol borrows nearly all idle USDT at Liquidity
    function _drainUsdtUtilisation() internal returns (uint256 borrowed_) {
        uint256 liqBal_ = USDT.balanceOf(address(liquidity));
        borrowed_ = liqBal_ - 10 * 1e6; // leave 10 USDT idle
        _borrow(mockProtocol, address(USDT), alice, borrowed_);
        assertEq(USDT.balanceOf(address(liquidity)), 10 * 1e6, "Liquidity left with 10 USDT idle");
    }

    // ---------------- tests ----------------

    function test_ETH_H2_withdrawToEoaStrandedWhenLiquidityFails() public {
        _depositPosition();
        uint256 borrowed_ = _drainUsdtUtilisation();
        console2.log("USDT borrowed by other protocol (utilisation)", borrowed_);

        uint256 eoaUsdtBefore_ = USDT.balanceOf(eoa);
        uint256 eoaUsdcBefore_ = USDC.balanceOf(eoa);
        assertEq(_storedAmount(eoa, address(USDT)), 0);

        // the whole operation SUCCEEDS
        dexV2.startOperation(abi.encodeWithSelector(this.cbWithdrawToEoa.selector));

        uint256 usdtOwed_ = uint256(-lastPendingUsdt);
        uint256 usdcOwed_ = uint256(-lastPendingUsdc);
        console2.log("USDT owed to EOA by withdraw", usdtOwed_);
        console2.log("USDC owed to EOA by withdraw", usdcOwed_);
        assertGt(usdtOwed_, 90 * 1e6);

        // EOA received nothing in USDT; the amount sits in _userStoredTokenAmount[eoa][USDT]
        assertEq(USDT.balanceOf(eoa) - eoaUsdtBefore_, 0, "EOA got no USDT");
        assertEq(_storedAmount(eoa, address(USDT)), usdtOwed_, "payout credited to stored amount of EOA");
        console2.log("_userStoredTokenAmount[eoa][USDT]", _storedAmount(eoa, address(USDT)));
        // USDC leg (Liquidity healthy) paid the EOA directly in the same tx (in-tx control)
        assertEq(USDC.balanceOf(eoa) - eoaUsdcBefore_, usdcOwed_, "USDC leg paid directly");
        assertEq(_storedAmount(eoa, address(USDC)), 0);

        // position was debited: withdrawing again yields nothing (liquidity already removed)
        againAmount0 = type(uint256).max;
        dexV2.startOperation(abi.encodeWithSelector(this.cbWithdrawAgain.selector));
        assertEq(againAmount0, 0, "position USDT already debited");
        assertEq(againAmount1, 0, "position USDC already debited");
        assertEq(againLiquidity, 0, "no liquidity left in position");

        // EOA cannot open an operation (startOperation calls back msg.sender.startOperationCallback; EOA has no code)
        assertEq(eoa.code.length, 0);
        vm.prank(eoa);
        vm.expectRevert();
        dexV2.startOperation(abi.encodeWithSelector(this.cbRouterUnstore.selector));

        // EOA cannot call settle directly (operation not active)
        vm.prank(eoa);
        vm.expectRevert();
        dexV2.settle(address(USDT), 0, 0, -int256(usdtOwed_), eoa, false);

        // the router that executed the withdraw cannot release it either (stored amount is keyed by msg.sender)
        storeClaimAmount = usdtOwed_;
        vm.expectRevert();
        dexV2.startOperation(abi.encodeWithSelector(this.cbRouterUnstore.selector));

        // even after utilisation normalises, nothing pays the EOA; balance stays stranded
        vm.warp(block.timestamp + 30 days);
        assertEq(USDT.balanceOf(eoa), eoaUsdtBefore_, "EOA still has no USDT");
        assertEq(_storedAmount(eoa, address(USDT)), usdtOwed_, "still stranded");
    }

    function test_ETH_H2_control_liquidityHealthyPaysEoa() public {
        _depositPosition();
        uint256 eoaUsdtBefore_ = USDT.balanceOf(eoa);
        dexV2.startOperation(abi.encodeWithSelector(this.cbWithdrawToEoa.selector));
        uint256 usdtOwed_ = uint256(-lastPendingUsdt);
        console2.log("control: USDT paid to EOA", USDT.balanceOf(eoa) - eoaUsdtBefore_);
        assertEq(USDT.balanceOf(eoa) - eoaUsdtBefore_, usdtOwed_, "EOA paid directly");
        assertEq(_storedAmount(eoa, address(USDT)), 0, "nothing stored");
    }
}
