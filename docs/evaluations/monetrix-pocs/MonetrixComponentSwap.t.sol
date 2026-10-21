// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "./MonetrixProtocolInvariants.t.sol";

/// @notice INV-14: governor component swaps (setRedeemEscrow / setYieldEscrow) during live operation.
///         The swap itself is a documented Governor action; the property under test is that pending
///         obligations survive it (no stranded redemption, no stranded yield, backing not lost).
contract SwapHandler is MonetrixHandler {
    address public acl;
    uint256 public v_backingLostOnSwap;
    uint256 public strandedYield;

    constructor(
        address[] memory addrs,
        address _operator,
        address _admin,
        address _foundation,
        address[] memory _actors,
        address _acl
    ) MonetrixHandler(addrs, _operator, _admin, _foundation, _actors) {
        acl = _acl;
    }

    function governor_swapRedeemEscrow() external {
        int256 b = accountant.totalBackingSigned();
        vm.startPrank(admin);
        RedeemEscrow ne = RedeemEscrow(
            address(
                new ERC1967Proxy(
                    address(new RedeemEscrow()),
                    abi.encodeCall(RedeemEscrow.initialize, (address(usdc), address(vault), acl))
                )
            )
        );
        vault.setRedeemEscrow(address(ne));
        vm.stopPrank();
        redeemEscrow = ne;
        if (accountant.totalBackingSigned() < b) v_backingLostOnSwap++;
        calls["swapRedeem"]++;
    }

    function governor_swapYieldEscrow() external {
        strandedYield += yieldEscrow.balance();
        vm.startPrank(admin);
        YieldEscrow ne = YieldEscrow(
            address(
                new ERC1967Proxy(
                    address(new YieldEscrow()),
                    abi.encodeCall(YieldEscrow.initialize, (address(usdc), address(vault), acl))
                )
            )
        );
        vault.setYieldEscrow(address(ne));
        vm.stopPrank();
        yieldEscrow = ne;
        calls["swapYield"]++;
    }
}

contract MonetrixComponentSwapInvariants is SimulatorBase {
    SwapHandler internal h;

    function setUp() public {
        setUpSimulator();
        PrecompileLib.TokenInfo memory usdcInfo = PrecompileLib.TokenInfo({
            name: "USDC",
            spots: new uint64[](0),
            deployerTradingFeeShare: 0,
            deployer: address(0),
            evmContract: address(usdc),
            szDecimals: 8,
            weiDecimals: 8,
            evmExtraWeiDecimals: -2
        });
        hyperCore.registerTokenInfo(0, usdcInfo);
        MockCoreDepositWallet w = new MockCoreDepositWallet(address(usdc));
        vm.etch(HLConstants.CORE_DEPOSIT_WALLET, address(w).code);
        vm.startPrank(admin);
        accountant.setMinSettlementInterval(1 hours);
        accountant.initializeSettlement();
        vm.stopPrank();

        address[] memory actors = new address[](4);
        actors[0] = address(0xA11CE);
        actors[1] = address(0xB0B);
        actors[2] = address(0xCAF1);
        actors[3] = address(0xBAD);
        address[] memory a = new address[](10);
        a[0] = address(usdc);
        a[1] = address(usdm);
        a[2] = address(susdm);
        a[3] = address(unstakeEscrow);
        a[4] = address(vault);
        a[5] = address(accountant);
        a[6] = address(redeemEscrow);
        a[7] = address(yieldEscrow);
        a[8] = address(insurance);
        a[9] = address(config);
        h = new SwapHandler(a, operator, admin, foundation, actors, address(acl));
        targetContract(address(h));
    }

    function invariant_INV14_redeemObligationsSurviveSwap() public view {
        assertEq(MonetrixHandler(address(h)).redeemEscrow().totalOwed(), h.ghost_sumPendingRedeem(), "pending redemptions lost by escrow swap");
        assertEq(h.v_redeemClaimStuck(), 0, "funded matured redeem claim reverted");
        assertEq(h.v_backingLostOnSwap(), 0, "backing lost on swap");
    }

    function invariant_INV14_yieldNotStranded() public view {
        assertEq(h.strandedYield(), 0, "yield stranded in old YieldEscrow");
    }
}
