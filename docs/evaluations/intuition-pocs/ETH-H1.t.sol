// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.29;

// ETH-H1: a partially filled Slipstream exactInput leaves the unspent WETH / tokenIn frozen in
// TrustSwapAndBridgeRouter (no refund, no sweep, no admin).
//
// No Base RPC is available, so the router's compile-time-constant dependencies (WETH, TRUST, USDC,
// Slipstream SwapRouter, CLFactory, Quoter, MetaERC20Hub) are replaced with mocks via vm.etch at the
// exact constant addresses. The protocol contract itself is unmodified.
//
// MODELLED BEHAVIOUR (partial fill): the mock SwapRouter reproduces what Uniswap-v3 / Slipstream does
// when a CL pool runs out of in-range liquidity before amountIn is consumed:
//  * SwapRouter.exactInput -> exactInputInternal passes sqrtPriceLimitX96 = 0, which is replaced by
//    MIN_SQRT_RATIO+1 / MAX_SQRT_RATIO-1 (the extreme price).
//  * Pool.swap loops `while (amountSpecifiedRemaining != 0 && sqrtPriceX96 != sqrtPriceLimitX96)`;
//    when liquidity is exhausted the price reaches the limit and the loop exits with
//    amountSpecifiedRemaining > 0. amount0/amount1 are computed from the consumed part only.
//  * The pool calls back swapCallback with the consumed delta; the router `pay`s exactly that amount
//    from the payer (here: TrustSwapAndBridgeRouter) via transferFrom.
//  * exactInput only checks `amountOut >= amountOutMinimum`; there is no check that all of amountIn was
//    spent (only the exactOutput variants check the received amount).
// The quoter runs the same swap simulation, so a frontend-derived minTrustOut is satisfied by the
// partial-fill output.
pragma abicoder v2;

import { Test } from "forge-std/src/Test.sol";
import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

import { TrustSwapAndBridgeRouter } from "contracts/TrustSwapAndBridgeRouter.sol";
import { ISlipstreamSwapRouter } from "contracts/interfaces/external/aerodrome/ISlipstreamSwapRouter.sol";
import { FinalityState } from "contracts/interfaces/external/metalayer/IMetaERC20Hub.sol";

contract H1MockERC20 {
    string public name;
    string public symbol;
    uint8 public decimals;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        totalSupply += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract H1MockWETH is H1MockERC20 {
    function deposit() public payable {
        balanceOf[msg.sender] += msg.value;
        totalSupply += msg.value;
    }

    function withdraw(uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        totalSupply -= amount;
        payable(msg.sender).transfer(amount);
    }

    receive() external payable {
        deposit();
    }
}

/// @dev Uniswap-v3 / Slipstream SwapRouter whose pool hits the price limit after consuming
///      `fillBps` of amountIn (fillBps = 10_000 means full fill). Price: 1 tokenIn -> `rate` TRUST.
contract PartialFillSwapRouter {
    uint256 public fillBps; // storage slot 0
    uint256 public rate; // storage slot 1

    function configure(uint256 _fillBps, uint256 _rate) external {
        fillBps = _fillBps;
        rate = _rate;
    }

    function exactInput(ISlipstreamSwapRouter.ExactInputParams calldata params) external returns (uint256 amountOut) {
        require(block.timestamp <= params.deadline, "Transaction too old");
        bytes calldata path = params.path;
        address tokenIn = address(bytes20(path[:20]));
        address tokenOut = address(bytes20(path[path.length - 20:]));

        // Pool.swap stops at sqrtPriceLimitX96: only `consumed` of amountIn is used.
        uint256 consumed = params.amountIn * fillBps / 10_000;
        amountOut = consumed * rate / 1e18;

        // swapCallback -> pay(tokenIn, payer = msg.sender, pool, consumed): only the consumed delta is pulled.
        IERC20(tokenIn).transferFrom(msg.sender, address(this), consumed);
        H1MockERC20(tokenOut).mint(params.recipient, amountOut);

        // The only output check in SwapRouter.exactInput.
        require(amountOut >= params.amountOutMinimum, "Too little received");
    }
}

/// @dev CLQuoter simulating the same partial-fill swap (the real QuoterV2 runs pool.swap and reverts with
///      the result, so it reports the partial-fill output instead of reverting).
contract PartialFillQuoter {
    uint256 public fillBps;
    uint256 public rate;

    function configure(uint256 _fillBps, uint256 _rate) external {
        fillBps = _fillBps;
        rate = _rate;
    }

    function quoteExactInput(
        bytes memory,
        uint256 amountIn
    )
        external
        view
        returns (uint256 amountOut, uint160[] memory, uint32[] memory, uint256)
    {
        amountOut = (amountIn * fillBps / 10_000) * rate / 1e18;
    }
}

contract H1MockCLFactory {
    function getPool(address, address, int24) external pure returns (address) {
        return address(0xBEEF); // every pool in the path exists
    }
}

contract H1MockMetaERC20Hub {
    uint256 public constant BRIDGE_FEE = 0.001 ether;
    uint256 public counter;

    function quoteTransferRemote(uint32, bytes32, uint256) external pure returns (uint256) {
        return BRIDGE_FEE;
    }

    function transferRemote(
        uint32,
        bytes32,
        uint256 amount,
        uint256,
        FinalityState
    )
        external
        payable
        returns (bytes32)
    {
        require(msg.value >= BRIDGE_FEE, "fee");
        // Escrow the TRUST like the real hub (pulls with the allowance the router granted).
        IERC20(0x6cd905dF2Ed214b22e0d48FF17CD4200C1C6d8A3).transferFrom(msg.sender, address(this), amount);
        return keccak256(abi.encode(++counter));
    }
}

contract ETH_H1_Test is Test {
    address constant TRUST = 0x6cd905dF2Ed214b22e0d48FF17CD4200C1C6d8A3;
    address payable constant WETH = payable(0x4200000000000000000000000000000000000006);
    address constant USDC = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;

    TrustSwapAndBridgeRouter router;
    PartialFillSwapRouter swapRouter;
    H1MockMetaERC20Hub hub;
    PartialFillQuoter quoter;

    address victim = makeAddr("victim");
    address other = makeAddr("other");

    uint256 constant FEE = 0.001 ether;
    uint256 constant RATE = 1000e18; // 1 tokenIn -> 1000 TRUST

    function setUp() public {
        vm.etch(TRUST, address(new H1MockERC20()).code);
        vm.etch(USDC, address(new H1MockERC20()).code);
        vm.etch(WETH, address(new H1MockWETH()).code);

        router = new TrustSwapAndBridgeRouter();
        vm.etch(router.slipstreamSwapRouter(), address(new PartialFillSwapRouter()).code);
        vm.etch(address(router.slipstreamFactory()), address(new H1MockCLFactory()).code);
        vm.etch(address(router.metaERC20Hub()), address(new H1MockMetaERC20Hub()).code);
        vm.etch(router.slipstreamQuoter(), address(new PartialFillQuoter()).code);
        quoter = PartialFillQuoter(router.slipstreamQuoter());

        swapRouter = PartialFillSwapRouter(router.slipstreamSwapRouter());
        hub = H1MockMetaERC20Hub(address(router.metaERC20Hub()));

        vm.deal(victim, 100 ether);
        vm.deal(other, 100 ether);
        H1MockERC20(USDC).mint(victim, 1_000_000e6);
        vm.prank(victim);
        IERC20(USDC).approve(address(router), type(uint256).max);
    }

    function _ethPath() internal pure returns (bytes memory) {
        return abi.encodePacked(WETH, int24(100), TRUST);
    }

    function _usdcPath() internal pure returns (bytes memory) {
        return abi.encodePacked(USDC, int24(100), WETH, int24(100), TRUST);
    }

    /// @dev Control: a full fill leaves nothing in the router.
    function test_control_fullFill_leavesNothing() public {
        swapRouter.configure(10_000, RATE);
        uint256 swapEth = 10 ether;
        uint256 minOut = swapEth * RATE / 1e18; // quote of a full fill

        vm.prank(victim);
        (uint256 out,) = router.swapAndBridgeWithETH{ value: swapEth + FEE }(_ethPath(), minOut, victim);

        assertEq(out, minOut);
        assertEq(IERC20(WETH).balanceOf(address(router)), 0, "no WETH left on full fill");
        assertEq(address(router).balance, 0);
        assertEq(IERC20(WETH).allowance(address(router), address(swapRouter)), 0);
    }

    /// @dev Exploit path (ETH): pool liquidity exhausted after 40% of the input; the transaction succeeds
    ///      and 6 WETH of the victim's 10 ETH stays in the router forever.
    function test_partialFill_ETH_freezesUnspentWETH() public {
        swapRouter.configure(4000, RATE); // only 40% of input can be swapped before the price limit
        quoter.configure(4000, RATE);
        uint256 swapEth = 10 ether;
        // Frontend: router.quoteExactInput returns the partial-fill output (quoter simulates the same
        // swap); user applies 1% slippage.
        uint256 quoted = router.quoteExactInput(_ethPath(), swapEth);
        assertEq(quoted, 4000e18);
        uint256 minOut = quoted * 99 / 100;

        uint256 victimEthBefore = victim.balance;
        vm.prank(victim);
        (uint256 out,) = router.swapAndBridgeWithETH{ value: swapEth + FEE }(_ethPath(), minOut, victim);

        // Swap "succeeded" and only the partial output was bridged.
        assertEq(out, quoted);
        assertEq(IERC20(TRUST).balanceOf(address(hub)), quoted);
        assertEq(victimEthBefore - victim.balance, swapEth + FEE, "victim paid the full 10 ETH + fee");

        // IMPACT: 6 WETH of the victim's input is held by the router, plus a dangling allowance.
        uint256 stuck = IERC20(WETH).balanceOf(address(router));
        assertEq(stuck, 6 ether, "unspent WETH frozen in router");
        assertEq(IERC20(WETH).allowance(address(router), address(swapRouter)), 6 ether);

        _assertNoFunctionMovesWETH(stuck);
    }

    /// @dev Exploit path (ERC20): 750k of the victim's 1M USDC stays in the router.
    function test_partialFill_ERC20_freezesUnspentTokenIn() public {
        swapRouter.configure(2500, RATE); // 25% fill
        quoter.configure(2500, RATE);
        uint256 amountIn = 1_000_000e6;
        uint256 quoted = router.quoteExactInput(_usdcPath(), amountIn);
        assertGt(quoted, 0);

        vm.prank(victim);
        (uint256 out,) =
            router.swapAndBridgeWithERC20{ value: FEE }(USDC, amountIn, _usdcPath(), quoted * 99 / 100, victim);

        assertEq(out, quoted);
        assertEq(IERC20(USDC).balanceOf(victim), 0, "victim's whole amountIn was taken");
        assertEq(IERC20(USDC).balanceOf(address(router)), 750_000e6, "unspent USDC frozen in router");

        // Later activity with a full fill does not release it either.
        swapRouter.configure(10_000, RATE);
        H1MockERC20(USDC).mint(other, 1000e6);
        vm.startPrank(other);
        IERC20(USDC).approve(address(router), type(uint256).max);
        router.swapAndBridgeWithERC20{ value: FEE }(USDC, 1000e6, _usdcPath(), 0, other);
        vm.stopPrank();
        assertEq(IERC20(USDC).balanceOf(address(router)), 750_000e6, "still frozen");
    }

    /// @dev Exercises every state-changing entry point of the router (it has no receive/fallback,
    ///      no owner, no sweep/rescue/withdraw) and shows none of them moves the stuck WETH out.
    function _assertNoFunctionMovesWETH(uint256 stuck) internal {
        swapRouter.configure(10_000, RATE);

        // 1. Victim (or anyone) does another ETH swap: only its own amountIn is pulled.
        vm.prank(other);
        router.swapAndBridgeWithETH{ value: 1 ether + FEE }(_ethPath(), 0, other);
        assertEq(IERC20(WETH).balanceOf(address(router)), stuck);

        // 2. ERC20 path with tokenIn = WETH and a fresh amountIn: pulls amountIn from caller, swaps exactly amountIn.
        vm.startPrank(victim);
        H1MockWETH(WETH).deposit{ value: 1 ether }();
        IERC20(WETH).approve(address(router), 1 ether);
        router.swapAndBridgeWithERC20{ value: FEE }(WETH, 1 ether, _ethPath(), 0, victim);
        vm.stopPrank();
        assertEq(IERC20(WETH).balanceOf(address(router)), stuck);

        // 3. bridgeTrust only moves TRUST pulled from the caller.
        H1MockERC20(TRUST).mint(victim, 1e18);
        vm.startPrank(victim);
        IERC20(TRUST).approve(address(router), 1e18);
        router.bridgeTrust{ value: FEE }(1e18, victim);
        vm.stopPrank();
        assertEq(IERC20(WETH).balanceOf(address(router)), stuck);

        // 4. Quote functions (non-view quoteExactInput just try/catches the quoter).
        router.quoteExactInput(_ethPath(), 1 ether);
        assertEq(IERC20(WETH).balanceOf(address(router)), stuck);

        // 5. No sweep/rescue/withdraw/owner selector exists: low-level calls revert (no fallback).
        bytes4[6] memory sels = [
            bytes4(keccak256("sweepToken(address,uint256,address)")),
            bytes4(keccak256("rescueTokens(address,address,uint256)")),
            bytes4(keccak256("withdraw(address,uint256)")),
            bytes4(keccak256("refund()")),
            bytes4(keccak256("owner()")),
            bytes4(keccak256("unwrapWETH9(uint256,address)"))
        ];
        for (uint256 i; i < sels.length; i++) {
            (bool ok,) = address(router).call(abi.encodeWithSelector(sels[i], WETH, stuck, victim));
            assertFalse(ok, "unexpected recovery function");
        }
        assertEq(IERC20(WETH).balanceOf(address(router)), stuck, "WETH permanently frozen");
    }
}
