// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../../contracts/automatedTrigger/AutomationMaster.sol";
import "../../contracts/automatedTrigger/Bracket.sol";
import "../../contracts/automatedTrigger/StopLimit.sol";
import "../../contracts/automatedTrigger/OracleLess.sol";

contract MToken {
    string public name;
    string public symbol;
    uint8 public decimals;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    constructor(string memory n, uint8 d) { name = n; symbol = n; decimals = d; }

    function mint(address to, uint256 a) external { balanceOf[to] += a; totalSupply += a; }
    function approve(address s, uint256 a) external returns (bool) { allowance[msg.sender][s] = a; return true; }
    function transfer(address to, uint256 a) external returns (bool) {
        balanceOf[msg.sender] -= a; balanceOf[to] += a; return true;
    }
    function transferFrom(address f, address to, uint256 a) external returns (bool) {
        if (allowance[f][msg.sender] != type(uint256).max) allowance[f][msg.sender] -= a;
        balanceOf[f] -= a; balanceOf[to] += a; return true;
    }
}

/// honest fixed-price oracle, USD price in 1e8 terms
contract MOracle {
    uint256 public price;
    address public underlying;
    constructor(address u, uint256 p) { underlying = u; price = p; }
    function currentValue() external view returns (uint256) { return price; }
    function updatePrice(bytes[] calldata) external payable returns (uint256) { return price; }
    function getUpdateFee(bytes[] calldata) external pure returns (uint256) { return 0; }
}

/// Stand-in for a whitelisted router whose calldata lets the caller choose where the output goes
/// (e.g. multi-command routers). Here: pull tokenIn from the order contract, pay `outAmt` tokenOut back,
/// everything else goes to the filler.
contract SkimRouter {
    function swap(MToken tokenIn, uint256 amountIn, MToken tokenOut, uint256 outAmt, address filler) external {
        tokenIn.transferFrom(msg.sender, filler, amountIn);
        if (outAmt > 0) tokenOut.transferFrom(filler, msg.sender, outAmt);
    }
}

contract MTH_H1_Test is Test {
    AutomationMaster master;
    Bracket bracket;
    StopLimit stopLimit;
    OracleLess oracleLess;
    SkimRouter router;

    MToken meme;  // $0.00001, 18 dec (PEPE-like)
    MToken wbtc;  // $100,000, 8 dec
    MToken usdc;  // $1, 6 dec  (control)
    MToken weth;  // $3,000, 18 dec (control)

    uint256 constant MEME_PRICE = 1000;        // $0.00001 in 1e8
    uint256 constant WBTC_PRICE = 100_000e8;   // $100,000
    uint256 constant USDC_PRICE = 1e8;
    uint256 constant WETH_PRICE = 3000e8;

    address owner = makeAddr("owner");
    address user = makeAddr("user");
    address filler = makeAddr("filler");
    uint256 constant ORDER_FEE = 0.0001 ether;

    function setUp() public {
        meme = new MToken("MEME", 18);
        wbtc = new MToken("WBTC", 8);
        usdc = new MToken("USDC", 6);
        weth = new MToken("WETH", 18);

        vm.startPrank(owner);
        master = new AutomationMaster(owner);
        IERC20[] memory toks = new IERC20[](4);
        toks[0] = IERC20(address(meme));
        toks[1] = IERC20(address(wbtc));
        toks[2] = IERC20(address(usdc));
        toks[3] = IERC20(address(weth));
        IPythRelay[] memory oras = new IPythRelay[](4);
        oras[0] = IPythRelay(address(new MOracle(address(meme), MEME_PRICE)));
        oras[1] = IPythRelay(address(new MOracle(address(wbtc), WBTC_PRICE)));
        oras[2] = IPythRelay(address(new MOracle(address(usdc), USDC_PRICE)));
        oras[3] = IPythRelay(address(new MOracle(address(weth), WETH_PRICE)));
        master.registerOracle(toks, oras);
        master.setMinOrderSize(25e8);
        master.setMaxPendingOrders(150);
        bracket = new Bracket(IAutomationMaster(address(master)), IPermit2(address(0)), owner);
        stopLimit = new StopLimit(IAutomationMaster(address(master)), IBracket(address(bracket)), IPermit2(address(0)), owner);
        oracleLess = new OracleLess(IAutomationMaster(address(master)), IPermit2(address(0)), owner);
        master.registerSubKeepers(IStopLimit(address(stopLimit)), IBracket(address(bracket)), IOracleLess(address(oracleLess)));
        master.setOrderFee(ORDER_FEE);
        master.whitelistTargetSetter(owner, true);
        router = new SkimRouter();
        address[] memory targets = new address[](1);
        targets[0] = address(router);
        master.whitelistTargets(targets);
        vm.stopPrank();

        vm.deal(user, 1 ether);
        vm.prank(filler);
        wbtc.approve(address(router), type(uint256).max);
        vm.prank(filler);
        weth.approve(address(router), type(uint256).max);
    }

    function _fill(MToken tIn, uint256 amountIn, MToken tOut, uint256 outAmt) internal {
        (bool needed, bytes memory performData) = bracket.checkUpkeep("");
        assertTrue(needed, "order in range");
        IAutomation.MasterUpkeepData memory d = abi.decode(performData, (IAutomation.MasterUpkeepData));
        d.target = address(router);
        d.txData = abi.encodeCall(SkimRouter.swap, (tIn, amountIn, tOut, outAmt, filler));
        vm.prank(filler);
        bracket.performUpkeep(abi.encode(d));
    }

    function test_MTH_H1_memeToWbtc_totalLoss() public {
        // user sells 100,000,000 MEME (= $1,000) for WBTC, 1% slippage, take-profit if MEME/WBTC rises,
        // stop-loss if it falls (in the protocol's 1e8 rate units)
        uint256 amountIn = 100_000_000e18;
        uint256 fairOut = amountIn * MEME_PRICE * 1e8 / (WBTC_PRICE * 1e18); // in WBTC wei (8 dec)
        emit log_named_decimal_uint("fair WBTC out (oracle, full precision)", fairOut, 8);
        assertEq(fairOut, 1_000_000); // 0.01 WBTC = $1,000

        uint256 rate = master.getExchangeRate(IERC20(address(meme)), IERC20(address(wbtc)));
        uint256 minOut = master.getMinAmountReceived(amountIn, IERC20(address(meme)), IERC20(address(wbtc)), 100);
        emit log_named_uint("getExchangeRate(MEME,WBTC) [1e8 units, true = 0.01]", rate);
        emit log_named_uint("getMinAmountReceived (1% slippage) [WBTC wei]", minOut);
        assertEq(rate, 0, "rate truncated to 0");
        assertEq(minOut, 0, "min out is 0");

        meme.mint(user, amountIn);
        vm.startPrank(user);
        meme.approve(address(bracket), amountIn);
        // takeProfit = 2 (rate rises), stopPrice = 0 (rate falls) - the finest triggers expressible
        bracket.createOrder{value: ORDER_FEE}(
            "", 2, 0, amountIn, IERC20(address(meme)), IERC20(address(wbtc)), user, 0, 100, 100, ""
        );
        vm.stopPrank();

        // order is immediately "in range" (0 <= stopPrice) although the price never moved
        (bool needed, ) = bracket.checkUpkeep("");
        assertTrue(needed, "fillable immediately");

        // untrusted filler fills, returning 0 WBTC
        _fill(meme, amountIn, wbtc, 0);

        uint256 userGot = wbtc.balanceOf(user);
        emit log_named_decimal_uint("user received WBTC", userGot, 8);
        emit log_named_decimal_uint("filler captured MEME", meme.balanceOf(filler), 18);
        assertEq(userGot, 0);
        assertEq(meme.balanceOf(filler), amountIn);
        assertEq(meme.balanceOf(user), 0);
        uint256 lossBps = (fairOut - userGot) * 10000 / fairOut;
        emit log_named_uint("user loss (bps of fair value)", lossBps);
        assertEq(lossBps, 10000, "100% loss");
        assertEq(bracket.getPendingOrders().length, 0);
    }

    function test_MTH_H1_control_usdcToWeth_checkHolds() public {
        uint256 amountIn = 1000e6; // $1,000
        uint256 rate = master.getExchangeRate(IERC20(address(usdc)), IERC20(address(weth)));
        uint256 minOut = master.getMinAmountReceived(amountIn, IERC20(address(usdc)), IERC20(address(weth)), 100);
        emit log_named_uint("control rate USDC/WETH", rate);
        emit log_named_decimal_uint("control minOut WETH", minOut, 18);
        assertEq(rate, 33333);
        assertGt(minOut, 0.32 ether);

        usdc.mint(user, amountIn);
        vm.startPrank(user);
        usdc.approve(address(bracket), amountIn);
        // stop price above current rate -> in range now (stop branch)
        bracket.createOrder{value: ORDER_FEE}(
            "", 40000, 34000, amountIn, IERC20(address(usdc)), IERC20(address(weth)), user, 0, 100, 100, ""
        );
        vm.stopPrank();

        (bool needed, bytes memory performData) = bracket.checkUpkeep("");
        assertTrue(needed);
        IAutomation.MasterUpkeepData memory d = abi.decode(performData, (IAutomation.MasterUpkeepData));
        d.target = address(router);
        d.txData = abi.encodeCall(SkimRouter.swap, (usdc, amountIn, weth, 1, filler));
        weth.mint(filler, 1 ether);
        vm.prank(filler);
        vm.expectRevert(bytes("Too Little Received"));
        bracket.performUpkeep(abi.encode(d));

        // honest fill at the floor works
        d.txData = abi.encodeCall(SkimRouter.swap, (usdc, amountIn, weth, minOut, filler));
        vm.prank(filler);
        bracket.performUpkeep(abi.encode(d));
        assertEq(weth.balanceOf(user), minOut);
    }
}
