// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {C4Submission, _PoCMockPrecompile} from "../c4/C4Submission.t.sol";
import {HyperCoreConstants} from "../../src/interfaces/HyperCoreConstants.sol";
import {MonetrixConfig} from "../../src/core/MonetrixConfig.sol";

function MonetrixConfigTA(uint32 perp, uint32 spot, uint32 pair) pure returns (MonetrixConfig.TradeableAsset memory a) {
    a = MonetrixConfig.TradeableAsset(perp, spot, pair);
}

/// @title ORC-H1 — 0x811 borrow side is discarded, so a PM account's USDC debt
///        never reduces backing.
/// @notice Live-data test. HyperCore read precompiles are node-native and cannot be
///         executed by Foundry's EVM, so this test fetches the RAW precompile
///         outputs of real testnet Portfolio-Margin accounts via `vm.rpc("eth_call")`
///         against https://rpc.hyperliquid-testnet.xyz/evm, replays those exact
///         bytes through the C4 template's precompile mocks, points the real
///         MonetrixAccountant at the account (as multisigVault) and runs the real
///         settle / distributeYield path.
///
///         0x811 wire format (Hyperliquid L1Read.sol, BorrowLendUserTokenState):
///           (borrow.basis, borrow.value, supply.basis, supply.value)
///         PrecompileReader.suppliedBalance keeps word 4 only.
///
/// Run: forge test --match-path test/scsi/ORC-H1.t.sol -vvv   (needs network)
contract ORC_H1_PMFork is C4Submission {
    string constant RPC = "https://rpc.hyperliquid-testnet.xyz/evm";
    /// PM account with an outstanding USDC borrow on testnet (found by scanning recent-trade
    /// users with the info API): 3 open perps (SOL, BTC short, PUMP), HYPE supplied, ~673 USDC
    /// borrowed. Info API at authoring time: perp accountValue 1244.30, USDC "borrowed"
    /// 673.22, spot USDC "total" 570.46 (= accountValue - borrowed: L1's own net USDC).
    address constant BORROWER = 0x8A1061C7Ce71c4B423c67C5D88c9710Ff44FCF9E;
    uint64 constant HYPE = 1105; // spot token
    uint32 constant HYPE_PERP = 135; // testnet perp index
    uint32 constant HYPE_PAIR = 11035; // 10000 + spot pair @1035 (HYPE/USDC)
    /// Control: PM account with open perps + supplied USDC and NO borrow.
    address constant NO_BORROW = 0x19c2A0E1398Ba78C00AF784fDEc4cD0bBE70A392;

    struct Live {
        int64 av;
        uint64 spotUsdc;
        uint64 borrowBasis;
        uint64 borrowValue;
        uint64 supplyBasis;
        uint64 supplyValue;
        uint64 hlp;
        uint64 hypeSupply;
    }

    function setUp() public override {
        super.setUp();
        // Whitelist HYPE as a hedge asset so the Accountant can value the account's supplied HYPE.
        vm.prank(admin);
        config.addTradeableAsset(MonetrixConfigTA(HYPE_PERP, uint32(HYPE), HYPE_PAIR));
        // Global HYPE metadata/price reads, mirrored from the live chain.
        _mirror(HyperCoreConstants.PRECOMPILE_ORACLE_PX, abi.encode(HYPE_PERP));
        _mirror(HyperCoreConstants.PRECOMPILE_PERP_ASSET_INFO, abi.encode(HYPE_PERP));
        _mirror(HyperCoreConstants.PRECOMPILE_TOKEN_INFO, abi.encode(uint32(HYPE)));
    }

    function _live(address pc, bytes memory data) internal returns (bytes memory) {
        string memory params =
            string.concat('[{"to":"', vm.toString(pc), '","data":"', vm.toString(data), '"},"latest"]');
        return vm.rpc(RPC, "eth_call", params);
    }

    function _mirror(address pc, bytes memory data) internal returns (bytes memory r) {
        r = _live(pc, data);
        _PoCMockPrecompile(payable(pc)).setResponse(data, r);
    }

    /// Mirror every precompile read the Accountant makes for `acct` (USDC registered) and decode it.
    function _mirrorAccount(address acct) internal returns (Live memory l) {
        bytes memory r80f =
            _mirror(HyperCoreConstants.PRECOMPILE_ACCOUNT_MARGIN_SUMMARY, abi.encode(uint32(0), acct));
        bytes memory r801 = _mirror(
            HyperCoreConstants.PRECOMPILE_SPOT_BALANCE, abi.encode(acct, uint64(HyperCoreConstants.USDC_TOKEN_INDEX))
        );
        bytes memory r811 = _mirror(
            HyperCoreConstants.PRECOMPILE_SUPPLIED_BALANCE, abi.encode(acct, uint64(HyperCoreConstants.USDC_TOKEN_INDEX))
        );
        bytes memory r802 =
            _mirror(HyperCoreConstants.PRECOMPILE_VAULT_EQUITY, abi.encode(acct, HyperCoreConstants.HLP_VAULT));
        (l.av,,,) = abi.decode(r80f, (int64, uint64, uint64, int64));
        (l.spotUsdc,,) = abi.decode(r801, (uint64, uint64, uint64));
        (l.borrowBasis, l.borrowValue, l.supplyBasis, l.supplyValue) =
            abi.decode(r811, (uint64, uint64, uint64, uint64));
        (l.hlp,) = abi.decode(r802, (uint64, uint64));
        // HYPE: spot (0x801) and supplied (0x811) for this account.
        _mirror(HyperCoreConstants.PRECOMPILE_SPOT_BALANCE, abi.encode(acct, HYPE));
        bytes memory r811h = _mirror(HyperCoreConstants.PRECOMPILE_SUPPLIED_BALANCE, abi.encode(acct, HYPE));
        (,,, l.hypeSupply) = abi.decode(r811h, (uint64, uint64, uint64, uint64));
        emit log_named_uint("0x811 HYPE supply.value", l.hypeSupply);
        emit log_named_address("account", acct);
        emit log_named_int("0x80F accountValue (6dp)", l.av);
        emit log_named_uint("0x801 USDC total (8dp)", l.spotUsdc);
        emit log_named_uint("0x811 USDC borrow.basis (8dp)", l.borrowBasis);
        emit log_named_uint("0x811 USDC borrow.value (8dp)", l.borrowValue);
        emit log_named_uint("0x811 USDC supply.basis (8dp)", l.supplyBasis);
        emit log_named_uint("0x811 USDC supply.value (8dp)", l.supplyValue);
        emit log_named_uint("0x802 HLP equity (6dp)", l.hlp);
    }

    /// Wires `acct` as the multisigVault (USDC + HYPE registered), has users deposit, then moves the
    /// account's TRUE net L1 value out of the EVM vault (that principal is what sits on L1), so that
    /// TRUE backing == USDM supply, i.e. true surplus is exactly zero.
    function _setupZeroTrueSurplus(address acct, Live memory l) internal returns (int256 counted, int256 trueNet) {
        vm.prank(admin);
        vault.setMultisigVault(acct);
        vm.startPrank(operator);
        accountant.addMultisigSupplyToken(uint64(HyperCoreConstants.USDC_TOKEN_INDEX));
        accountant.addMultisigSupplyToken(HYPE);
        vm.stopPrank();

        counted = accountant.totalBackingSigned(); // EVM side is empty: this is all acct's L1 state
        int256 debt = int256(uint256(l.borrowValue) / 100);
        trueNet = counted - debt;
        emit log_named_int("Accountant-counted L1 backing (6dp)", counted);
        emit log_named_int("USDC debt in 0x811 borrow.value (6dp)", debt);
        emit log_named_int("True L1 net = counted - debt (6dp)", trueNet);
        require(trueNet > 0, "test assumes positive net equity");

        uint256 D = uint256(trueNet) + 200_000e6;
        usdc.mint(user1, D);
        for (uint256 left = D; left > 0;) {
            uint256 c = left > 1_000_000e6 ? 1_000_000e6 : left;
            _deposit(user1, c);
            left -= c;
        }
        _stake(user1, D / 2);
        vm.prank(address(vault));
        usdc.transfer(address(0xdead), uint256(trueNet)); // principal that was bridged to the L1 account
    }

    // ─── Attack: USDC debt ignored → phantom surplus → unbacked yield ────
    function test_ORCH1_borrowIgnored_phantomYieldSettled() public {
        require(BORROWER != address(0), "no live borrower configured");
        Live memory l = _mirrorAccount(BORROWER);
        assertGt(l.borrowValue, 0, "live account carries a USDC borrow in 0x811 words 1-2");

        (int256 counted, int256 trueNet) = _setupZeroTrueSurplus(BORROWER, l);

        // The Accountant counted perp + spot + supply.value + HLP and nothing for borrow.value.
        // USDC side: 0x801 total is 0 (uint64 cannot carry the -debt that L1 shows) and 0x811
        // supply.value is 0; borrow.value (word 2) is discarded by PrecompileReader.
        assertEq(l.spotUsdc, 0, "0x801 USDC reads 0 despite negative L1 USDC");
        assertEq(l.supplyValue, 0, "no USDC supplied");
        assertGt(counted, int256(l.av), "counted = perp av + supplied HYPE (+HLP), no debt term");
        assertEq(trueNet, counted - int256(uint256(l.borrowValue) / 100));

        int256 phantom = int256(uint256(l.borrowValue) / 100);
        int256 trueSurplus = (accountant.totalBackingSigned() - phantom) - int256(usdm.totalSupply());
        emit log_named_int("true surplus (6dp)", trueSurplus);
        emit log_named_int("distributableSurplus() (6dp)", accountant.distributableSurplus());
        assertEq(trueSurplus, 0, "protocol has no real surplus");
        assertEq(accountant.distributableSurplus(), phantom, "Gate 3 bound == outstanding USDC borrow");

        // Operator declares yield bounded only by the phantom surplus and the APR cap.
        vm.warp(block.timestamp + 1 days);
        uint256 cap = (usdm.totalSupply() * config.maxAnnualYieldBps() * 1 days) / (10_000 * 365 days);
        uint256 y = uint256(phantom) < cap ? uint256(phantom) : cap;
        uint256 supplyBefore = usdm.totalSupply();
        vm.prank(operator);
        vault.settle(y);
        vm.prank(operator);
        vault.distributeYield();
        emit log_named_uint("yield settled with zero real surplus (6dp)", y);

        // Impact: real backing (counted - debt) is now below USDM supply.
        int256 realBacking = accountant.totalBackingSigned() - phantom;
        assertGt(usdm.totalSupply(), supplyBefore, "unbacked USDM minted to sUSDM");
        assertLt(realBacking, int256(usdm.totalSupply()), "USDM under-collateralised after phantom yield");
    }

    // ─── Control: same flow on a PM account without borrow → Gate 3 blocks ────
    function test_ORCH1_control_noBorrow_gate3Blocks() public {
        Live memory l = _mirrorAccount(NO_BORROW);
        assertEq(l.borrowValue, 0, "control account has no borrow");
        (, int256 tn) = _setupZeroTrueSurplus(NO_BORROW, l);
        assertGt(tn, 0);
        assertEq(accountant.distributableSurplus(), 0, "no surplus without debt being ignored");
        vm.warp(block.timestamp + 1 days);
        vm.prank(operator);
        vm.expectRevert("Accountant: no distributable surplus");
        vault.settle(1e6);
    }
}
