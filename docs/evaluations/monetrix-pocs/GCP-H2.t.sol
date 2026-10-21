// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {C4Submission, _PoCMockPrecompile} from "../c4/C4Submission.t.sol";
import {HyperCoreConstants} from "../../src/interfaces/HyperCoreConstants.sol";

/// @title GCP-H2 — does 0x80F accountValue of a Portfolio-Margin account already
///        include the 0x801/0x811 collateral that _readL1Backing adds on top?
/// @notice Live-data test. HyperCore read precompiles are node-native and cannot be
///         executed by Foundry's EVM, so this test fetches the RAW precompile
///         outputs for a real testnet PM account with `vm.rpc("eth_call")` against
///         https://rpc.hyperliquid-testnet.xyz/evm, replays those exact bytes
///         through the C4 template's precompile mocks, points the real
///         MonetrixAccountant at that account (as multisigVault) and checks
///         what the real Accountant code adds up.
///
/// Account: 0x19c2a0e1398ba78c00af784fdec4cd0bbe70a392
///   userAbstraction = "portfolioMargin" (info API), two open cross perps (BTC, WIF long),
///   ~496k USDC supplied in 0x811, ~1.5k HYPE (token 1105) supplied, no borrow.
///
/// Off-chain cross-check done when writing this test (info API, same minute):
///   clearinghouseState.marginSummary.accountValue  = 67233.058902
///   spotClearinghouseState USDC total               = 563559.54776985
///   spotClearinghouseState USDC supplied            = 496326.48886785
///   => L1 USDC total == perp accountValue + supplied exactly (no overlap).
///
/// Run: forge test --match-path test/scsi/GCP-H2.t.sol -vvv   (needs network)
contract GCP_H2_PMFork is C4Submission {
    string constant RPC = "https://rpc.hyperliquid-testnet.xyz/evm";
    address constant PM_ACCOUNT = 0x19c2A0E1398Ba78C00AF784fDEc4cD0bBE70A392;
    uint64 constant HYPE_TOKEN = 1105;

    function _live(address pc, bytes memory data) internal returns (bytes memory) {
        string memory params =
            string.concat('[{"to":"', vm.toString(pc), '","data":"', vm.toString(data), '"},"latest"]');
        return vm.rpc(RPC, "eth_call", params);
    }

    /// Fetch live bytes and install them in the etched mock for the same calldata.
    function _mirror(address pc, bytes memory data) internal returns (bytes memory r) {
        r = _live(pc, data);
        _PoCMockPrecompile(payable(pc)).setResponse(data, r);
    }

    function test_GCPH2_pmAccountValueExcludesSuppliedCollateral() public {
        // ── Raw live reads ──────────────────────────────────────
        bytes memory r80f = _mirror(
            HyperCoreConstants.PRECOMPILE_ACCOUNT_MARGIN_SUMMARY, abi.encode(uint32(0), PM_ACCOUNT)
        );
        bytes memory r801 = _mirror(
            HyperCoreConstants.PRECOMPILE_SPOT_BALANCE, abi.encode(PM_ACCOUNT, uint64(HyperCoreConstants.USDC_TOKEN_INDEX))
        );
        bytes memory r811 = _mirror(
            HyperCoreConstants.PRECOMPILE_SUPPLIED_BALANCE, abi.encode(PM_ACCOUNT, uint64(HyperCoreConstants.USDC_TOKEN_INDEX))
        );
        bytes memory r802 =
            _mirror(HyperCoreConstants.PRECOMPILE_VAULT_EQUITY, abi.encode(PM_ACCOUNT, HyperCoreConstants.HLP_VAULT));
        (uint64 hlpEquity,) = abi.decode(r802, (uint64, uint64));
        emit log_named_uint("0x802 HLP equity (6dp)", hlpEquity);
        bytes memory r801h = _live(HyperCoreConstants.PRECOMPILE_SPOT_BALANCE, abi.encode(PM_ACCOUNT, HYPE_TOKEN));
        bytes memory r811h = _live(HyperCoreConstants.PRECOMPILE_SUPPLIED_BALANCE, abi.encode(PM_ACCOUNT, HYPE_TOKEN));

        (int64 av, uint64 marginUsed, uint64 ntlPos, int64 rawUsd) = abi.decode(r80f, (int64, uint64, uint64, int64));
        (uint64 spotUsdc,,) = abi.decode(r801, (uint64, uint64, uint64));
        (uint64 bBasis, uint64 bValue, uint64 sBasis, uint64 sValue) =
            abi.decode(r811, (uint64, uint64, uint64, uint64));
        (uint64 spotHype,,) = abi.decode(r801h, (uint64, uint64, uint64));
        (,,, uint64 suppliedHype) = abi.decode(r811h, (uint64, uint64, uint64, uint64));

        emit log_named_int("0x80F accountValue (6dp)", av);
        emit log_named_uint("0x80F marginUsed", marginUsed);
        emit log_named_uint("0x80F ntlPos", ntlPos);
        emit log_named_int("0x80F rawUsd", rawUsd);
        emit log_named_uint("0x801 USDC total (8dp)", spotUsdc);
        emit log_named_uint("0x811 USDC borrow.basis", bBasis);
        emit log_named_uint("0x811 USDC borrow.value", bValue);
        emit log_named_uint("0x811 USDC supply.basis", sBasis);
        emit log_named_uint("0x811 USDC supply.value (8dp)", sValue);
        emit log_named_uint("0x801 HYPE total", spotHype);
        emit log_named_uint("0x811 HYPE supply.value", suppliedHype);

        // Sanity: this really is a PM account with open perps and supplied collateral.
        assertGt(ntlPos, 0, "account has open perp notional");
        assertGt(sValue, 0, "account has supplied USDC");

        uint256 suppliedUsdc6 = uint256(sValue) / 100;

        // ── Decisive checks on the claim ────────────────────────
        // (1) If PM 0x80F accountValue included the supplied USDC collateral it would be
        //     >= that collateral. It is far below it, so it cannot contain it.
        assertLt(int256(av), int256(suppliedUsdc6), "0x80F accountValue is smaller than supplied collateral");
        // (2) 0x80F is the perp ledger: accountValue == rawUsd + ntlPos (all positions long here).
        assertEq(int256(av), int256(rawUsd) + int256(uint256(ntlPos)), "0x80F = perp rawUsd + notional only");
        // (3) 0x801 and 0x811 are disjoint under PM: supplied tokens are NOT also in spot.
        assertEq(spotUsdc, 0, "0x801 USDC is 0 while 0x811 holds the USDC");
        assertGt(suppliedHype, 0, "HYPE supplied");
        assertEq(spotHype, 0, "0x801 HYPE is 0 while 0x811 holds the HYPE");

        // ── Real Accountant on the live bytes ───────────────────
        int256 before = accountant.totalBackingSigned();
        vm.prank(admin);
        vault.setMultisigVault(PM_ACCOUNT);
        vm.prank(operator);
        accountant.addMultisigSupplyToken(uint64(HyperCoreConstants.USDC_TOKEN_INDEX));
        int256 counted = accountant.totalBackingSigned() - before;
        emit log_named_int("Accountant-counted backing for PM account (6dp)", counted);

        // Accountant adds exactly perp accountValue + spot USDC (0) + supplied USDC + HLP equity.
        assertEq(counted, int256(av) + int256(uint256(spotUsdc) / 100) + int256(suppliedUsdc6) + int256(uint256(hlpEquity)));
        // Each component appears once: removing perp + HLP leaves exactly the supplied collateral,
        // and that sum equals L1's own USDC total for this account (563559.55 at authoring time,
        // = 67233.06 perp accountValue + 496326.49 supplied): no double counting.
        assertEq(counted - int256(av) - int256(uint256(hlpEquity)), int256(suppliedUsdc6), "collateral counted once");
    }
}
