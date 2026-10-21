// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import "../../../src/tokens/USDM.sol";
import "../../../src/tokens/sUSDM.sol";
import {sUSDMEscrow} from "../../../src/tokens/sUSDMEscrow.sol";
import "../../../src/core/MonetrixConfig.sol";
import "../../../src/core/MonetrixVault.sol";
import "../../../src/core/InsuranceFund.sol";
import "../../../src/core/RedeemEscrow.sol";
import "../../../src/core/YieldEscrow.sol";
import "../../../src/governance/MonetrixAccessController.sol";
import "../../mocks/MockUSDC.sol";

/// @notice A user account the harness drives (distinct msg.sender per actor).
contract EUser {
    function call(address t, bytes calldata d) external returns (bool ok, bytes memory r) {
        (ok, r) = t.call(d);
    }
}

/// @notice Echidna property harness: EVM-side Monetrix (no L1 reads).
///         Harness holds governor/operator/guardian roles; 3 user contracts act as users/attacker.
contract MonetrixEchidna {
    MockUSDC usdc;
    USDM usdm;
    sUSDM susdm;
    sUSDMEscrow uesc;
    MonetrixConfig config;
    MonetrixVault vault;
    RedeemEscrow resc;
    YieldEscrow yesc;
    InsuranceFund ins;
    EUser[3] users;

    uint256[] redeemIds;
    uint256[] unstakeIds;
    uint256 sumPending;
    uint256 usdmDonVault;
    uint256 usdmDonUesc;
    uint256 lastA = 1;
    uint256 lastS = 1e6;
    bool rateDropped;
    bool payoutBad;

    constructor() {
        usdc = new MockUSDC();
        MonetrixAccessController acl = MonetrixAccessController(
            address(new ERC1967Proxy(address(new MonetrixAccessController()), abi.encodeCall(MonetrixAccessController.initialize, (address(this)))))
        );
        usdm = USDM(address(new ERC1967Proxy(address(new USDM()), abi.encodeCall(USDM.initialize, (address(acl))))));
        ins = InsuranceFund(address(new ERC1967Proxy(address(new InsuranceFund()), abi.encodeCall(InsuranceFund.initialize, (address(usdc), address(acl))))));
        config = MonetrixConfig(address(new ERC1967Proxy(address(new MonetrixConfig()), abi.encodeCall(MonetrixConfig.initialize, (address(ins), address(0xF0), address(acl))))));
        susdm = sUSDM(address(new ERC1967Proxy(address(new sUSDM()), abi.encodeCall(sUSDM.initialize, (address(usdm), address(config), address(acl))))));
        vault = MonetrixVault(address(new ERC1967Proxy(address(new MonetrixVault()), abi.encodeCall(MonetrixVault.initialize, (address(usdc), address(usdm), address(susdm), address(config), address(0xDE), address(acl))))));
        resc = RedeemEscrow(address(new ERC1967Proxy(address(new RedeemEscrow()), abi.encodeCall(RedeemEscrow.initialize, (address(usdc), address(vault), address(acl))))));
        yesc = YieldEscrow(address(new ERC1967Proxy(address(new YieldEscrow()), abi.encodeCall(YieldEscrow.initialize, (address(usdc), address(vault), address(acl))))));
        acl.grantRole(acl.GOVERNOR(), address(this));
        acl.grantRole(acl.OPERATOR(), address(this));
        acl.grantRole(acl.GUARDIAN(), address(this));
        usdm.setVault(address(vault));
        susdm.setVault(address(vault));
        uesc = new sUSDMEscrow(address(usdm), address(susdm));
        susdm.setEscrow(address(uesc));
        vault.setAccountant(address(0xACC)); // distributeYield only needs it wired; settle not exercised here
        vault.setRedeemEscrow(address(resc));
        vault.setYieldEscrow(address(yesc));
        config.setCooldowns(1 hours, 1 hours);
        for (uint256 i; i < 3; i++) users[i] = new EUser();
    }

    function _u(uint256 s) internal view returns (EUser) { return users[s % 3]; }

    function _rate() internal {
        uint256 a = susdm.totalAssets() + 1;
        uint256 s = susdm.totalSupply() + 1e6;
        if (a * lastS < lastA * s) rateDropped = true;
        lastA = a; lastS = s;
    }

    // ── actions ──
    function deposit(uint256 who, uint256 amt) public {
        amt = 100e6 + amt % 100_000e6;
        EUser u = _u(who);
        usdc.mint(address(u), amt);
        u.call(address(usdc), abi.encodeCall(usdc.approve, (address(vault), amt)));
        u.call(address(vault), abi.encodeCall(vault.deposit, (amt)));
        _rate();
    }

    function requestRedeem(uint256 who, uint256 amt) public {
        EUser u = _u(who);
        uint256 bal = usdm.balanceOf(address(u));
        if (bal == 0) return;
        amt = 1 + amt % bal;
        u.call(address(usdm), abi.encodeCall(usdm.approve, (address(vault), amt)));
        (bool ok, bytes memory r) = u.call(address(vault), abi.encodeCall(vault.requestRedeem, (amt)));
        if (ok) { redeemIds.push(abi.decode(r, (uint256))); sumPending += amt; }
    }

    function fund() public { try vault.fundRedemptions(0) {} catch {} }

    function reclaim(uint256 amt) public {
        uint256 bal = usdc.balanceOf(address(resc));
        try vault.reclaimFromRedeemEscrow(1 + amt % (bal + 1)) {} catch {}
    }

    function claimRedeem(uint256 i) public {
        if (redeemIds.length == 0) return;
        i = i % redeemIds.length;
        uint256 id = redeemIds[i];
        (address owner,, uint256 amt) = vault.redeemRequests(id);
        uint256 b = usdc.balanceOf(owner);
        (bool ok,) = EUser(owner).call(address(vault), abi.encodeCall(vault.claimRedeem, (id)));
        if (ok) {
            if (usdc.balanceOf(owner) - b != amt) payoutBad = true;
            sumPending -= amt;
            redeemIds[i] = redeemIds[redeemIds.length - 1];
            redeemIds.pop();
        }
    }

    function stake(uint256 who, uint256 amt) public {
        EUser u = _u(who);
        uint256 bal = usdm.balanceOf(address(u));
        if (bal == 0) return;
        amt = 1 + amt % bal;
        u.call(address(usdm), abi.encodeCall(usdm.approve, (address(susdm), amt)));
        u.call(address(susdm), abi.encodeWithSignature("deposit(uint256,address)", amt, address(u)));
        _rate();
    }

    function cooldownShares(uint256 who, uint256 sh) public {
        EUser u = _u(who);
        uint256 bal = susdm.balanceOf(address(u));
        if (bal == 0) return;
        (bool ok, bytes memory r) = u.call(address(susdm), abi.encodeCall(susdm.cooldownShares, (1 + sh % bal)));
        if (ok) unstakeIds.push(abi.decode(r, (uint256)));
        _rate();
    }

    function cooldownAssets(uint256 who, uint256 a) public {
        EUser u = _u(who);
        uint256 maxA = susdm.convertToAssets(susdm.balanceOf(address(u)));
        if (maxA == 0) return;
        (bool ok, bytes memory r) = u.call(address(susdm), abi.encodeCall(susdm.cooldownAssets, (1 + a % maxA)));
        if (ok) unstakeIds.push(abi.decode(r, (uint256)));
        _rate();
    }

    function claimUnstake(uint256 i) public {
        if (unstakeIds.length == 0) return;
        i = i % unstakeIds.length;
        uint256 id = unstakeIds[i];
        (address owner,, uint256 amt,,) = susdm.unstakeRequests(id);
        uint256 b = usdm.balanceOf(owner);
        (bool ok,) = EUser(owner).call(address(susdm), abi.encodeCall(susdm.claimUnstake, (id)));
        if (ok) {
            if (usdm.balanceOf(owner) - b != amt) payoutBad = true;
            unstakeIds[i] = unstakeIds[unstakeIds.length - 1];
            unstakeIds.pop();
        }
        _rate();
    }

    /// Attacker donates USDC to the YieldEscrow / Vault / RedeemEscrow.
    function donateUsdc(uint256 t, uint256 amt) public {
        amt = 1 + amt % 10_000e6;
        address[3] memory d = [address(yesc), address(vault), address(resc)];
        usdc.mint(d[t % 3], amt);
    }

    function donateUsdm(uint256 who, uint256 t, uint256 amt) public {
        EUser u = _u(who);
        uint256 bal = usdm.balanceOf(address(u));
        if (bal == 0) return;
        amt = 1 + amt % bal;
        address[3] memory d = [address(vault), address(susdm), address(uesc)];
        address dst = d[t % 3];
        (bool ok,) = u.call(address(usdm), abi.encodeCall(usdm.transfer, (dst, amt)));
        if (ok && dst == address(vault)) usdmDonVault += amt;
        if (ok && dst == address(uesc)) usdmDonUesc += amt;
        _rate();
    }

    /// Operator distributes whatever sits in YieldEscrow (bounded by maxYieldPerInjection by the code).
    function distribute() public {
        try vault.distributeYield() {} catch {}
        _rate();
    }

    // ── properties ──
    function echidna_inv02_rate_monotone() public view returns (bool) { return !rateDropped; }

    function echidna_inv03_owed_matches_pending() public view returns (bool) {
        return resc.totalOwed() == sumPending && usdm.balanceOf(address(vault)) == sumPending + usdmDonVault;
    }

    function echidna_inv04_inv05_payouts_exact() public view returns (bool) { return !payoutBad; }

    function echidna_inv05_unstake_escrow_matches() public view returns (bool) {
        return usdm.balanceOf(address(uesc)) == susdm.totalPendingClaims() + usdmDonUesc;
    }

    function echidna_inv01_evm_reserves_cover_supply() public view returns (bool) {
        // no L1 in this harness: all backing is EVM USDC in Vault + RedeemEscrow
        return usdc.balanceOf(address(vault)) + usdc.balanceOf(address(resc)) >= usdm.totalSupply();
    }
}
