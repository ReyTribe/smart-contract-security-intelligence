# Curation log: pending new-variant candidates (exploit batches 00-05)

Source: `knowledge/heuristics/proposals/pending.yaml` (19 `new` candidates, 12 `unresolved_sharpen`).
Every cited uid was checked with `kb show`. Validation: `kb heuristics validate` gives 0 errors and
0 warnings for every family.

## New candidates

| # | Batch | Family | Candidate | Decision |
|---|-------|--------|-----------|----------|
| 0 | 00 | token-implementation | Fee-on-transfer token calls pair.sync() mid-sell before crediting the net | **Merged into new TKN-17** (premature sync is one shape of the pair-debit + sync root cause; added as a code signal and question) |
| 1 | 00 | time-locks-vesting | Pooled vesting pays a share of the whole contract balance with a manipulable denominator | **Sharpen of TIM-14** (balanceOf-based vesting backing). Only 1 example; the root cause is TIM-14's |
| 2 | 00 | price-manipulation-mev | Uniswap v4 shared-unlock settlement nets a caller's open delta against a protocol credit | **Merged into new MEV-22** (with #5). Same root cause: the caller is credited with value another party supplied |
| 3 | 00 | governance | Governance capture of a dormant / low-participation DAO | **New GOV-19**. GOV-11 covers denominators that are wrong or manipulable. This is capture of a tiny armed electorate. Added BuildFinance and two audit findings as extra examples |
| 4 | 00 | token-implementation | ERC-404 dual id/amount interpretation | **Sharpen of TKI-06** (the token moves a different quantity than the amount the counterparty accounts for). Only 1 example; search found no second ERC-404 id/amount finding (DeezNutz 404 is a self-transfer bug) |
| 5 | 00 | price-manipulation-mev | AMM invariant counts protocol-injected funds as caller input | **Merged into new MEV-22** (with #2) |
| 6 | 01 | token-implementation | Token logic removes tokens from an AMM pair outside a swap and syncs | **New TKN-17** (base for the merge of #0, #6 and #11) |
| 7 | 01 | price-manipulation-mev | Path-dependent mint/redeem pricing is not split-invariant | **New MEV-23**. MEV-18 is about round-trip asymmetry; this is about splitting one action |
| 8 | 01 | signatures-and-proofs | ZK circuit leaves a public input unconstrained | **New SIG-23**. SIG-21 is about verified bytes differing from executed bytes; added an openvm unconstrained-AIR finding |
| 9 | 01 | time-locks-vesting | Eligibility and vesting clock driven by state the claimant controls | **Split by root cause**: the eligibility part is **merged into new ACL-19**; the volume-driven vesting clock is a **sharpen of TIM-04** (clock-source mismatch). WUSD.fi is cited in both |
| 10 | 01 | vault-share-accounting | Meta-vault NAV sums live strategy valuations that accept donations | **Sharpen of VLT-06** (totalAssets misattributes value). Only 1 example |
| 11 | 02 | token-implementation | Token transfer logic removes tokens from its own pair and syncs | **Merged into new TKN-17** |
| 12 | 02 | gaming-randomness | Player-timed settlement and expired blockhash | **Skipped**: another agent owns gaming-randomness |
| 13 | 02 | lending-borrowing | One collateral deposit credited to several positions | **New LND-22** |
| 14 | 03 | lending-borrowing | Deferred end-of-batch solvency check cleared by a later action | **Sharpen of LND-07** (solvency check missing on a path). Only 1 example |
| 15 | 04 | access-control | Per-address limit / EOA-only check bypassed with fresh or constructor addresses | **New ACL-19** (also absorbs #9's eligibility part and both NEW-sybil-eligibility entries) |
| 16 | 04 | vault-share-accounting | Customised ERC4626 leaves an inherited entry point without payment logic | **New VLT-19** |
| 17 | 05 | access-control | Callback auth reads a transient slot reused for different data | **New ACL-20**. ACL-08 covers callbacks with no authentication at all |
| 18 | 05 | gaming-randomness | Outcome from predictable or retryable block data | **Skipped**: another agent owns gaming-randomness |

## Unresolved sharpen entries

| uid | Placeholder | Final variant | Extra signal / question |
|-----|-------------|---------------|-------------------------|
| defihacklabs:20250918:NGP | NEW-pair-burn-sync | TKN-17 | none (already covered) |
| defihacklabs:20250717:WETC | NEW-pair-burn-sync | TKN-17 | +1 signal (transfer/skim/sync cycles) |
| defihacklabs:20250705:RANT | NEW-pair-burn-sync | TKN-17 | none (to == address(this) signal already in base) |
| defihacklabs:20250702:FPC | NEW-pair-burn-sync | TKN-17 | none |
| defihacklabs:20250427:AventaRewardClaim | NEW-sybil-eligibility | ACL-19 | covered by base signals (balance-sized claim) |
| defihacklabs:20250526:YDT | NEW-pair-burn-sync | TKN-17 | +1 signal, +1 question (pair debit authorised by caller-supplied address) |
| defihacklabs:20250318:DCFToken | NEW-pair-burn-sync | TKN-17 | none |
| defihacklabs:20250107:IPC Incorrect burn pairs | NEW-pair-burn-sync | TKN-17 | +1 question (per-block bound) |
| defihacklabs:20250224:INVISTECH | NEW-pair-burn-sync | TKN-17 | none (buy-tax-from-pair signal already in base) |
| defihacklabs:20250101:LAURAToken | NEW-pair-burn-sync | TKN-17 | none (removeLiquidityWhenKIncreases already in base) |
| defihacklabs:20250121:Ast | NEW-pair-burn-sync | TKN-17 | none (double-debit question already in base) |
| defihacklabs:20250311:DUCKVADER | NEW-sybil-eligibility | ACL-19 | covered by base signals (zero-payment first-buy bonus) |

## Placeholder references rewritten

Existing incident notes that pointed at a placeholder now point at the final id:
`NEW-pair-burn-sync` -> TKN-17 (access-control x3, token-implementation x1),
`NEW-sybil-eligibility` -> ACL-19 (fees, rewards-staking), and the MetaPool note in
liquid-staking-restaking LST-15 -> VLT-19.

## Older exploits (pre-2025), batches 10-17

- Batch 10 (54 incidents): 46 sharpen, 8 skip, 0 new; applied.
- Batch 11 (54 incidents): not distilled. The distiller's output was stopped by a
  safety check while being written and the partial file was deleted; it was not
  retried in another form. Its incidents remain in the knowledge bank (searchable,
  with PoC code) but are not linked from any card.
