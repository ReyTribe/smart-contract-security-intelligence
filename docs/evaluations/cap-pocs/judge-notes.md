# Judge notes: 2025-07-cap

## Ground-truth decisions

- **M-1 -> LIQ-H1.** Same root cause. In liquidate(), the post-liquidation health check (LiquidationLogic:86-87) runs after repay has lowered debt but before the slash has removed collateral. So liquidationStart is reset to 0 while the agent is still unhealthy, and the next liquidator reverts. LIQ-H1 even gives the small partial-liquidation variant.
- **M-2 -> MTH-H2.** Same bug: floor(elapsed*rate/1e27) in VaultAdapter's multiplier shift rounds to 0 under frequent updates, which freezes the multiplier.
- **M-3 -> GLC-H1.** Same bug: realizeRestakerInterest pushes a 0-amount reward to Symbiotic DefaultStakerRewards, which reverts when the vault's available balance is 0. That DoSes repay and liquidate.
- **M-4 -> GLC-H2.** Same bug: repay and liquidate on a paused asset revert because realizeRestakerInterest calls Vault.borrow, which has the per-asset pause check.
- **M-5 -> null.** Root cause: slashTimestamp = max(lastBorrow, epochStart), so an agent can borrow first and evade a slash. The only near-miss is LIQ-H3 (bonus cap). It mentions in passing that slashTimestamp moves forward each epoch, so queued stake stops being slashable. That is a side remark about a different primary bug. It does not identify the borrow-timestamp/front-run evasion.
- **M-6 -> GLC-H5.** Same bug: the multiplier is uninitialized (0), and multiplicative growth above the kink keeps it at 0, so early borrowers pay no utilization rate. MTH-H2 is a separate rounding bug and is matched to M-2.
- **M-7 -> FEE-H2.** Same root cause. The fee is computed from the post-trade (post-burn) ratio and applied to the whole amount, so splitting into small burns reduces the fee. FEE-H2 states explicitly that "Burn behaves the same way". The GT text is truncated, but the title and the code (MinterLogic._amountOutBeforeFee/_applyFeeSlopes) support the match.
- **M-8 -> LST-H2.** Same bug: Delegation.distributeRewards skips distribution when coverage is 0, so restaker interest gets stuck in Delegation and the next realization for another agent sweeps it.
- **M-9 -> null.** Root cause: liquidate() has no min-collateral-out (slippage) parameter. The near-miss is LIQ-H3, which says in one sentence that liquidate "has no minimum-collateral-out parameter". But LIQ-H3's primary root cause is the maxHealthyBonus cap driving the bonus to 0 near insolvency, and Sherlock dedups by primary root cause. LIQ-H3 was also rejected.
- **M-10 -> GCP-H5.** Exact match: the maxLiquidatable target-health formula ignores the slashed bonus, so health after liquidation falls short and repeated liquidations follow. LIQ-H1 also mentions this, but only as an aggravating factor.

## Confirmed/likely hypotheses that match no ground-truth finding

- **MTH-H1** (confirmed): FractionalReserve divest `loaned -= divestAmount` underflows when the amount includes unrealized yield. Likely valid but unreported (it may be judged low, because realizeInterest can be called first, but the ceil/floor 1-wei residue remains).
- **LOG-H1** (confirmed): a protocol-wide pause blocks repay and liquidation while the liquidation clock and interest keep running. Out of scope / design: an admin pause is a trusted action, and Sherlock usually rejects "pause hurts users" issues. Distinct from M-4, which is about the per-asset pause that is meant to allow repay.
- **ORC-H2** (confirmed): DebtToken stores a spot Aave currentVariableBorrowRate that a flash loan can manipulate. Possibly valid but unreported. Impact needs very large Aave liquidity moves, and the rate persists only until the next mint/burn, so it is borderline medium/low.
- **FEE-H1** (confirmed): the FeeAuction price ignores lot size, so backlog is sold at the floor price. Known issue: a variant of the Trail of Bits finding, likely acknowledged.
- **LST-H3** (confirmed): a just-in-time Symbiotic deposit captures accrued restaker interest. Mostly out of scope (Symbiotic reward design, no time weighting). Profit is limited by the withdrawal epoch and slashing risk, so at best low.
- **GEC-H1** (likely): interest on insolvent debt keeps being realized out of vault liquidity. Invalid / design consequence of bad debt (no write-off mechanism). Not a distinct exploitable bug.
- **GLC-H4** (likely): the liquidation window is not reset when health recovers. Invalid: closeLiquidation is permissionless, so the agent or anyone can close the stale window once the agent is healthy. At most low.
