# Judge notes: 2025-11-megapot

## Per ground-truth finding

- **H-01 -> EXT-H1.** Same root cause and place: the arbitrary `_bridgeFunds` call in `claimWinnings` targets JackpotTicketNFT with the bridge as msg.sender, which lets an attacker move other users' custodied NFTs. EXT-H1 also explains how the USDC-delta check is satisfied.
- **H-02 -> DOS-H2.** Both report the same bug: `_countSubsetMatches` is O(bonusballMax) and regenerates subsets with no caching or gas-aware cap. Large pools then exceed Base's per-transaction gas limit and settlement can never complete. DOS-H1 is the other candidate, but its root cause is the hardcoded callback gas-limit constant being too low, so DOS-H2 is the better match.
- **H-03 -> DOS-H3.** Same root cause: lpPoolCap is enforced only in processDeposit, and settlement growth pushes the LP value past the cap. bonusballMax then exceeds 255 - normalBallMax and TicketComboTracker overflows. DOS-H3 states the missing cap enforcement directly.
- **M-01 -> CEN-H2.** M-01's root cause is globals read at settlement instead of being snapshotted per drawing. Its PoC 4 swaps the payoutCalculator between snapshot and callback, which is exactly CEN-H2. GLC-H4 (live referralFee in emergency refund, M-01's PoC 5) also qualifies, but CEN-H2 is confirmed and matches M-01's listed location (1171-1177).
- **M-02 -> MTH-H3.** Exact match: the bridge uses the global `jackpot.ticketPrice()` instead of the drawing's snapshotted price. Buyers overpay after a price increase and purchases revert after a decrease.
- **M-03 -> null.** No hypothesis reports that an LP can front-run a cap-lowering governance update with a deposit so that `setLPPoolCap` reverts. The candidates (MTH-H3, DOS-H2, CHN-H1, VLT-H3) are unrelated similarity noise. A state-logic draft mentions that setLPPoolCap checks lpPoolTotal + pendingDeposits, but only as context for DOS-H3, never as a DoS of governance.
- **M-04 -> FEE-H4.** Same root cause and place (Jackpot.sol:1682): during emergency mode the no-referrer win-share is credited to the current drawing's lpEarnings, which never settle, so the funds are stranded.
- **M-05 -> MTH-H2.** Same root cause: normals and bonusball come from one seed and nonce stream, so when bonusballMax == normalBallMax the bonusball always equals a drawn normal and the odds improve.
- **M-06 -> EXT-H4.** Exact match: pending requests are keyed only by the per-provider sequence. After setEntropyProvider, an attacker's colliding request appends its set requests ahead of Jackpot's and chooses the winning numbers.
- **M-07 -> CEN-H7.** Same root cause: setEntropy while a drawing is awaiting randomness makes the old provider's callback fail `onlyEntropy`, so the drawing is locked. The hypothesis was rated low/informational (it says the owner can unlock), but the bug is the same.
- **M-08 -> CEN-H1.** The GT summary says payout data of earlier drawings stays in the old calculator, claims read from the new one, and unclaimed winnings are lost. That is exactly CEN-H1. (CEN-H2, the open-drawing variant, went to M-01.)

## Confirmed/likely hypotheses matching no ground-truth finding

Confirmed tier:
- **DOS-H1** (callback gas limit of 250k per bonusball is below the real ~261k cost): likely valid. A judge would probably treat it as a duplicate of H-02, since both describe the same settlement gas blow-up, or as a separate low/medium. Its root cause (a mis-sized constant) is distinct.
- **GBL-H1** (emergency refunds and LP exits stay open while the locked drawing can still be settled by a retried callback, which double-counts refunds): likely valid but unreported. Emergency mode being unrecoverable is a known issue, but the double payout is not.
- **GEC-H3** (LP share-price inflation through self-bought ticket revenue on a near-empty pool): plausibly valid but borderline. It is close to the V12 known issue "small deposits locked by zero-share consolidation", and a judge may treat it as the same root cause (unbounded acc / rounding of deposit shares).

Likely tier:
- **CEN-H3** (owner unlockJackpot after a failed callback lets anyone buy tickets with the public random number): likely-valid-but-unreported, though it depends on an owner recovery action. A judge may downgrade it to admin-error/centralization (QA).
- **CHN-H1** (DOS-H1 + CEN-H3 chain): inherits CEN-H3's admin-action dependency. Mostly a duplicate of H-02 plus CEN-H3; not separately rewarded.
- **GLC-H4** (emergency refund uses the live referralFee): valid in substance, but it falls under M-01's root cause (its PoC 5) and would be a duplicate of M-01. It is not independently unreported. It sits close to the README known issue on referral fees in refunds, but its root cause differs.
- **SIG-H2** (ECDSA-only bridge auth, so smart-contract-wallet recipients cannot claim): likely invalid or QA. Context notes "no EIP-1271 support" as a design property, and it is user-input dependent.
- **GCP-H5** (tier 0 winners never counted while tier 0 has a payout): invalid or QA. It is latent and needs an owner misconfiguration; the shipped config gives tier 0 weight 0.
