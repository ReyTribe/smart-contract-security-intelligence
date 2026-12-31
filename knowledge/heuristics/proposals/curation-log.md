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

### New candidates from batches 13, 14 and 16

Every cited uid was checked with `kb show`. Validation: `kb heuristics validate` gives 0 errors and
0 warnings for every family. `curated: true` added to exploits-10, -12 ... -17.

| # | Batch | Family | Candidate | Decision |
|---|-------|--------|-----------|----------|
| 1 | 13 | token-implementation | Reflection-token rate change inflates the AMM pair's balance above its reserve | **Sharpen of TKN-17**. TKN-17 already covers a mutable balance-scaling factor, deliver() with a non-excluded pair and tax credits to the pair outside swap(); the root cause (token-side logic moves balanceOf(pair) away from the reserve without a pair trade) is the same. Added BUNN, MCC, HODL, OLIFE and the two FidoMeta findings as examples, 4 incident notes, +1 signal (reflection fee on self/excluded transfers), +1 question (exclude/include reward shifts) |
| 2 | 14 | oracle | Optimistic / staked-reporter oracle value consumed before its dispute window | **New ORC-21**. No oracle variant covers dispute windows or reporter-stake economics (ORC-04/05 are freshness only, ORC-15 is a caller-chosen oracle). Examples: BonqDAO, Ethos M-01, Threshold (x23) TellorCaller, Tokemak M-10 and M-1 |
| 3 | 14 | token-implementation | Rebasing token's lazy mode migration misconverts a balance | **New TKN-18**, name broadened to rebasing/non-rebasing mode switches (lazy migration, opt-out, supply change) so the OUSD opted-out-balance finding fits as the second example; +1 question on opted-out balances during a rebase. LOG-18 (migrations between contracts) and TKI-08 (integrators of rebasing tokens) are different root causes |
| 4 | 16 | slippage-swaps | Same-asset swap (tokenIn == tokenOut) accepted | **New SWP-21**. TKN-05 is a token-level self-transfer and LOG-02/LOG-09 are generic. Examples: MonoX, Aqualis M-03 (fee-charging no-op stable swap), Kekotron L-05. Hacken Dirol info finding (wrong error type) not cited |

## Queued exploits (kb refresh), batch 18 (2026-10-21)

- Batch 18 (21 incidents not read by any earlier batch): 21 sharpen entries covering 19
  incidents, 2 skips (duplicates of incidents already cited: Abracadabra = MIMSpell3,
  swapX = LaunchZone), 0 new variants; applied. The 54 incidents of the safety-stopped
  batch 11 are listed in `stopped.yaml` and excluded from the queue.

## Queued exploits (kb refresh), batch 19 (2026-10-26)

- Batch 19 (6 incidents, 2026-07-28 to 2026-10-24): 7 sharpen entries covering 6 incidents,
  0 skips, 0 new variants; applied. Every mechanism was checked against the PoC's root-cause notes.

| uid | Decision | Reason |
|-----|----------|--------|
| defihacklabs:20261024:X100Senate | **Sharpen GOV-01** | Council seats and votes read live frozen stake with no snapshot or delay; same-tx propose/vote/execute is the GOV-01 flash-power pattern (GOV-18 covers window parameters, GOV-19 a dormant electorate held across a timelock) |
| defihacklabs:20261020:SliceFundsModule | **Sharpen TKI-18** | Caller-supplied source contract's reported amount credited without a balance delta; same root cause as the TempleDAO migrateStake signal already on TKI-18 |
| defihacklabs:20261018:AlpsCon | **Sharpen RWD-01** + **Sharpen ACL-14** | Migrated balance paid against the accumulator with entry checkpoint 0 (RWD-01 "new position snapshot initialised to 0"); the gate trusted the public Hardhat default account, a default authority with a published key (ACL-14). EIP-7702 was only the vehicle, so AA-15 was not sharpened |
| defihacklabs:20261017:BiFi | **Sharpen LND-05** | Idle gap re-applied on every action in the block at a utilization the caller sets in the same tx; LND-05 covers per-period rate applied over a span and same-tx manipulable inputs. Considered a new variant for repeated gap accrual; one incident only, so kept as a sharpen |
| defihacklabs:20261017:TIPMine | **Sharpen TKN-17** | Permissionless mine() burns from the pair and syncs (same class as RES thisAToB) |
| defihacklabs:20260728:LULA | **Sharpen TKN-17** | Reward claims trigger recycle() moving pair LULA out and syncing; +1 question on buy gates exempting fee-excluded recipients |

## Batches 20-24 (2026-10-26): DeFiHackLabs entries from the archived past/2024 page

These 143 incidents had never reached the queue: the archived year pages link their PoC with a relative
markdown link instead of a `forge test --contracts` command, so no PoC path was parsed (fixed in
`sources/incidents.py`). Five distillers worked in parallel without touching cards; batches were applied
in order afterwards.

| Batch | Sharpen | New | Skip |
|---|---|---|---|
| 20 | 25 | 1 (2 uids) | 2 (SASHAToken: cross-pool arbitrage, no code root cause; Caterpillar_Coin_CUT: unverified contract) |
| 21 | 28 | 0 | 1 (MineSTM: same victim as SteamSwap) |
| 22 | 29 | 0 | 0 |
| 23 | 27 | 0 | 2 (Binemon: mechanism unverified, already a MEV-07 signal; GAIN: no published root cause) |
| 24 | 26 | 0 | 1 (OrbitChain: off-chain validator key compromise) |
| 25 | 13 | 0 | 3 (Reental, Binance hot wallet: key compromise; zkLink Nova Defimon alert: duplicate of the DeFiHackLabs PoC entry) |

New candidate (batch 20, P719Token + AIZPTToken): **New MEV-24** "token is its own market priced from live
balances". MEV-18 (round-trip asymmetry) and MEV-23 (split-invariance) describe symptoms; the recurring
root cause here is a token contract acting as an AMM over `balanceOf(address(this))` / `address(this).balance`
with a sell path that burns or moves reserve tokens after pricing (also seen in the 314-style MRP, sharpened on REE-01).

Lower-confidence mappings flagged by the distillers (PoC only, contract unverified): Crb2 (MEV-23), EXcommunity
(MEV-01), Tradeonorion (LND-07), NORMIE (TKN-12), Zoomer (MEV-01), MO and IT (TKN-17), SATX/UPS (TKN-17), GFA
(ACL-01), BigBangSwap (MEV-18), Freedom (MEV-07). Their notes are hedged; revisit if a post-mortem appears.

Batch 25 is the first fed by the live alert sources (Defimon via Telegram, DeFiLlama): Zenji, CoreVault, X100 and NEM have no PoC yet and were distilled from the Defimon write-ups; K3 Capital (EXT-02) from SlowMist's alert only. Revisit those notes when DeFiHackLabs reproduces them.

## exploits-32 (2026-12-19, Guardian PerpCity consolidated review v4)

- New candidate "Mark price blends a live AMM price the trader can move with averages that lag" became PRP-19 (derivatives-perps). No existing variant covered a blended mark read by margin, liquidation and fees in the same block: PRP-03 is about funding inputs, ORC-19 about how an internal average is computed, MEV-01 about spot price used directly as an oracle.

## Backlog curated 2026-12-19 (exploits-26, 27, 30)

- exploits-26 and exploits-27 both proposed "Protocol liquidity can be forced to trade into a caller-chosen market that the caller created and controls" (Premia V3, lien.finance, Hook H-04). Merged into PRP-20 with the union of examples; exploits-27's pricing-model questions folded in.
- exploits-27 "Custom transfer branch falls through to the default transfer" became TKN-19 (NEX, Behodler H-03, WAI): no TKN variant covered a double parent transfer.
- exploits-30 "Accrued interest derived from a baseline that is not checkpointed when principal changes" became LND-25 (Planet.finance, GLIF M-15): LND-03 covers stale indexes at check time, not a baseline that principal changes leave behind.

## exploits-34, 35, 36 (2026-12-27, the 45 queued DeFiHackLabs and Defimon incidents of Nov to Dec 2026, plus older backfill)

| Batch | Sharpen | New | Skip |
|---|---|---|---|
| 34 | 15 | 0 | 0 |
| 35 | 10 | 2 | 3 (PoolTogether, Hegic: admin key compromise; MaverickBinPool02: same root cause as MaverickBinPool) |
| 36 | 10 | 0 | 5 (Eyeon: same incident as EOS; potsdefi: key compromise; SetProtocol_exp and SKP_exp2: resync duplicates of entries already cited or skipped; BabyBurn: same contract as MOON) |

- New candidate "balanceOf view does not report the stored balance (vendored standard library silently modified)" became TKN-20 (PREDICT plus two clone-and-own findings). No TKN variant covered a non-standard balance view that breaks balance-difference settlement; EXT-style fee-on-transfer cards cover transfer amounts, not the view.
- New candidate "Bin AMM swap pays out across several bins at one price but debits only some of them" became SWP-28 (both Maverick incidents, Metric M-5, an OtterSec bin finding). SWP-27 and the rounding cards cover single-bin math, not aggregated output against a partial per-bin debit.

Lower-confidence mappings flagged by the distillers (PoC only or alert only, mechanism unverified): SynFutures (PRP-19), MST (TKN-12, Defimon alert without PoC). Their notes are hedged; revisit if a post-mortem appears.

## exploits-37 (2026-12-31) — BNB stabilizer / spot-mint cluster
- MEV-01 sharpened with FCNY (defihacklabs:20261216:FCNY): added asymmetric-valuation signal (collateral on instant AMM spot vs minted asset on TWAP) + public mint-against-flash-pumped-spot signal, 2 questions, 1 FP guard, incident note.
- MEV-01 sharpened with YYDS (defihacklabs:20261215:YYDS): added treasury/Safe-backed proxy-trader-sized-from-spot + buyback-at-current-pool-price signals, 2 questions, 1 FP guard, incident note.
- Notes cross-reference the late-2026 BNB-Chain algo-stablecoin/stabilizer epidemic (Reflecto USD, stBNB, POTS Money, Balance Coin) as the same root-cause family. Those four are web-researched incidents (not in the KB with PoCs), referenced as notes only.
- Skipped SWERVE-swUSD (held out for evaluation).
- Decision: all sharpen (no new variant) — MEV-01 already covers "instantaneous AMM spot used as valuation oracle"; the exploits are instances, with the asymmetric collateral-spot/debt-TWAP angle as the sharpest new signal.
