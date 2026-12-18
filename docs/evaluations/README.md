# Auditor evaluations

Held-out contests (knowledge/families/holdout.json) are audited with the
`/scsi-audit` skill in evaluation mode and scored with `audit groundtruth` +
`audit score` against the contest's published valid findings. Their findings
were excluded from every family dossier, so no heuristic card was distilled
from them, and every knowledge-bank search ran with `--before` the contest.

Since 2026-12-18 `audit score` also writes `miss_trace` into score.json: for
each missed finding, the stage where it was lost (refuted by a skeptic,
dismissed by a lead closer, left as a lead, dismissed by a hunter with its
reason class, examined but never raised, or never examined) and the count of
misses that were "mentioned but dismissed". Fix the stage, not the codebase:
a miss lost to trust reasoning points at the skeptic rules, a miss never
examined points at coverage, and a miss examined but not raised becomes a
general question on its family's card.

## 2026-10-17: Sherlock 2025-07 Allbridge Core Yield (2 Mediums)

584 LOC (6 files), Hardhat project built with forge via an added foundry.toml.
14 hunters (12 family specialists + 2 gap hunters) -> 25 hypotheses -> 8 after
merge -> 2 skeptics -> 2 Foundry PoCs (both pass on unmodified protocol code).

| Metric | Value |
|---|---|
| Official findings found (any tier) | 2 / 2 |
| Official findings in reported tiers (confirmed + likely) | 1 / 2 as run; 2 / 2 after the disputed-severity rule |
| Precision of reported tiers | 0.5 as run; 0.67 after the rule (the extra item is a real, PoC-confirmed issue the contest did not list) |
| False positives (judge) | 0 |

- M-1 (first depositor steals deposits via donation + zero-share mint):
  found independently by 9 of 14 hunters; confirmed by PoC
  (`allbridge-pocs/MTH-H1.t.sol`: victim loses 5,000 USDT, attacker +5,000).
- M-2 (no slippage control on deposit): found by the slippage specialist and
  the economic gap hunter, but the skeptic graded it Low ("inherited pool
  behaviour"). Fixes: a valid hunter-Medium the skeptic only downgrades now
  stays reportable as "severity disputed", and the skeptic prompt has explicit
  Sherlock/C4 severity calibration. The second number above is a re-tiering
  of the same run with that rule, which was written after seeing the result:
  it must be validated on the other held-out contests before it counts.
- Unmatched reported item GBL-H2 (withdrawals blocked by a 0.001 USDT
  donation while the pool's deposits are stopped): PoC-confirmed
  (`allbridge-pocs/GBL-H2.t.sol`), judged a real issue that depends on a
  trusted pause, so likely below the contest's Medium bar.

Caveats:
- One small contest with 2 findings is an anecdote, not a benchmark.
- The orchestrator (not the hunters) had seen the two official titles while
  preparing grading; context building, hunting, skeptic review, PoCs and
  judging were all done by fresh agents without access to the ground truth.
  The gap-economic prompt listed "donating tokens to the contract" among
  generic attack ideas, but 7 specialists found M-1 from their cards alone.
- The contest predates the model's training cutoff, so model-level leakage
  cannot be ruled out.

## 2026-10-18: Sherlock 2025-07 Oku custom order types (1 Medium)

5 in-scope contracts (3,238 LOC in the repo). 14 hunters, including the two new
Grego-inspired gap hunters (consistency pairs, lifecycle) -> 59 hypotheses
(28 valid after format normalization) -> 16 after merge -> 2 skeptics -> PoCs.

| Metric | As run | After the contested rule + its PoC |
|---|---|---|
| Official finding found (any tier) | 1 / 1 | 1 / 1 |
| Official finding in reported tiers | 0 / 1 | 1 / 1 |
| Precision of reported tiers | 0 / 1 | 1 / 2 |

- M-1 (exchange rate truncated in 1e8 units -> min-out 0 for cheap/expensive
  pairs, filler takes the output): raised independently by 4 hunters
  (arithmetic, oracle, slippage, gap-consistency). The skeptic rejected it,
  judging the mildest example (~0.1%) and calling token listing a trusted
  choice. Under the new rule (>= 3 hunters at medium+ vs one skeptic =
  contested -> PoC) a PoC was written: PEPE-like token at $0.00001 vs WBTC at
  $100k, honest oracles, rate = 0, min-out = 0, user loses 100% of a $1,000
  order; control pair USDC/WETH reverts correctly (`oku-pocs/MTH-H1.t.sol`).
- Reported but unlisted: DOS-H1 (150-order cap filled by refundable spam blocks
  all new orders and StopLimit hand-offs), PoC-confirmed (`oku-pocs/DOS-H1.t.sol`);
  the judge rates it `unclear` because the README names this area and the
  previous Oku contest already had it.
- New gap hunters: gap-consistency independently found M-1 and the order-cap
  DoS; gap-lifecycle found an issue nobody else did (StopLimit direction flip
  on modify), which the skeptic rejected as intended design per the README.
- Process fixes from this run: hypothesis format normalization (31 entries
  were being discarded over capitalization/numeric confidence), evaluation
  leak closed (a raw sqlite query surfaced the held-out title; kb search/show
  now exclude holdouts and eval prompts forbid direct DB access), contested
  findings rule and skeptic guidance (worst realistic case; trust only refutes
  when the attack needs the trusted party to err).

Caveat: the contested rule was added after seeing that this finding was
rejected; like the Allbridge disputed-severity rule it needs confirmation on
the next held-out contest (Cap, 10 Mediums) before it counts.

## 2026-10-19: Sherlock 2025-07 Cap (10 Mediums)

Lending pool + cUSD/stcUSD vaults + Symbiotic restaking delegation + rate
oracles. 15 hunter files -> 59 hypotheses -> 37 after merge, plus 3 from the
coverage hunter -> 5 skeptic batches -> 10 PoCs (all confirmed) -> independent
judge (`cap-pocs/judge-notes.md`). This is the first held-out run after the
disputed/contested rules were added; nothing was tuned on Cap.

| Metric | Result |
|---|---|
| Official Mediums found (any tier) | 8 / 10 |
| Official Mediums in reported tiers (confirmed + likely) | 7 / 10 |
| Reported hypotheses | 14 (10 confirmed by PoC, 4 likely) |
| Precision of reported tiers (vs. the official list) | 7 / 14 |

- Confirmed and matched: M-2 (VaultAdapter multiplier floor, MTH-H2), M-3
  (zero-amount restaker reward reverts repay/liquidate, GLC-H1), M-4 (asset pause
  blocks repay/liquidate, GLC-H2), M-6 (multiplier starts at 0, GLC-H5), M-8
  (stranded restaker interest swept to another agent, LST-H2).
- Disputed-severity rule, first unbiased test: the skeptic downgraded 4 valid
  hypotheses to low; the rule kept them reported. 2 are official Mediums (M-1
  via LIQ-H1, M-10 via GCP-H5), 2 the judge calls invalid (GEC-H1, GLC-H4).
  Without the rule, reported recall would be 5/10. The contested rule never
  fired (no >= 3-hunter medium vs. skeptic rejection), so it is still unvalidated.
- M-7 (fee split evasion) was found as FEE-H2 but graded low/informational.
- Missed: M-5 (agent borrows ahead of slashTimestamp to evade the slash) and M-9
  (no slippage parameter on liquidate). Both appear only as a passing sentence
  inside LIQ-H3, a different bug the skeptic rejected. Lesson: a hypothesis
  that bundles side observations loses them when its main claim falls.
- Unmatched but reported: MTH-H1 (fractional-reserve divest underflow with
  unrealized yield) and ORC-H2 (spot Aave rate stored in DebtToken, mocked Aave)
  look like real unlisted bugs to the judge; LOG-H1 (pause burns the grace
  period) and LST-H3 (just-in-time Symbiotic deposit) are PoC-confirmed but
  judged out of scope (trusted pause / Symbiotic design); FEE-H1 overlaps a
  known Trail of Bits issue.
- Harness note: Cap's test deployer hard-codes a dead Sepolia RPC. PoCs use
  the project's mock backing network, or the same deploy with a public Tenderly
  RPC for real Symbiotic behavior (GLC-H1, LST-H3). The MTH-H2/GLC-H5 numbers use
  test-chosen VaultAdapter parameters (the deploy scripts wire the Aave adapter).

## 2026-10-19: Code4rena 2025-11 Megapot (3 High, 8 Medium)

Jackpot lottery with an LP pool, Pyth Entropy v2 randomness, NFT tickets and a
cross-chain bridge manager; ~2,000 LOC, Hardhat project built with forge. The
first run of the full 9-stage pipeline and the first contest newer than the
knowledge bank (its Code4rena data ends 2024-11; every kb search used
`--before 2025-11-03`; Megapot is in holdout.json).

4 mappers explained 132 functions -> context + 20 invariants -> 16 hunters
(12 family + 4 gap) -> 68 hypotheses -> 25 after merge -> 5 skeptic batches
(incl. an independent second review of every high) -> 1 chain -> 13 PoC
attempts -> independent judge (`megapot-pocs/judge-notes.md`).

| Metric (denominator) | Result |
|---|---|
| Discovery recall (official H+M found in any tier / 11) | 10 / 11 (3/3 High, 7/8 Medium) |
| Reported recall (official H+M matched by a confirmed or likely finding / 11) | 8 / 11 |
| Reported precision vs the official list (matched reported / 16 reported) | 8 / 16 |
| PoC-confirmed findings (a passing test on unmodified code; not an accuracy metric) | 10 |

- Confirmed and matched: H-01 bridge arbitrary call steals custodied ticket NFTs
  (EXT-H1; PoC: one 2 USDC win takes a victim's 957,600 USDC jackpot), H-02
  settlement gas grows with bonusballMax beyond Base's limit (DOS-H2), H-03
  bonusball bitpacking overflow locks settlement (DOS-H3), M-01/M-08 payout
  calculator swap zeroes in-flight / past prizes (CEN-H2 / CEN-H1), M-02 bridge
  charges the global instead of the drawing's ticket price (MTH-H3), M-05 normals
  and bonusball share a seed (MTH-H2; 90/90 on-chain settlements, 6x jackpot odds).
- Found but not reported: M-04 (FEE-H4) and M-07 (CEN-H7) were graded low by
  hunters and skeptics; Code4rena rated both Medium. Lesson: routine admin
  actions that strand funds or brick an in-flight drawing are Medium under C4
  norms; skeptic calibration should say so explicitly.
- M-06 matched EXT-H4 (likely; PoC not attempted, see below).
- Missed: M-03 (an LP deposit front-runs a cap-lowering governance update so the
  setter reverts). Two agents noted that the setters revert when the cap falls
  below the pool but filed it as an admin inconvenience, not an attacker-driven DoS.
- Unmatched reported: GBL-H1 (emergency refunds double-counted when the drawing
  still settles; PoC-confirmed insolvency) is judged a real unlisted bug; DOS-H1
  (callback gas budget below real cost at every pool size, PoC) likely a
  duplicate of H-02 or low; CEN-H3/CHN-H1 (replay of a published random number
  after an owner unlock) plausible but owner-dependent; GLC-H4 is part of M-01;
  SIG-H2 and GCP-H5 QA/invalid.
- New stages: the system map (132 functions, 0 unexplained entry points) and
  invariant ledger fed every hunter; double review kept all 7 highs; the chainer
  found one real chain (DOS-H1 -> CEN-H3). The invariant fuzzer (8 campaigns,
  handler with an attacker actor) finished after the first scoring: 13 of 20
  invariants hold, 6 broke, 1 untestable; its 5 shrunk counterexamples are
  independent rediscoveries of H-03 (DOS-H3), M-01/M-08 (CEN-H1/H2), M-02
  (MTH-H3), GBL-H1 and GLC-H4 (now PoC-confirmed). The merge folded 4 of 5 into
  the hunters' findings; the 5th was marked duplicate by a skeptic. Scores are
  unchanged (10/11, 8/11, 8/16); confirmed findings 10 -> 11.
- Merge rule checked against all four evaluations: shared exact locations do not
  separate duplicates (DOS-H3/FZ-H1: 4 shared) from distinct official findings
  (Cap GLC-H1/GLC-H2: 6 shared), so dedup of same-spot findings stays with the
  skeptics.
- Safety stops: the hypothesis writers of the nft and cross-chain hunters and the
  CEN-H3 PoC were stopped by a safety check; the bridge lead was still filed by
  two other hunters, and CEN-H3 / EXT-H4 stay "likely" without execution.

Caveats: the orchestrator saw the official titles once while checking that the
report existed (all audit agents worked without them); the report was published
2026-01, before the model's training cutoff, so model-level familiarity cannot be
ruled out; 11 findings in one contest is still a small sample.

## 2026-10-20: Code4rena 2025-11 Merkl (3 Medium) - a calibration failure

Two contracts, 604 nSLOC (campaign creator + Merkle reward distributor). First
evaluation with deterministic static analysis (Aderyn + Slither, 48 signals)
and cost accounting: 25 agents, 1.92M tokens, 1.5 agent-hours. The ground truth
was written by a separate agent; the orchestrator only saw the H/M counts.

| Metric (denominator) | All official | Excluding V12 pre-scan items |
|---|---|---|
| Discovery recall (found in any tier) | 2 / 3 | 1 / 1 |
| Reported recall (confirmed or likely) | 0 / 3 | 0 / 1 |
| Reported precision vs official list | 0 / 3 | - |

- The contest README declared every issue found by Zellic's V12 pre-scan out of
  scope; the published report still lists two of them (M-01, M-02, verbatim V12
  titles). The pipeline excluded them as known issues, as instructed, so scoring
  now reports recall on eligible findings separately (`known_issue` in the
  ground truth).
- The one eligible finding, M-03 (later overrides validated against the
  original campaign), was found by the consistency gap hunter (GCP-H4) but the
  skeptic graded it low: "only the creator is affected" and "part of it overlaps
  a V12 item". Code4rena rates a core feature that stops working for its users as
  Medium.
- Both PoC-confirmed mediums were judged invalid: FEE-H1 (override changes the
  campaign type after a cheaper fee) contradicts the code's own note that the
  off-chain engine validates overrides and may take fees; ACL-H1 (third parties
  choose onClaim data) overlaps a V12 note about callback misdirection through
  intermediary contracts. A passing PoC proves on-chain behaviour, not that it is
  a bug.
- Changes made after this run (post hoc, to be validated on the next contest):
  skeptics grade a broken core feature for its own users as Medium, grade the
  non-overlapping part of a partly-known issue on its own, treat behaviour
  explicitly delegated to a trusted off-chain component as by design unless the
  docs show a gap, and treat impacts already described by a pre-scan as known.
- Evaluation hygiene: the contest repo's `discord-export/` contained post-contest
  results (the final H/M counts); one skeptic opened it. Transcript search showed
  no other agent read it (Megapot's agents only listed it). Discussion archives
  are now quarantined before every evaluation.
- Static analysis produced 48 signals; hunters dismissed each with a code
  reason; none of the official findings was a detector hit.
- Invariant fuzzing (2 handlers, 500 runs x depth 500) held all 15 testable
  invariants. The official M-03 property ("an override composes with the latest
  override") was not in the ledger, so the fuzzer could not have caught it:
  invariants about how state transitions compose are worth asking for explicitly.

## 2026-10-20: Code4rena 2025-10 Covenant (0 High, 0 Medium) - a false-positive test

Leveraged synthetic-asset protocol (core, LatentSwap LEX, curator + Pyth/Chainlink
adapters), 26 files / 2,281 LOC in `src/`. The contest had 1,086 wardens, required a
runnable PoC for every High/Medium, and ended with **no valid High or Medium**, so
this run measures noise: everything reported at Medium or above is unmatched.
Known issues in scope of the context: README (K-01..10), Zellic V12 pre-scan
(V-01..24) and the earlier Pashov report (P-*). The Discord archive was quarantined
before recon and read only at scoring time (it contains only the award summary).

| Metric | Value |
|---|---|
| Hypotheses (after merge) | 14 (20 raw, 21 hunters + fuzzer + chainer) |
| Reported at Medium or above (confirmed or likely) | 5: 2 High, 3 Medium |
| Of those, PoC-confirmed on unmodified code | 4 (CHN-H1, VLT-H1, DOS-H1, ORC-H1) |
| Reported precision vs official list | 0 / 6 reported (incl. one Low in the likely tier) |
| Invariants fuzzed | 17 testable, all hold (64k calls each) |
| Cost recorded | 29 agents, 3.62M tokens, about 6 agent-hours (2 agents lost to a network error are not counted) |

Reported findings and what limits them:

- **VLT-H1 / CHN-H1 (High, confirmed).** aToken supply can be cut to 1 wei and its
  value doubled per round with zero-output DEBT->LEVERAGE swaps (no dead shares, zero
  outputs accepted, a mint that yields 0 aTokens only reverts if both outputs are 0).
  A later minter receives 0 aTokens and loses about 65% of the deposit. Alone it needs
  ~6 days of visible attacker-only activity on a new or emptied market; chained with
  DOS-H1's stale ETWAP it fits in one block. Both versions require the victim to mint
  with `minATokenAmountOut = 0` (a pre-attack preview turns it into a revert), and the
  attacker's value stays locked until other holders exit. Two skeptics each rated
  both valid (High/Medium).
- **DOS-H1 (Medium, confirmed).** A full redeem does not reset the ETWAP, so users who
  enter an emptied market cannot make any partial exit for about 3 hours. No funds lost.
- **ORC-H1 (Medium, confirmed).** Each action accepts caller-supplied Pyth updates, so
  one transaction can trade at two honest prices inside the staleness window:
  10 base -> 10.2216 base, paid by the LP. The README accepts oracle lag (K-06); the
  skeptic judged picking two prices in one transaction distinct.
- **REE-H1 / TKI-H1 (Medium, likely).** Market params come from calldata, bound only by
  a bytes20 hash (~2^80 birthday collision). The PoC writer was stopped by a safety
  classifier and the run recorded it as not attempted, so it is unproven.

Why these probably did not survive judging (the published judged issues are not
available, so this is inference): the theft needs a victim without slippage
protection, which Code4rena commonly treats as user error; the ETWAP freezes are
temporary and come from a documented rate limiter; Pyth price selection is close to
the accepted oracle-lag and V12 preview items; the collision is expensive and often
rated QA. Rules added to the skeptic prompt afterwards (post hoc, to be validated on
the next contest): grade attacks that
need the victim to skip slippage protection as Low unless a normal min-out does not
protect them; grade a temporary freeze from a documented rate limiter as Low; treat a
hash collision costing about 2^80 as Low.

What went right: no finding was raised from a known issue, the skeptics rejected 3 and
merged 6 duplicates, the fuzzer found no false breaks, and every confirmed finding has
a control test. Usage: two usage-limit pauses and one network failure were resumed
without restarting agents.

## 2026-10-21: Code4rena 2026-04 Monetrix (1 Medium)

USDC-backed synthetic dollar on HyperEVM (Hyperliquid): Vault, Accountant with a 4-gate yield
settlement reading HyperCore precompiles, redemption/yield escrows, ERC-4626 sUSDM; 20 files,
1,726 nSLOC. First contest after the October 2025 calibration rules and the first with Halmos and
Echidna installed. The V12 pre-scan list (out of scope per the README) was no longer public.

| Metric | Value |
|---|---|
| Discovery recall | 1 / 1 |
| Reported recall | 1 / 1 (M-01 confirmed by PoC) |
| Reported precision vs official list | 1 / 10 |
| Hypotheses | 46 raw -> 34 after merge; 10 reported (7 confirmed, 3 likely), 15 informational, 9 rejected |
| Invariants | 18 in the ledger; Foundry 13 hold / 1 broken (escrow swap) / 4 not testable; Echidna agreed; Halmos proved 4 unit-conversion checks, 1 timeout (inconclusive) |
| Cost recorded | 32 agents, 3.43M tokens |

- **The official finding** (backing counts Portfolio Margin supplied balances but not borrows) was
  raised by the oracle hunter (ORC-H1). The skeptic could not settle it from the code and asked for a
  PoC; the PoC writer used the README's public HyperCore testnet RPC to read the raw precompile
  responses of real Portfolio Margin accounts and replayed them through the unmodified Accountant:
  with true surplus 0, a 680 USDC borrow became declarable yield and unbacked USDM was minted; a
  no-borrow control was rejected. The same method refuted a second hypothesis (GCP-H2, double
  counting of collateral) with live data, which the report now files as rejected.
- **The 9 unmatched reported findings** are real code paths (6 have passing PoCs), but per the judge
  none is a clear Medium the contest missed: two need the trusted Operator to misbehave (MTH-H1,
  aliasing token ids past a 32-bit truncation; XCH-H1, two bridges in one block), three are
  reversible Governor migrations (escrow swaps, removing an asset with an open hedge), one is
  documented pricing (perp oracle), one is a documented cooldown mitigation (JIT staking), one is QA
  (dust stake) and one is borderline (WDR-H1, principal ledger short after settling from deposit USDC).
  Notes per finding: `monetrix-pocs/judge-notes.md`.
- **What over-graded**: the orchestrator's context told hunters that "a way for the Operator to exceed a
  bound the docs promise is in scope"; with a README that also lists Operator compromise as a known
  issue, that framing let deliberate-Operator attacks reach Medium. The Merkl rule "a routine admin
  action that strands users is Medium" was applied to rare, timelocked, reversible Governor migrations,
  which contests grade as QA. Proposed refinements (to test on the next contest): an attack that needs
  a trusted role to act deliberately is out of scope even when it breaks a documented bound, unless the
  docs say the bound exists to contain that role; the routine-admin rule applies to operations performed
  in normal running (parameter updates, provider swaps), not to one-off migrations that can be undone.
- **Tooling found and fixed during the run**: `scsi audit verify` now resolves relative audit paths
  (Halmos produced no JSON), keeps the other tool's results when one tool is rerun, and skips Echidna
  helper contracts; a failed PoC now moves a finding to the rejected appendix.

## 2026-10-22: Code4rena 2026-03 Intuition (2 Medium, one a V12 known issue)

Intuition protocol v2 (TrustBonding/VotingEscrow emissions, bonding-curve vaults, ERC-4337 AtomWallet)
plus the periphery swap-and-bridge router. The audit ran in an earlier session on 2026-10-22; this
session scored it (separate judge agent) and re-ran the Halmos/Echidna verifier on the fuzzer's tests.
The contest README declares V12 pre-scan findings out of scope.

| Metric | Value |
|---|---|
| Discovery recall | 1 / 2 (1 / 1 eligible) |
| Reported recall | 1 / 2 (1 / 1 eligible; M-02 confirmed by PoC, reported as High) |
| Reported precision vs official list | 1 / 3 |
| Hypotheses | 16 raw -> 10 after merge; 3 reported (2 confirmed, 1 likely), 5 informational, 2 rejected |
| Invariants | 13 in the ledger; the fuzzer wrote Foundry, Echidna and Halmos tests but no results file; Echidna re-run: 3 curve properties hold (INV-01, INV-02) |
| Cost recorded | 22 agents, 2.17M tokens |

- **M-02** (epoch-end reward snapshot taken at the first second of the next epoch, so a just-in-time
  lock claims rewards and dilutes stakers) was found by 7 agents independently: the fuzzer (FZ-H1,
  deterministic reproduction of INV-06/INV-07 counterexamples), the rewards hunter (RWD-H1, PoC on the
  real TrustBonding fixture) and five others. Graded High by the auditor, Medium by the contest.
- **M-01** (AtomWallet validity window not covered by the signature) is the first V12 pre-scan item,
  ineligible for awards; no hypothesis mentioned it (the mapper flagged it as V12-known and the hunters
  correctly left it out).
- **Unmatched reported**: ETH-H1 (partially filled Slipstream swap leaves unspent input stuck in the
  router; PoC confirmed with modelled partial fill) is a real issue the contest did not list, more
  realistically Low; GLC-H1 (a pause over an epoch's claim window cuts affected bonders to the floor)
  is a false positive: it needs the trusted pauser and the single-epoch window is documented.
- Evidence: `intuition-pocs/` (PoCs, verifier results, usage), report `2026-03-intuition-report.md`.

## 2026-10-23: Code4rena 2025-11 SukukFi (1 High, 3 Medium)

Telecom settlement layer (WERC7575 KYC share token with validator batch netting and rBalance, 1:1
settlement vaults) and an upgradeable ERC-7540 async investment layer that invests idle assets into the
settlement vaults; 6 files, 1,670 nSLOC. The README's KNOWN_ISSUES.md (747 lines) declares all five roles
trusted and most centralization/non-standard-ERC20 behaviour QA; a V12 pre-scan lists 25 more items.
First run after the trusted-role calibration from Monetrix; the first headless attempt lost its mappers
to a write block (repo path with a trailing space, fixed by moving targets to `~/.scsi`), so the audit was
orchestrated in-session.

| Metric | Value |
|---|---|
| Discovery recall | 3 / 4 (1/1 High, 2/3 Medium) |
| Reported recall | 2 / 4 (H-01 and M-03, both confirmed by PoC) |
| Reported precision vs official list | 2 / 3 (the third is a PoC-confirmed dust-level Low the contest did not list) |
| Hypotheses | 12 raw -> 9 after merge; 3 reported (all confirmed by PoC), 4 informational (Low), 2 rejected (duplicates) |
| Invariants | 15 in the ledger; the invariant fuzzer was stopped by a usage limit before writing results, after turning one INV-05/INV-08 counterexample into FZ-H1 |
| Cost recorded | 32 agents, 2.76M tokens (includes ~0.41M from the 5 lost headless mappers) |

- **H-01** (`WERC7575Vault.withdraw/redeem` never check the caller, so anyone can burn an owner's shares
  and pay any receiver): GEC-H1 by the economic gap hunter, framed as draining the investment layer's
  settlement shares (which must carry a validator self-allowance for `withdrawFromInvestment`). Both
  skeptics judged the caller check distinct from the V12 "wrong spender" items. PoC: an unprivileged,
  non-KYC attacker takes 600e18 of invested assets; a normal holder with a self-allowance is drained too.
- **M-03** (`totalAssets()` floors the reserve shortfall at 0 while fulfilled redeem shares leave the
  supply, inflating the price): found independently by 5 hunters (consistency, business logic,
  lifecycle, vault accounting, withdrawals). Skeptics cut it to Medium because it needs the manager to
  fulfil before withdrawing from the investment. PoC: the second of two equal redeemers is paid 1.2857
  per share instead of 1.0 and the remaining holder loses 21.4%; the documented order is fair.
- **M-01** (a 1-wei donation blocks `unregisterVault`): found (DOS-H1) but graded Low by the hunter and
  the skeptic as an "admin-only inconvenience". The contest graded it Medium. Proposed calibration (to
  validate on the next contest before encoding): a permissionless griefing that permanently blocks an
  admin lifecycle function of a non-upgradeable contract is Medium.
- **M-02** (redeem claims are fixed at the fulfilment price, so a later loss falls entirely on the
  remaining holders and the last claimants find the vault short): missed. The chainer described the same
  redistribution, but only as a consequence of the H-01 theft, and the skeptic folded it into H-01. No
  hunter modelled an ordinary loss (an investment write-down, an rBalance drop) between two async steps.
  Proposed hunter prompt addition for gap-economic and gap-lifecycle: "value can change between request,
  fulfilment and claim without any attacker; who bears a loss or gain in each window?"
- **Precision**: nothing reported was a false positive. The one unmatched reported finding, FZ-H1 (a partial
  `redeem` of a claim worth 0 assets deletes the whole claim and strands the other shares), is real and
  PoC-confirmed but worth under 1 wei; three hunters had dismissed it as dust. The Monetrix trusted-role
  rule kept centralization items (pause scope, rBalance admin powers) at Low, as the contest did.
- Coverage: 70 entry points, 63 examined by 2+ hunters; the 7 under-covered ones are constructors and
  trusted-role setters, so the gap-coverage hunter was skipped.
- Evidence: `sukukfi-pocs/`, report `2025-11-sukukfi-report.md`.

## 2026-10-25: Code4rena 2024-11 Mantra DEX (12 High, 19 Medium) - first non-EVM contest

The first held-out contest that is not Solidity: a CosmWasm (Rust) DEX of four contracts (pool-manager
with constant-product and StableSwap pools of 2-4 assets, farm-manager with locked positions and epoch
rewards, epoch-manager, fee-collector); 67 files, 6,592 lines. The whole pipeline ran on the non-EVM
path: framework-convention recon and map (no solc AST), clippy as the static layer, and PoCs and the
invariant fuzzer written as Rust `cw-multi-test` tests run with `cargo test`. The contest's
`discord-export` was quarantined before the audit.

| Metric | Value |
|---|---|
| Discovery recall | 19 / 31 (10/12 High, 9/19 Medium) |
| Reported recall | 14 / 31 (9/12 High, 5/19 Medium) |
| Reported precision vs official list | 13 / 18 (the other 5 are PoC-confirmed but not on the contest's H/M list) |
| Severity of reported Highs | 3 of 9 graded High (H-06, H-07, H-11); 4 Medium (H-01, H-02, H-08, H-12); 2 Low (H-03, H-05) |
| Hypotheses | 41 after merge; 18 reported (16 Medium+ confirmed by PoC, 2 Likely graded Low), 13 informational, 10 rejected |
| PoCs | 26 written, 26 pass (Rust `cw-multi-test`) |
| Invariants | 25 in the ledger, all fuzzed: 14 hold, 11 broken (stateful `cw-multi-test` fuzzer, 12 seeds x 150 steps) |
| Cost recorded | 50 agents, 4.22M tokens, 70 agent-hours |

- **Reported (14)**, 12 of them PoC-confirmed: the multi-asset pool bugs (H-01 3-4 asset
  constant-product pools on two-token math, H-11 StableSwap swaps solving D over only two balances), the
  decimals bug (H-06, LP minting on raw amounts: the PoC drains 957k of a 1M/1M mixed-decimal pool, with
  a same-decimal control that loses money), the fee bugs (H-02 / M-01 creation fee underpayment, H-08
  fee-free imbalanced deposit), the farm bugs (H-07 DivideByZero locking claims and closes, M-02 penalty
  captured by a throw-away farm), H-12 / M-09 / M-11 / M-13. H-03 (a first StableSwap deposit omitting
  an asset bricks the pool) and H-05 (farms starting in the past) were reported only as Likely Low.
- **Under-graded**: H-01, H-02, H-08 and H-12 were reported as Medium; H-03 and H-05 as Low because
  the skeptics judged the setup unusual. Lesson: a permissionless setup step that permanently bricks a pool or misdirects funds
  for later users is at least Medium.
- **Found but not reported (5)**: H-04 (unbounded claim gas) and M-07 / M-15 / M-16 were graded
  informational; M-03 (expand after end) was rejected as GLC-H1 and only survives as a side remark in
  GBL-H3.
- **Missed (12)**: mostly StableSwap math and slippage: the one-sided StableSwap slippage check (H-10,
  M-17, M-19), no min-out on withdraw_liquidity (M-04), the spread computed before fees (M-06), floor
  rounding in the reverse CP quote (M-08), intermediate Uint256 overflow (M-12), no amp ramping (M-14),
  compute_d not converging (M-18), caller-supplied decimals that mismatch the token (M-05),
  creator-controlled protocol fees (M-10), and a tokenfactory `MsgForceTransfer` pulling farm rewards
  (H-09, chain-specific knowledge). The StableSwap gaps point at a missing heuristic set: compare every
  StableSwap function against the reference Curve implementation (normalisation, convergence, slippage
  on D, amp ramping).
- **Precision**: no false positive in the usual sense. The 5 unmatched reported findings are all
  PoC-confirmed: three Decimal/u128 overflows or underflows that revert swaps and emergency unlocks at
  large amounts (MTH-H3/H4/H5), a chain of two of them (CHN-H1) and a weight-flooring drift (FZ-H10).
  The contest likely graded these QA or never received them.
- Report fix from this run: provenance said "did not compile (text-only review)" for every non-EVM
  project because `compiled` tracks solc only; it now names the native toolchain.
- Evidence: `mantra-pocs/`, report `2024-11-mantra-dex-report.md`.

## 2026-10-26: Code4rena 2025-10 Sequence (2 High, 4 Medium) - first run started from the web app

Sequence wallet v3: a modular smart wallet with a Merkle configuration tree (ECDSA, passkey, nested and
"sapient" signers), chained signatures with a checkpointer, explicit and implicit session keys, recovery,
and ERC-4337 support; 49 files, 2,899 lines in scope. The user uploaded the contest zip in the web app
and started the audit there (headless), so this is the first end-to-end product run: zip -> exact
submodule commits from the linked repo -> build -> map -> audit -> report. It stopped once on the usage
limit during the PoC stage and was resumed from the same button. Sequence is not in `holdout.json`;
the knowledge bank's Code4rena data ends 2024-11 and its only Sequence reports are older Quantstamp
reviews of other Sequence products (marketplace, router), none describing these bugs.

| Metric | Value |
|---|---|
| Discovery recall | 4 / 6 (2/2 High, 2/4 Medium) |
| Reported recall (Medium or above) | 3 / 6 (H-01 as High; H-02 and M-01 as Medium) |
| Reported precision at Medium or above vs official list | 3 / 4 |
| PoCs | 6 written, 6 pass (H-01, H-02, M-01 twice, two unlisted issues) |
| Hypotheses | 25 raw from 14 hunters + chainer + skeptic split; 6 confirmed, 1 likely, 2 informational, 5 rejected or duplicate |
| Cost recorded | 31 agents, 3.18M tokens; about 40 minutes of wall-clock time over two sessions |

- **H-01** (a chained signature without the top-level checkpointer flag skips the checkpointer, so an
  evicted signer's stale configuration validates): found independently by 4 hunters (account-abstraction,
  signatures-and-proofs, gap-business-logic, gap-consistency); PoC confirmed.
- **H-02** (per-call session signatures do not commit to the batch, so anyone can execute a prefix of a
  signed batch): found by 4 hunters, PoC confirmed, but graded Medium; the access-control hunter graded
  its own copy Low.
- **M-01** (session call hash omits the wallet, so signatures replay on sibling wallets): found by 5
  agents including the chainer (nested-wallet keyless replay, CHN-H1, Medium, PoC); the plain
  cross-wallet case (GCV-H2) was graded Low because "the SDK normally generates per-wallet session keys",
  although the README promises that a signature for one wallet cannot be replayed on another.
- **M-02** (static signatures bound to the EntryPoint fail under ERC-4337 because validation goes
  through `this.isValidSignature`): found only by a skeptic splitting a rejected claim, graded Informational.
- **M-03** (`BaseAuth.recoverSapientSignature` returns `bytes32(1)` instead of the signer's image hash) and
  **M-04** (the factory reverts instead of returning an existing account's address, as ERC-4337 requires):
  missed. The system map recorded both facts verbatim ("returns the constant bytes32(1)"; "reverts if the
  address is already deployed"), but no hunter compared them with what the interface NatSpec and the
  standard promise. Interfaces were skipped by the mappers.
- **Unmatched reported**: M-02 (session usage limits keyed on msg.sender never accrue for a session in a
  nested child wallet; PoC confirmed). A real, unlisted issue or one judged as part of M-01.
- **Pipeline bug found**: Phase 7 wrote `report.md` as a preview; the run then stopped in Phase 8 and the
  stale preview looked final (Confirmed findings shown as "not yet proven"). Phase 7 now uses
  `audit report --preview` (writes nothing) and the backend rebuilds the report when PoC or verdict files
  are newer than it.

Caveats: the official report was published 2025-11-21, before the model's training cutoff, so
model-level familiarity cannot be excluded. Against memorisation: four hunters reached H-01 by different
routes, and the two misses were the simplest bugs in the contest. The contest zip's V12 pre-scan
mentions `recoverSapientSignature` only for a different issue, and the job log shows no web access.

## 2026-10-28: Sherlock 2026-01 Fluid DEX v2 (1 High, 3 Medium) - large codebase, results pasted by the user

Fluid DEX v2 and its Money Market: a Uniswap-v3-style concentrated-liquidity DEX (D3 smart collateral, D4
smart debt) on top of Fluid's shared Liquidity layer, and an NFT-based money market whose positions can be
normal supply/borrow or D3/D4 LP positions; 473 files, 47,630 lines. Uploaded as a zip in the web app. The
first run (2026-10-26) could not compile, so it was text-only; the zip-ingest fixes of 2026-10-26/27
(foundry.lock pins, Uniswap 0.8 branch, submodules above the project folder) made the second run build,
fuzz and prove. 1,205 submissions; official result 1 High and 3 Medium. Leak check: nothing from this
contest is in the knowledge bank and the job had no web tools; the results were published in March 2026,
before the model's training cutoff, so model-level familiarity cannot be excluded.

| Metric | Value |
|---|---|
| Discovery recall | 3 / 4 (1/1 High, 2/3 Medium) |
| Reported recall (Medium or above) | 3 / 4 |
| Reported precision at Medium or above vs official list | 3 / 5 |
| PoCs | 5 attempted, 4 pass (High, two unlisted Mediums, IOU Medium); 1 not run (writer's Bash denied) |
| Fuzzing | 18 invariants; INV-01 and INV-02 broken (both by the High); INV-17 reported "holds" but see below |
| Cost recorded | 42 agents, 6.61M tokens, 3.89 agent-hours |

Official findings and what they paid (top payout in each duplicate group, as shown on the results page):

| Official | Payout | Result |
|---|---|---|
| High #610: partial withdraw caps the raw debit but sends the uncapped amount to Liquidity | $34 (many duplicates) | Found by 4 hunters, reported Critical (Sherlock has no Critical: High), PoC + fuzzer counterexample |
| Medium #1183: full liquidation always reverts (zero debt makes HF = type(uint256).max > hfLimit) | **$11,041** (top) | **Missed** |
| Medium #1114: D3 liquidation penalty weighted by the manipulable pool price | $2,516 | Found by 2 agents, reported Medium, unproven (PoC writer blocked) |
| Medium #1111: Liquidity-failure IOU credited to `to_` but claimable only by msg.sender | $160 | Found, reported Medium, PoC confirmed |

The listing also showed "no maximum cap on the dynamic fee override (up to 65%)" with no severity or payout;
it is a trusted-Controller setting and was not raised.

- **Why the top-paid bug was missed.** The invariant ledger had it word for word (INV-17: "an unhealthy
  position can always be liquidated ... including the final step that clears all remaining debt"). The
  fuzzer's handler, to avoid reverts it considered by design, only tried liquidations of at most a fifth of
  the debt (`amount_ * 5 <= debt_`), wrote "full-debt-clearance final step not specifically targeted" in
  its notes and still reported `holds`. Hunters read the `hf > hfLimit_` check (liquidateModule/main.sol:626)
  and the swap-and-pop on full repayment (L-02, L-05) without asking what `_getHfInfo` returns for zero debt.
  A post-hoc boundary test (`fluid-pocs/POSTHOC-LIQ-H2.t.sol`, written after seeing the results) confirms
  it in the sandbox: both `type(uint256).max` and the exact debt revert with `LiquidateModule__HfLimitExceeded`,
  a partial liquidation of the same position succeeds.
- **Duplicates set the payout, not severity.** The High paid $34 per submitter because most of the 1,205
  submissions found it; the Medium nobody tested paid $11,041. Liveness bugs on the final step of an exit
  path are cheap to check and rarely duplicated.
- **Unmatched reported**: M-01 (stale nftConfig write-back restores the seller as NFT owner after a native
  ETH withdraw; PoC confirmed but limited by the 50k gas cap on native transfers, the writer itself suggested
  Low/Medium) and M-02 (liquidation at a range edge removes zero liquidity, liquidator gets nothing; PoC
  confirmed, ~1e-12 price window). Neither is on the official list.
- **Pipeline problems**: two PoC writers were denied every Bash call because their commands began with a
  shell variable (`A=/path; ...`), which the headless allowlist does not match; one writer's broken test
  file stopped other agents' builds in the shared workspace.

Changes (post hoc, to be validated on a fresh contest): card LIQ-21 (post-liquidation bound rejects the
step that clears the debt), card WDR-17 (amount clamped for bookkeeping but the unclamped request is
executed; the High had been labelled "novel"), LIQ-02 sharpened with the LP-collateral-at-spot-price signal;
skill: a liveness invariant for the full amount of every exit path, fuzzer may not narrow a liveness handler
to avoid the reverts the property names, a deterministic boundary test per liveness invariant and a new
`partial` status (shown as inconclusive, listed under limitations in the report); hunters check every
consumer of a sentinel return value and every later use of a capped amount; every agent's Bash call starts
with the program name, PoC writers `--skip` other agents' broken files.

## 2026-10-28: Sherlock 2025-10 Index Fun order book (1 High, 6 Medium) - found 4, graded all of them too low

A prediction-market order book on Sonic: EIP-712 signed orders matched by a trusted matcher, settlement by
token swap or just-in-time minting of complete ERC-1155 outcome sets, epoch-based markets resolved by a
Merkle root; 11 files, 1,227 lines. Uploaded as a zip. The first build failed (the sources import
`@openzeppelin/contracts-upgradeable`, which no remapping or submodule named; fixed in ingest), the first run
hit the usage limit, and the second run built, fuzzed and finished. Official results came from the
contest page the user pasted (valid groups and per-finder payouts). Nothing from this contest is in the
knowledge bank; results were public before the model's training cutoff.

| Metric | Value |
|---|---|
| Discovery recall | 4 / 7 (1/1 High, 3/6 Medium) |
| Reported recall (Medium or above) | 0 / 7: all four were graded Low or Info |
| Reported Medium or above | 0 (the only PoC-confirmed finding, stale-epoch order fills, was graded Low and is not on the list) |
| Fuzzing | 14 invariants: 8 hold, 4 broken (INV-05/06 = the High, INV-07, INV-14 = a Medium), 1 partial, 1 skipped |
| Cost recorded | 24 agents, 2.6M tokens, 1.25 agent-hours |

| Official group | Paid per finder | Our run |
|---|---|---|
| High: swap fee at the buyer's rate taken from the seller's proceeds | $2 (about 60 finders) | FEE-H1 + fuzzer FZ-H1 (INV-05/06 broken, test passes), graded **Low** ("README examples match the code") |
| Medium: EIP-1155 `uri()` empty while the metadata extension is advertised | $720 | TKN-H1, graded **Low** ("the extension is optional"), although the contest README says MUST violations are Medium |
| Medium: emergency resolve resolves the current epoch, not the ended one | $70 | LOG-H2, graded **Low** ("operator mistake") |
| Medium: per-fill rounding gives tokens for 0 payment | $43 | MTH-H1 + fuzzer FZ-H3 (INV-14 broken), graded **Info** ("dust") |
| Medium: fee on collateral notional, so selling A and buying its complement pay different fees | **$5,492** (one finder) | missed |
| Medium: no void/cancel path when the event is cancelled | $720 | missed (GBL-H1 multi-winner roots was a different root cause) |
| Medium: the matcher role can set fees and pause | $0 | the fact was in context.md ("fee setters are onlyAuthorizedMatcher while NatSpec says owner") but no hunter reported it; centralization-admin was never selected |

A report with all seven would have paid about $7,047; the four we found were worth about $835 and the
three misses $6,212. As in Fluid, the most valuable finding was the one almost nobody else found.

- **Why the found ones were not reported**: skeptics graded them down with arguments the judges rejected:
  "the README examples match the code" (the stated fee policy, not a copied snippet, decides), "the
  metadata extension is optional" (the code advertises it and the contest README makes MUST violations
  Medium), "operator mistake" (an honest emergency call after the epoch ends is the expected use), "dust"
  (users pick the amounts; tokens for 0 payment breaks the README invariant).
- **Pipeline bug that weakened the run**: after the 2026-10-28 permission tightening, hunters could not
  read their heuristic cards or run `kb search`. Claude Code refuses file reads under any path with a
  space before "/" ("suspicious Windows path pattern"), which the repo path has, and the earlier blanket
  Read rule had hidden it. Fixed: a read-only copy at `~/.scsi/kb-mirror/` and a `scsi` command on the
  agents' PATH, both verified in a headless run.
- **"Fuzz invariants: skipped" in the UI** was wrong: the fuzzer runs beside the hunters and finished last,
  so the stage showed "skipped" while it was running. It now shows "in progress".

Changes (post hoc): skeptic rules for README severity statements, honest use of trusted roles, roles
beyond their documented job (CEN-10), stated fee policy over copied examples, zero-payment rounding,
missing void path, route-dependent fees, and fuzzer breaks of README invariants; context.md now records
severity rules from every README up to the contest root and each semi-trusted role's scope, and
centralization-admin always runs when roles have documented limits; cards FEE-20 (route-dependent fees)
and WDR-18 (no void/refund path), signals added to CEN-10 and LOG-06, and a prediction-market section in
`knowledge/specs/defi-reference.md`; time and epoch invariants may not be marked untestable.

## 2026-11-03: Sherlock 2026-07 Tare (0 valid High/Medium) - first contest after the model's training cutoff

- **Target**: `sherlock-audit/2026-07-tare` (commit abdf2a8), an Avalanche USDC loan-portfolio vault: loans as NFTs,
  a double-entry loan ledger, a NAV computed in batches by a trusted calculating agent, async deposits and
  redemptions, Safe-based smart accounts. 32 files, 3,287 lines; via-IR build. Almost every role is trusted
  by the README (guardian, admin, servicer, originator, portfolio and investor managers, calculating agent).
- **Why it matters**: published after the model's training cutoff (mid-2026), so model familiarity with
  the contest is ruled out for the first time; the KB has nothing on it and the web research stage did
  not exist yet (and is off for held-out contests).
- **Official result** (user-confirmed from the Sherlock app): no valid High or Medium.
- **Auditor**: 0 reported at Medium or above - no false positive. 1 Low confirmed by PoC (DOS-H1: anyone holding
  loan NFTs, even worthless ones, can transfer one into the vault to restart the batched NAV computation and
  keep deposits/redemptions unapprovable; hunter said Medium, skeptic graded Low), 3 informational.
  21 hunters ran (coverage ledgers list 40-125 functions each); 17 raised nothing.
- **Run notes**: two usage-limit stops (resumed from artifacts). It exposed three pipeline bugs, all fixed:
  sandboxed recon wrapped the agents' forge wrapper (nested sandbox-exec: every headless recon build had
  failed, the cause of earlier text-only runs), recon took a TypeScript `src/` over foundry.toml's
  `src = "contracts"`, and a 15-minute recon build limit too short for via-IR.
- **Lesson**: a heavily trusted-role codebase is a precision test; the trusted-role calibration rules held.
  Recall still needs a post-cutoff contest that has valid findings.
- Evidence: report `2026-07-tare-report.md`.

## Cross-contest review of misses (2026-10-26)

Across the 10 contests with official findings (Covenant had none), counting findings eligible for
awards (Merkl's two and Intuition's one V12 pre-scan items excluded) and Allbridge/Oku after their
re-tiering rules: **50 of 68 found (74%)** and **39 of 68 reported (57%)**. With every official finding
counted it is 51 of 71 found and 39 of 71 reported. The 29 that were not reported fall into a few causes;
each change made on 2026-10-26 targets one of them.

| Cause | Findings | Change |
|---|---|---|
| Found, then graded below Medium by hunter or skeptic | Cap M-7; Megapot M-04, M-07; Merkl M-03; SukukFi M-01; Mantra H-03, H-04, H-05, M-07, M-15, M-16; Sequence M-01 (cross-wallet case), M-02 | Skeptic rules: README-stated security property broken = graded on the break, not on assumed SDK behaviour; advertised mode that never works = Medium; claimed-standard non-compliance that breaks its integration = Medium; executing part or another wallet's copy of a signed intent with value at stake = High; permissionless action that permanently blocks an admin/lifecycle function, or a permissionless setup step that bricks a component, = Medium (seen in Megapot, SukukFi and Mantra, so encoded now) |
| Code contradicts its interface, a standard or a reference implementation | Sequence M-03, M-04; Mantra H-10, M-05, M-06, M-08, M-12, M-14, M-17, M-18, M-19 | New `gap-spec` hunter with `knowledge/specs/conformance.md` (standards' MUST clauses, Curve StableSwap and Uniswap V2 reference math); mappers record a `spec` field from the interface NatSpec/README/standard and flag purpose-vs-spec contradictions; hunters treat a map fact that contradicts a promise as a lead; cards AA-17 (ERC-4337 semantics) and AA-18 (wallet-as-signer return values) |
| Attacker blocks an admin action | Megapot M-03, SukukFi M-01 | Card DOS-17; gap-lifecycle asks which admin calls a user can make revert first |
| Value moves between async steps with no attacker | SukukFi M-02 | gap-economic asks who bears a loss or gain between request, fulfilment and claim |
| Side remark inside a rejected hypothesis | Cap M-5, M-9; Mantra M-03 | Already addressed (one root cause per hypothesis, skeptic split) |
| Missing slippage parameter on a withdrawal path | Cap M-9, Mantra M-04 | Covered by the conformance checklist (every user-facing value path has a min-out) |
| Chain-specific knowledge | Mantra H-09 (tokenfactory force transfer) | Not addressed yet |

All of these changes were written after seeing the results, so they are hypotheses about the
auditor until a fresh contest confirms them, as with every earlier calibration rule.
