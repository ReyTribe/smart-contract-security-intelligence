# Auditor evaluations

Held-out contests (knowledge/families/holdout.json) are audited with the
`/scsi-audit` skill in evaluation mode and scored with `audit groundtruth` +
`audit score` against the contest's published valid findings. Their findings
were excluded from every family dossier, so no heuristic card was distilled
from them, and every knowledge-bank search ran with `--before` the contest.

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
